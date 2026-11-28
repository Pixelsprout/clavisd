// Package fido2 obtains key material from a FIDO2 security key through the fido2-cred and fido2-assert
// tools of libfido2 (fido2-tools on Fedora, libfido2 on Homebrew). CTAP2's hmac-secret extension gives an
// assertion a second output: HMAC-SHA-256 of a caller-chosen salt under a random key that the device
// created with the credential and never exports. The tools do the USB traffic and the PIN prompt; this
// package builds their input and parses their output. Any CTAP2 key works.
package fido2

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/reznik99/clavisd/internal/crypto"
)

const (
	// rpID names the credential on the key. It is a namespace, not a web origin: the credential is not
	// resident, so the key only ever sees it when we present its id.
	rpID = "clavisd"

	// SaltSize is what the hmac-secret extension requires.
	SaltSize = 32
)

// Device is one plugged-in key as fido2-token lists it.
type Device struct {
	Path        string // what the tools take as the device argument
	Name        string // the key's own name, "Yubico YubiKey OTP+FIDO+CCID"
	Description string // vendor and product ids
	PIN         bool   // a PIN is set on the key
}

// Enroll runs authenticatorMakeCredential with the hmac-secret extension on device and returns the
// credential id. The credential is not resident, so every later assertion must present the id. A key
// with a PIN demands it here whatever the slot's unlock policy; fido2-cred asks when needed.
func Enroll(ctx context.Context, device string) ([]byte, error) {
	// Lines: client data hash, relying party id, user name, user id. None of them is a secret.
	hash, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	userID, err := crypto.RandomBytes(16)
	if err != nil {
		return nil, err
	}
	input := strings.Join([]string{b64Encode(hash), rpID, rpID, b64Encode(userID)}, "\n") + "\n"
	lines, err := run(ctx, "fido2-cred", []string{"-M", "-h", device}, input, false)
	if err != nil {
		return nil, err
	}
	// Output lines: client data hash, relying party id, format, authenticator data, credential id, ...
	if len(lines) < 5 {
		return nil, fmt.Errorf("fido2-cred printed %d lines, want at least 5", len(lines))
	}
	id, err := base64.StdEncoding.DecodeString(lines[4])
	if err != nil || len(id) == 0 {
		return nil, fmt.Errorf("fido2-cred credential id: %w", err)
	}
	return id, nil
}

// HMACSecret runs authenticatorGetAssertion with the hmac-secret extension and returns the extension
// output for salt. The device keeps two per-credential keys and picks one by whether the user was
// verified, so pin must be the same on every call for a credential, or one salt gives two secrets.
func HMACSecret(ctx context.Context, credentialID, salt []byte, pin bool) ([]byte, error) {
	if len(salt) != SaltSize {
		return nil, fmt.Errorf("salt is %d bytes, want %d", len(salt), SaltSize)
	}
	device, err := deviceWithCredential(ctx, credentialID)
	if err != nil {
		return nil, err
	}
	// Lines: client data hash, relying party id, credential id, hmac salt.
	hash, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	input := strings.Join([]string{b64Encode(hash), rpID, b64Encode(credentialID), b64Encode(salt)}, "\n") + "\n"
	lines, err := run(ctx, "fido2-assert", []string{"-G", "-h", "-t", "pin=" + strconv.FormatBool(pin), device}, input, false)
	if err != nil {
		return nil, err
	}
	// Output lines: client data hash, relying party id, authenticator data, signature, then the user id
	// for a resident credential (ours is not), then the hmac secret. Last is safest.
	if len(lines) < 5 {
		return nil, fmt.Errorf("fido2-assert printed %d lines, want at least 5", len(lines))
	}
	secret, err := base64.StdEncoding.DecodeString(lines[len(lines)-1])
	if err != nil {
		return nil, fmt.Errorf("fido2-assert hmac secret: %w", err)
	}
	if len(secret) != SaltSize {
		return nil, fmt.Errorf("fido2-assert hmac secret is %d bytes, want %d", len(secret), SaltSize)
	}
	return secret, nil
}

// deviceWithCredential finds the plugged-in key holding the credential the way a browser does: an
// assertion with user presence off, which a key without the credential answers with NO_CREDENTIALS at
// once, no touch and no PIN. Any other answer, including a demand for verification, identifies the holder.
func deviceWithCredential(ctx context.Context, credentialID []byte) (string, error) {
	devices, err := ListDevices(ctx)
	if err != nil {
		return "", err
	}
	for _, device := range devices {
		hash, err := crypto.RandomBytes(32)
		if err != nil {
			return "", err
		}
		input := strings.Join([]string{b64Encode(hash), rpID, b64Encode(credentialID)}, "\n") + "\n"
		_, err = run(ctx, "fido2-assert", []string{"-G", "-t", "up=false", device.Path}, input, true)
		if err == nil || !strings.Contains(err.Error(), "NO_CREDENTIALS") {
			return device.Path, nil
		}
	}
	return "", fmt.Errorf("none of the %d keys plugged in holds the credential", len(devices))
}

// ListDevices parses fido2-token -L, one "<path>: vendor=..., product=... (name)" line per key.
func ListDevices(ctx context.Context) ([]Device, error) {
	lines, err := run(ctx, "fido2-token", []string{"-L"}, "", false)
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return nil, errors.New("no FIDO2 key found: plug one in")
	}
	devices := make([]Device, 0, len(lines))
	for _, line := range lines {
		// "<path>: vendor=0x1050, product=0x0407 (Yubico YubiKey OTP+FIDO+CCID)"
		path, rest, _ := strings.Cut(line, ": ")
		d := Device{Path: path, Name: rest, Description: rest}
		if i := strings.LastIndex(rest, " ("); i >= 0 && strings.HasSuffix(rest, ")") {
			d.Name, d.Description = rest[i+2:len(rest)-1], rest[:i]
		}
		if d.PIN, err = hasPIN(ctx, d.Path); err != nil {
			return nil, err
		}
		devices = append(devices, d)
	}
	return devices, nil
}

// hasPIN reads the clientPin option from fido2-token -I. An option the key reports as unset is printed
// with a "no" prefix, so "noclientPin" means no PIN and "clientPin" means one is set.
func hasPIN(ctx context.Context, device string) (bool, error) {
	lines, err := run(ctx, "fido2-token", []string{"-I", device}, "", true)
	if err != nil {
		return false, err
	}
	for _, line := range lines {
		options, ok := strings.CutPrefix(line, "options:")
		if !ok {
			continue
		}
		for option := range strings.SplitSeq(options, ",") {
			if strings.EqualFold(strings.TrimSpace(option), "clientPin") {
				return true, nil
			}
		}
	}
	return false, nil
}

// run executes a tool with input on stdin and returns the non-empty lines of its stdout. Its stderr is
// kept for the error and, unless quiet, echoed: that is where a wrong PIN or a missing touch is reported.
// The PIN prompt itself opens the terminal directly.
func run(ctx context.Context, tool string, args []string, input string, quiet bool) ([]string, error) {
	path, err := exec.LookPath(tool)
	if err != nil {
		return nil, fmt.Errorf("%s not found: install libfido2 (Homebrew) or fido2-tools (Linux)", tool)
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdin = strings.NewReader(input)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if !quiet {
		cmd.Stderr = io.MultiWriter(os.Stderr, &stderr)
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %s", tool, err, strings.TrimSpace(stderr.String()))
	}
	var lines []string
	for line := range bytes.SplitSeq(out, []byte("\n")) {
		if line = bytes.TrimSpace(line); len(line) > 0 {
			lines = append(lines, string(line))
		}
	}
	return lines, nil
}

func b64Encode(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
