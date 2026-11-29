// Package fido2 obtains key material from a FIDO2 security key through the fido2-cred and fido2-assert
// tools of libfido2 (fido2-tools on Fedora, libfido2 on Homebrew). CTAP2's hmac-secret extension gives an
// assertion a second output: HMAC-SHA-256 of a caller-chosen salt under a random key that the device
// created with the credential and never exports. The tools do the USB traffic and the PIN prompt; this
// package builds their input and parses their output. Any CTAP2 key works.
package fido2

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/reznik99/clavisd/internal/crypto"
)

const (
	// rpID names the credential on the key. It is a namespace, not a web origin: the credential is not
	// resident, so the key only ever sees it when we present its id.
	rpID = "clavisd"

	// SaltSize is what the hmac-secret extension requires.
	SaltSize = 32

	// inputFD is where a tool reads its parameters: the first extra file run gives it, which Go puts at
	// descriptor 3. Stdin is kept for the PIN, which the tool reads directly and a buffered stream would
	// swallow.
	inputFD = "/dev/fd/3"
)

// Device is one plugged-in key as fido2-token lists it.
type Device struct {
	Path        string // what the tools take as the device argument
	Name        string // the key's own name, "Yubico YubiKey OTP+FIDO+CCID"
	Description string // vendor and product ids
	PIN         bool   // a PIN is set on the key
}

// Enroll runs authenticatorMakeCredential with the hmac-secret extension on device and returns the
// credential id. The credential is not resident, so every later assertion must present the id. A key with
// a PIN may demand it here whatever the slot's unlock policy, so pin is the key's PIN or nil.
func Enroll(ctx context.Context, device string, pin []byte) ([]byte, error) {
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
	lines, err := run(ctx, "fido2-cred", []string{"-M", "-h", "-i", inputFD, device}, input, pin, false)
	if err != nil {
		return nil, err
	}
	// Output lines: client data hash, relying party id, format, authenticator data, credential id, ...
	if len(lines) < 5 {
		return nil, fmt.Errorf("fido2-cred printed %d lines, want at least 5", len(lines))
	}
	id, err := base64.StdEncoding.DecodeString(lines[4])
	if err != nil {
		return nil, fmt.Errorf("fido2-cred credential id: %w", err)
	}
	if len(id) == 0 {
		return nil, errors.New("fido2-cred returned an empty credential id")
	}
	return id, nil
}

// HMACSecret runs authenticatorGetAssertion with the hmac-secret extension on device, found by
// DeviceWithCredential, and returns the extension output for salt. The device keeps two per-credential keys
// and picks one by whether the user was verified, so a credential must be asked with a PIN every time or
// never, or one salt gives two secrets. pin is nil for never.
func HMACSecret(ctx context.Context, device string, credentialID, salt, pin []byte) ([]byte, error) {
	if len(salt) != SaltSize {
		return nil, fmt.Errorf("salt is %d bytes, want %d", len(salt), SaltSize)
	}
	// Lines: client data hash, relying party id, credential id, hmac salt.
	hash, err := crypto.RandomBytes(32)
	if err != nil {
		return nil, err
	}
	input := strings.Join([]string{b64Encode(hash), rpID, b64Encode(credentialID), b64Encode(salt)}, "\n") + "\n"
	args := []string{"-G", "-h", "-i", inputFD, "-t", "pin=" + strconv.FormatBool(pin != nil), device}
	lines, err := run(ctx, "fido2-assert", args, input, pin, false)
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

// DeviceWithCredential finds the plugged-in key holding the credential the way a browser does: an
// assertion with user presence off, which a key without the credential answers with NO_CREDENTIALS at
// once, no touch and no PIN. Any other answer, including a demand for verification, identifies the holder.
func DeviceWithCredential(ctx context.Context, credentialID []byte) (string, error) {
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
		_, err = run(ctx, "fido2-assert", []string{"-G", "-i", inputFD, "-t", "up=false", device.Path}, input, nil, true)
		if err == nil || !strings.Contains(err.Error(), "NO_CREDENTIALS") {
			return device.Path, nil
		}
	}
	return "", fmt.Errorf("none of the %d keys plugged in holds the credential", len(devices))
}

// ListDevices parses fido2-token -L, one "<path>: vendor=..., product=... (name)" line per key.
func ListDevices(ctx context.Context) ([]Device, error) {
	lines, err := run(ctx, "fido2-token", []string{"-L"}, "", nil, false)
	if err != nil {
		return nil, err
	}
	devices := make([]Device, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			continue
		}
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
	if len(devices) == 0 {
		return nil, errors.New("no security key plugged in")
	}
	return devices, nil
}

// hasPIN reads the clientPin option from fido2-token -I. An option the key reports as unset is printed
// with a "no" prefix, so "noclientPin" means no PIN and "clientPin" means one is set.
func hasPIN(ctx context.Context, device string) (bool, error) {
	lines, err := run(ctx, "fido2-token", []string{"-I", device}, "", nil, true)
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

// run executes a tool and preserves its output fields, including empty lines. The input goes to the tool on
// inputFD and the PIN on stdin. The tool gets a session of its own, so it has no terminal to ask on and
// reads the PIN from stdin, as a daemon needs. Stderr is kept for the error and, unless quiet, echoed:
// that is where a wrong PIN or a missing touch is reported.
func run(ctx context.Context, tool string, args []string, input string, pin []byte, quiet bool) (_ []string, err error) {
	path, err := exec.LookPath(tool)
	if err != nil {
		return nil, fmt.Errorf("%s not found: install libfido2 (Homebrew) or fido2-tools (Linux)", tool)
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	pinLine := append(slices.Clone(pin), '\n')
	defer clear(pinLine)
	cmd.Stdin = bytes.NewReader(pinLine)
	if input != "" {
		inputFile, err := pipeHolding(input)
		if err != nil {
			return nil, err
		}
		defer func() { err = errors.Join(err, inputFile.Close()) }()
		cmd.ExtraFiles = []*os.File{inputFile}
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if !quiet {
		cmd.Stderr = io.MultiWriter(os.Stderr, &stderr)
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %s", tool, err, strings.TrimSpace(stderr.String()))
	}
	scanner := bufio.NewScanner(bytes.NewReader(out))
	var lines []string
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	return lines, scanner.Err()
}

// pipeHolding returns the read end of a pipe with text already in it. Text is a few hundred bytes, well
// inside the pipe buffer.
func pipeHolding(text string) (*os.File, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	_, err = w.WriteString(text)
	if err = errors.Join(err, w.Close()); err != nil {
		return nil, errors.Join(err, r.Close())
	}
	return r, nil
}

func b64Encode(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
