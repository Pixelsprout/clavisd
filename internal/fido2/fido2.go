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
	"strings"

	"clavisd/internal/crypto"
)

const (
	// rpID names the credential on the key. It is a namespace, not a web origin: the credential is not
	// resident, so the key only ever sees it when we present its id.
	rpID = "clavisd"

	// SaltSize is what the hmac-secret extension requires.
	SaltSize = 32
)

// Enroll runs authenticatorMakeCredential with the hmac-secret extension on the one key plugged in and
// returns the credential id. The credential is not resident, so every later assertion must present the
// id. With several keys plugged in it refuses rather than guess which one is being enrolled.
func Enroll(ctx context.Context) ([]byte, error) {
	devices, err := listDevices(ctx)
	if err != nil {
		return nil, err
	}
	if len(devices) > 1 {
		return nil, fmt.Errorf("%d FIDO2 keys plugged in: leave only the one to enroll", len(devices))
	}
	device := devices[0]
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
	lines, err := run(ctx, "fido2-cred", []string{"-M", "-h", "-t", "pin=true", device}, input, false)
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
// verified, so Enroll and HMACSecret both request the PIN; otherwise one salt would give two secrets.
func HMACSecret(ctx context.Context, credentialID, salt []byte) ([]byte, error) {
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
	lines, err := run(ctx, "fido2-assert", []string{"-G", "-h", "-t", "pin=true", device}, input, false)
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
	devices, err := listDevices(ctx)
	if err != nil {
		return "", err
	}
	for _, device := range devices {
		hash, err := crypto.RandomBytes(32)
		if err != nil {
			return "", err
		}
		input := strings.Join([]string{b64Encode(hash), rpID, b64Encode(credentialID)}, "\n") + "\n"
		_, err = run(ctx, "fido2-assert", []string{"-G", "-t", "up=false", device}, input, true)
		if err == nil || !strings.Contains(err.Error(), "NO_CREDENTIALS") {
			return device, nil
		}
	}
	return "", fmt.Errorf("none of the %d keys plugged in holds the credential", len(devices))
}

// listDevices parses fido2-token -L, one "<path>: vendor=..., product=..." line per key.
func listDevices(ctx context.Context) ([]string, error) {
	lines, err := run(ctx, "fido2-token", []string{"-L"}, "", false)
	if err != nil {
		return nil, err
	}
	if len(lines) == 0 {
		return nil, errors.New("no FIDO2 key found: plug one in")
	}
	devices := make([]string, 0, len(lines))
	for _, line := range lines {
		device, _, _ := strings.Cut(line, ": ")
		devices = append(devices, device)
	}
	return devices, nil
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
