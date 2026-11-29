package fido2

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeTools stand in for libfido2: a key is listed, a credential has a fixed id, and the hmac secret is a
// function of the salt, so the same salt gives the same secret.
func fakeTools(t *testing.T, devices ...string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name, script string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o700); err != nil { //nolint:gosec // test tool
			t.Fatal(err)
		}
	}
	// -L lists the devices; -I reports a PIN on every key except one whose path says "nopin".
	token := []string{"#!/bin/sh", `case "$1" in -I) case "$2" in *nopin*) echo "options: rk, up, noclientPin";; *) echo "options: rk, up, clientPin";; esac; exit 0;; esac`}
	for _, d := range devices {
		token = append(token, "echo '"+d+": vendor=0x1050, product=0x0407 (Yubico YubiKey)'")
	}
	write("fido2-token", strings.Join(token, "\n")+"\n")
	write("fido2-cred", `#!/bin/sh
read hash; read rp; read user; read userid
echo "$hash"; echo "$rp"; echo packed; echo YXV0aGRhdGE=; echo Y3JlZC1pZC0x; echo cHVia2V5; echo c2ln
`)
	// The device is the last argument. One whose path says "other" holds no credential and refuses, as a
	// stranger's key would. A probe (no -h) gets no hmac line; a real call gets one.
	write("fido2-assert", `#!/bin/sh
eval "device=\${$#}"
case "$device" in *other*) echo "fido2-assert: fido_dev_get_assert: FIDO_ERR_NO_CREDENTIALS" >&2; exit 1 ;; esac
read hash; read rp; read cred; read salt
echo "$hash"; echo "$rp"; echo YXV0aGRhdGE=; echo c2ln
case "$*" in *" -h "*) printf '%s' "$salt$cred" | sha256sum | cut -c1-64 | xxd -r -p | base64 -w0; echo ;; esac
`)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestEnrollReturnsTheCredentialID(t *testing.T) {
	fakeTools(t, "/dev/hidraw9", "/dev/nopin10")
	devices, err := ListDevices(t.Context())
	if err != nil || len(devices) != 2 || devices[1].Path != "/dev/nopin10" || devices[0].Name != "Yubico YubiKey" ||
		devices[0].Description != "vendor=0x1050, product=0x0407" || !devices[0].PIN || devices[1].PIN {
		t.Fatalf("Devices = %+v, %v", devices, err)
	}
	id, err := Enroll(t.Context(), devices[0].Path)
	if err != nil || string(id) != "cred-id-1" {
		t.Fatalf("Enroll = %q, %v", id, err)
	}
}

func TestSecretAsksOnlyTheKeyThatHoldsTheCredential(t *testing.T) {
	fakeTools(t, "/dev/other", "/dev/hidraw9")
	device, err := DeviceWithCredential(t.Context(), []byte("cred-id-1"))
	if err != nil || device != "/dev/hidraw9" {
		t.Fatalf("DeviceWithCredential with a stranger's key first = %q, %v", device, err)
	}
	secret, err := HMACSecret(t.Context(), device, []byte("cred-id-1"), bytes.Repeat([]byte{1}, SaltSize), true)
	if err != nil || len(secret) != SaltSize {
		t.Fatalf("Secret = %d bytes, %v", len(secret), err)
	}
	fakeTools(t, "/dev/other")
	_, err = DeviceWithCredential(t.Context(), []byte("cred-id-1"))
	if err == nil || !strings.Contains(err.Error(), "holds the credential") {
		t.Fatalf("a stranger's key alone: %v", err)
	}
}

func TestSecretDependsOnTheSalt(t *testing.T) {
	fakeTools(t, "/dev/hidraw9")
	cred := []byte("cred-id-1")
	salt := bytes.Repeat([]byte{1}, SaltSize)
	first, err := HMACSecret(t.Context(), "/dev/hidraw9", cred, salt, true)
	if err != nil || len(first) != SaltSize {
		t.Fatalf("Secret = %d bytes, %v", len(first), err)
	}
	again, err := HMACSecret(t.Context(), "/dev/hidraw9", cred, salt, true)
	if err != nil || !bytes.Equal(first, again) {
		t.Fatalf("the same salt gave a different secret: %v", err)
	}
	other, err := HMACSecret(t.Context(), "/dev/hidraw9", cred, bytes.Repeat([]byte{2}, SaltSize), true)
	if err != nil || bytes.Equal(first, other) {
		t.Fatalf("another salt gave the same secret: %v", err)
	}
	if _, err := HMACSecret(t.Context(), "/dev/hidraw9", cred, []byte("short"), true); err == nil {
		t.Fatal("a short salt was accepted")
	}
}

func TestNoKeyAndNoToolsFail(t *testing.T) {
	fakeTools(t)
	if _, err := ListDevices(t.Context()); err == nil || !strings.Contains(err.Error(), "no security key") {
		t.Fatalf("Devices without a key: %v", err)
	}
	t.Setenv("PATH", t.TempDir())
	if _, err := ListDevices(t.Context()); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("Devices without tools: %v", err)
	}
}

func TestInputIsBase64Lines(t *testing.T) {
	if _, err := base64.StdEncoding.DecodeString(b64Encode([]byte("x"))); err != nil {
		t.Fatal(err)
	}
}
