package fido2

import (
	"bytes"
	"os"
	"os/exec"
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
	// Both tools read their input from the -i file and, when a PIN is in play, a PIN of four or more
	// characters from stdin, as the real ones do without a terminal.
	write("fido2-cred", `#!/bin/sh
while [ $# -gt 1 ]; do case "$1" in -i) exec 3<"$2";; esac; shift; done
read hash <&3; read rp <&3; read user <&3; read userid <&3
read pin; [ ${#pin} -ge 4 ] || { echo "fido2-cred: PIN required" >&2; exit 1; }
echo "$hash"; echo "$rp"; echo packed; echo YXV0aGRhdGE=; echo Y3JlZC1pZC0x; echo cHVia2V5; echo c2ln
`)
	// The device is the last argument. One whose path says "other" holds no credential and refuses, as a
	// stranger's key would. A probe (no -h) gets no hmac line; a real call gets one.
	write("fido2-assert", `#!/bin/sh
all="$*"; eval "device=\${$#}"
case "$device" in *other*) echo "fido2-assert: fido_dev_get_assert: FIDO_ERR_NO_CREDENTIALS" >&2; exit 1 ;; esac
while [ $# -gt 1 ]; do case "$1" in -i) exec 3<"$2";; esac; shift; done
read hash <&3; read rp <&3; read cred <&3; read salt <&3
case "$all" in *pin=true*) printf 'Enter PIN for %s: ' "$device" >&2; read pin; [ ${#pin} -ge 4 ] || { echo "fido2-assert: PIN required" >&2; exit 1; } ;; esac
echo "$hash"; echo "$rp"; echo YXV0aGRhdGE=; echo c2ln
case "$all" in *" -h "*) printf '%s' "$salt$cred" | sha256sum | cut -c1-64 | xxd -r -p | base64 -w0; echo ;; esac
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
	id, err := Enroll(t.Context(), devices[0].Path, []byte("1234"))
	if err != nil || string(id) != "cred-id-1" {
		t.Fatalf("Enroll = %q, %v", id, err)
	}
}

func TestToolPINPromptIsNotPrinted(t *testing.T) {
	if pin := os.Getenv("CLAVIS_TEST_PIN"); pin != "" {
		fakeTools(t, "/dev/hidraw9")
		secret, err := HMACSecret(t.Context(), "/dev/hidraw9", []byte("cred-id-1"), bytes.Repeat([]byte{1}, SaltSize), []byte(pin))
		if len(pin) < 4 {
			if err == nil || !strings.Contains(err.Error(), "Enter PIN for /dev/hidraw9: fido2-assert: PIN required") {
				t.Fatalf("want the original tool diagnostic: %v", err)
			}
		} else if err != nil || len(secret) != SaltSize {
			t.Fatalf("supplied PIN was not accepted: %v", err)
		}
		return
	}
	for _, pin := range []string{"1234", "12"} {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestToolPINPromptIsNotPrinted$")
		cmd.Env = append(os.Environ(), "CLAVIS_TEST_PIN="+pin)
		output, err := cmd.CombinedOutput()
		if err != nil || bytes.Contains(output, []byte("Enter PIN")) {
			t.Fatalf("subprocess PIN prompt leaked to the terminal: %v\n%s", err, output)
		}
	}
}

func TestSecretAsksOnlyTheKeyThatHoldsTheCredential(t *testing.T) {
	fakeTools(t, "/dev/other", "/dev/hidraw9")
	device, err := DeviceWithCredential(t.Context(), []byte("cred-id-1"))
	if err != nil || device != "/dev/hidraw9" {
		t.Fatalf("DeviceWithCredential with a stranger's key first = %q, %v", device, err)
	}
	secret, err := HMACSecret(t.Context(), device, []byte("cred-id-1"), bytes.Repeat([]byte{1}, SaltSize), []byte("1234"))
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
	pin := []byte("1234")
	first, err := HMACSecret(t.Context(), "/dev/hidraw9", cred, salt, pin)
	if err != nil || len(first) != SaltSize {
		t.Fatalf("Secret = %d bytes, %v", len(first), err)
	}
	again, err := HMACSecret(t.Context(), "/dev/hidraw9", cred, salt, pin)
	if err != nil || !bytes.Equal(first, again) {
		t.Fatalf("the same salt gave a different secret: %v", err)
	}
	other, err := HMACSecret(t.Context(), "/dev/hidraw9", cred, bytes.Repeat([]byte{2}, SaltSize), pin)
	if err != nil || bytes.Equal(first, other) {
		t.Fatalf("another salt gave the same secret: %v", err)
	}
	if _, err := HMACSecret(t.Context(), "/dev/hidraw9", cred, []byte("short"), pin); err == nil {
		t.Fatal("a short salt was accepted")
	}
	if _, err := HMACSecret(t.Context(), "/dev/hidraw9", cred, salt, []byte("12")); err == nil || !strings.Contains(err.Error(), "PIN") {
		t.Fatalf("a short PIN: %v", err)
	}
	if _, err := HMACSecret(t.Context(), "/dev/nopin10", cred, salt, nil); err != nil {
		t.Fatalf("no PIN: %v", err)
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

func TestEnrollValidatesTheCredentialIDField(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\nprintf '%s\\n' hash rp packed auth \"$CLAVIS_TEST_CREDENTIAL_ID\" cHVia2V5 c2ln\n"
	if err := os.WriteFile(filepath.Join(dir, "fido2-cred"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	for _, tt := range []struct{ name, encoded, wantError string }{
		{"valid", "Y3JlZC1pZA==", ""},
		{"empty", "", "empty credential id"},
		{"invalid", "!invalid!", "credential id"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("CLAVIS_TEST_CREDENTIAL_ID", tt.encoded)
			id, err := Enroll(t.Context(), "/dev/test-key", nil)
			if tt.wantError == "" {
				if err != nil || string(id) != "cred-id" {
					t.Fatalf("Enroll = %q, %v", id, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.wantError) || strings.Contains(err.Error(), "%!") {
				t.Fatalf("Enroll = %q, %v; want %s", id, err, tt.wantError)
			}
		})
	}
}
