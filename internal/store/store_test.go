package store

import (
	"net/url"
	"path/filepath"
	"testing"

	"github.com/reznik99/clavisd/internal/vault"
)

var (
	// testKey stands in for the unwrapped DBEK.
	testKey = make([]byte, 32)

	// testMeta and testSlot have placeholder bytes: no test here decrypts them.
	testMeta = Meta{CACert: []byte("cert"), CAKey: []byte("key")}
	testSlot = Slot{Backend: BackendPassphrase, Label: "passphrase", Salt: []byte("salt"), WrappedDBEK: []byte("dbek")}
)

// newStore returns an open, empty database in a temporary directory.
func newStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clavis.db")
	if err := Create(t.Context(), path, testMeta, testSlot); err != nil {
		t.Fatal(err)
	}
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	v, err := vault.Open(testKey, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SetVault(v)
	return s
}

// exec runs SQL behind the back of the store, as someone who edits the file would.
func exec(t *testing.T, s *Store, query string) {
	t.Helper()
	if _, err := s.db.ExecContext(t.Context(), query); err != nil {
		t.Fatal(err)
	}
}

// onlySecret returns the single secret in the database.
func onlySecret(t *testing.T, s *Store) Secret {
	t.Helper()
	secrets, err := s.ListSecrets(t.Context())
	if err != nil || len(secrets) != 1 {
		t.Fatalf("ListSecrets = %v, %v", secrets, err)
	}
	return secrets[0]
}

func TestCreateRefusesAnExistingDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clavis.db")
	if err := Create(t.Context(), path, testMeta, testSlot); err != nil {
		t.Fatal(err)
	}
	if err := Create(t.Context(), path, testMeta, testSlot); err == nil {
		t.Fatal("second Create overwrote the database")
	}
}

func TestSecretDoesNotDecryptAfterItsHostsAreEdited(t *testing.T) {
	s := newStore(t)
	if _, err := s.AddSecret(t.Context(), KindStatic, "github", []string{"api.github.com"}, []byte("token")); err != nil {
		t.Fatal(err)
	}
	value, err := onlySecret(t, s).Decrypt(s.Vault())
	if err != nil || string(value) != "token" {
		t.Fatalf("Decrypt = %q, %v", value, err)
	}
	exec(t, s, `UPDATE secrets SET hosts = 'evil.example'`)
	if _, err := onlySecret(t, s).Decrypt(s.Vault()); err == nil {
		t.Fatal("Decrypt succeeded after the host list was edited")
	}
}

func TestHostOfGivesOneFormPerHost(t *testing.T) {
	for raw, want := range map[string]string{
		"https://API.GitHub.com:443/user": "api.github.com",
		"https://api.github.com":          "api.github.com",
		"https://api.github.com:8443":     "api.github.com:8443",
		"https://[::1]:8443/":             "[::1]:8443",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := HostOf(u); got != want {
			t.Errorf("HostOf(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestAuditChainDetectsTampering(t *testing.T) {
	for name, tamper := range map[string]string{
		"edited entry":  `UPDATE audit SET entry = replace(entry, 'deny', 'allow-once') WHERE id = 2`,
		"removed entry": `DELETE FROM audit WHERE id = 2`,
	} {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			for range 3 {
				if err := s.AppendAudit(t.Context(), AuditEntry{Secret: "github", Decision: "deny"}); err != nil {
					t.Fatal(err)
				}
			}
			count, failed, err := s.VerifyAudit(t.Context())
			if err != nil || count != 3 || len(failed) != 0 {
				t.Fatalf("VerifyAudit = %d, %v, %v", count, failed, err)
			}
			exec(t, s, tamper)
			_, failed, err = s.VerifyAudit(t.Context())
			if err != nil || len(failed) != 1 {
				t.Fatalf("VerifyAudit found %v, %v; want the one tampered entry", failed, err)
			}
		})
	}
}

func TestNewLoginKeepsTheStubAndTakesTheNewHosts(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	first, err := s.AddSecretOAuth(ctx, "acme", []string{"api.acme.test"}, []byte("old"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.AddSecretOAuth(ctx, "acme", []string{"api2.acme.test"}, []byte("new"))
	if err != nil || second != first {
		t.Fatalf("second AddSecretOAuth = %q, %v; want the first stub %q", second, err, first)
	}
	sec := onlySecret(t, s)
	value, err := sec.Decrypt(s.Vault())
	if err != nil || string(value) != "new" || sec.Hosts[0] != "api2.acme.test" || sec.Kind != KindOAuth {
		t.Fatalf("secret = %q for %v, kind %s, %v", value, sec.Hosts, sec.Kind, err)
	}
}

func TestLoginNeverReplacesAnImportedSecret(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	if _, err := s.AddSecret(ctx, KindStatic, "github", []string{"api.github.com"}, []byte("api-key")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddSecretOAuth(ctx, "github", []string{"api.github.com"}, []byte("token")); err == nil {
		t.Fatal("AddSecretOAuth replaced an imported secret")
	}
	value, err := onlySecret(t, s).Decrypt(s.Vault())
	if err != nil || string(value) != "api-key" {
		t.Fatalf("imported secret = %q, %v", value, err)
	}
}

func TestSlotsKeepTheLastOne(t *testing.T) {
	s := newStore(t)
	ctx := t.Context()
	id, err := s.AddSlot(ctx, Slot{Backend: BackendFIDO2, Label: "blue key", Salt: []byte("s2"), Credential: []byte("c2"), WrappedDBEK: []byte("w2")})
	if err != nil {
		t.Fatal(err)
	}
	slots, err := s.Slots(ctx)
	if err != nil || len(slots) != 2 || slots[1].ID != id || slots[1].Label != "blue key" || string(slots[0].Credential) != "" {
		t.Fatalf("Slots = %+v, %v", slots, err)
	}
	if err := s.DeleteSlot(ctx, slots[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteSlot(ctx, id); err == nil {
		t.Fatal("the last slot was deleted")
	}
	if err := s.DeleteSlot(ctx, 99); err == nil {
		t.Fatal("a missing slot was deleted")
	}
}
