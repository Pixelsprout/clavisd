package store

import (
	"path/filepath"
	"testing"
)

var (
	testKey  = make([]byte, 32)
	testMeta = Meta{
		Backend: BackendPassphrase, KDFSalt: []byte("salt"), WrappedDBEK: []byte("dbek"),
		CACert: []byte("cert"), CAKey: []byte("key"),
	}
)

func newStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clavis.db")
	if err := Create(t.Context(), path, testMeta); err != nil {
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
	return s
}

func exec(t *testing.T, s *Store, query string) {
	t.Helper()
	if _, err := s.db.ExecContext(t.Context(), query); err != nil {
		t.Fatal(err)
	}
}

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
	if err := Create(t.Context(), path, testMeta); err != nil {
		t.Fatal(err)
	}
	if err := Create(t.Context(), path, testMeta); err == nil {
		t.Fatal("second Create overwrote the database")
	}
}

func TestSecretDoesNotDecryptAfterItsHostsAreEdited(t *testing.T) {
	s := newStore(t)
	if _, err := s.AddSecret(t.Context(), testKey, "github", []string{"api.github.com"}, []byte("token")); err != nil {
		t.Fatal(err)
	}
	value, err := onlySecret(t, s).Decrypt(testKey)
	if err != nil || string(value) != "token" {
		t.Fatalf("Decrypt = %q, %v", value, err)
	}
	exec(t, s, `UPDATE secrets SET hosts = 'evil.example'`)
	if _, err := onlySecret(t, s).Decrypt(testKey); err == nil {
		t.Fatal("Decrypt succeeded after the host list was edited")
	}
}

func TestAllowsOnlyExactHosts(t *testing.T) {
	sec := Secret{Hosts: canonicalHosts([]string{" API.GitHub.com:443", "localhost:8443"})}
	for host, want := range map[string]bool{
		"api.github.com":      true,
		"Api.Github.Com:443":  true,
		"localhost:8443":      true,
		"evil.api.github.com": false,
		"api.github.com:8443": false,
		"localhost":           false,
	} {
		if got := sec.Allows(host); got != want {
			t.Errorf("Allows(%q) = %v, want %v", host, got, want)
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
				if err := s.AppendAudit(t.Context(), testKey, AuditEntry{Secret: "github", Decision: "deny"}); err != nil {
					t.Fatal(err)
				}
			}
			if count, err := s.VerifyAudit(t.Context(), testKey); err != nil || count != 3 {
				t.Fatalf("VerifyAudit = %d, %v", count, err)
			}
			exec(t, s, tamper)
			if _, err := s.VerifyAudit(t.Context(), testKey); err == nil {
				t.Fatal("VerifyAudit passed a tampered log")
			}
		})
	}
}
