package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"clavisd/internal/crypto"
	"clavisd/internal/oauth"
	"clavisd/internal/store"
)

func TestSecretLifecycle(t *testing.T) {
	ctx := t.Context()
	passphrase := "correct horse"
	var out bytes.Buffer
	app := App{
		DBPath:     filepath.Join(t.TempDir(), "clavis.db"),
		Ask:        func(string, bool) ([]byte, error) { return []byte(passphrase), nil },
		ReadSecret: func() ([]byte, error) { return []byte("token\n"), nil },
		Out:        &out,
	}
	if err := app.Init(ctx, "passphrase"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(app.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	app.Store = st

	if err := app.Import(ctx, "github", []string{"api.github.com"}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), "clavis_stub_github_") {
		t.Fatalf("printed %q, want a stub", out.String())
	}
	out.Reset()
	if err := app.List(ctx); err != nil || !strings.Contains(out.String(), "api.github.com") {
		t.Fatalf("List printed %q, %v", out.String(), err)
	}
	if err := app.Delete(ctx, "github"); err != nil {
		t.Fatal(err)
	}
	if err := app.Delete(ctx, "github"); err == nil {
		t.Fatal("Delete reported success for a secret that is gone")
	}
	passphrase = "wrong"
	if err := app.Import(ctx, "postman", []string{"api.getpostman.com"}); err == nil {
		t.Fatal("Import worked with the wrong passphrase")
	}
}

func TestLoginStoresTheLoginAndPrintsOnlyTheStub(t *testing.T) {
	ctx := t.Context()
	var out bytes.Buffer

	// The provider records the token request and answers with real tokens.
	var request map[string]string
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		if _, err := w.Write([]byte(`{"access_token":"real-access","refresh_token":"real-refresh","expires_in":3600}`)); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(provider.Close)
	acme := oauth.Provider{
		ClientID: "client", AuthorizeURL: "https://auth.acme.test/authorize?code=true", TokenURL: provider.URL,
		RedirectURL: "https://auth.acme.test/callback", Scopes: []string{"read", "write"},
		Hosts: []string{"api.acme.test"},
		Setup: func(stub string, _ oauth.Login) (string, error) { return "export ACME_TOKEN=" + stub, nil },
	}

	var loginURL *url.URL
	app := App{
		DBPath:    filepath.Join(t.TempDir(), "clavis.db"),
		Providers: map[string]oauth.Provider{"acme": acme},
		Out:       &out,
		Ask: func(label string, isHidden bool) ([]byte, error) {
			if !strings.HasPrefix(label, "Paste") {
				return []byte("correct horse"), nil
			}
			if isHidden {
				t.Error("the pasted code is hidden, so the user cannot see that the paste worked")
			}
			// The user opens the printed page, approves, and pastes the code that the page shows.
			var err error
			if loginURL, err = url.Parse(regexp.MustCompile(`https://\S+`).FindString(out.String())); err != nil {
				return nil, err
			}
			return []byte("the-code#" + loginURL.Query().Get("state") + "\n"), nil
		},
	}
	if err := app.Init(ctx, "passphrase"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(app.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	app.Store = st

	if err := app.Login(ctx, "acme"); err != nil {
		t.Fatal(err)
	}
	// The provider checks that the verifier matches the challenge from the login page.
	challenge := sha256.Sum256([]byte(request["code_verifier"]))
	if request["code"] != "the-code" || loginURL.Query().Get("code_challenge") != base64.RawURLEncoding.EncodeToString(challenge[:]) {
		t.Fatalf("token request = %v for login URL %s", request, loginURL)
	}
	if loginURL.Query().Get("code") != "true" || loginURL.Query().Get("scope") != "read write" {
		t.Fatalf("login URL = %s", loginURL)
	}
	if !strings.Contains(out.String(), "export ACME_TOKEN=clavis_stub_acme_") || strings.Contains(out.String(), "real-") {
		t.Fatalf("printed %q", out.String())
	}
	secrets, err := st.ListSecrets(ctx)
	if err != nil || len(secrets) != 1 || secrets[0].Kind != store.KindOAuth || secrets[0].Hosts[0] != "api.acme.test" {
		t.Fatalf("stored %+v, %v", secrets, err)
	}
}

func TestLogsPrintsNewestFirstAndAuditPrintsOnlyFailedEntries(t *testing.T) {
	ctx := t.Context()
	var out bytes.Buffer
	app := App{
		DBPath: filepath.Join(t.TempDir(), "clavis.db"),
		Ask:    func(string, bool) ([]byte, error) { return []byte("correct horse"), nil },
		Out:    &out,
	}
	if err := app.Init(ctx, "passphrase"); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(app.DBPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := st.Close(); err != nil {
			t.Error(err)
		}
	})
	app.Store = st
	_, dbek, err := app.unlock(ctx)
	if err != nil {
		t.Fatal(err)
	}
	auditKey, err := crypto.SubKey(dbek, "audit")
	if err != nil {
		t.Fatal(err)
	}
	entry := store.AuditEntry{Secret: "github", Method: "GET", URL: "https://api.github.com/user", Decision: "allow-once"}
	if err := st.AppendAudit(ctx, auditKey, entry); err != nil {
		t.Fatal(err)
	}
	newest := store.AuditEntry{Secret: "github", Method: "GET", URL: "https://api.github.com/user", Decision: "deny"}
	if err := st.AppendAudit(ctx, auditKey, newest); err != nil {
		t.Fatal(err)
	}

	if err := app.Logs(ctx, 1); err != nil || !strings.Contains(out.String(), "deny") || strings.Contains(out.String(), "allow-once") {
		t.Fatalf("Logs printed %q, %v; want only the newest entry", out.String(), err)
	}
	out.Reset()
	if err := app.Audit(ctx); err != nil || out.String() != "2 entries, chain intact\n" {
		t.Fatalf("Audit printed %q, %v", out.String(), err)
	}
	out.Reset()
	// A key that did not write the chain stands in for a changed entry.
	if err := st.AppendAudit(ctx, []byte("another key"), store.AuditEntry{Secret: "forged"}); err != nil {
		t.Fatal(err)
	}
	if err := app.Audit(ctx); err == nil || !strings.Contains(out.String(), "forged") || strings.Contains(out.String(), "github") {
		t.Fatalf("Audit printed %q, %v; want only the failed entry", out.String(), err)
	}
}
