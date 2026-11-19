package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"clavisd/internal/store"
)

func TestSecretLifecycle(t *testing.T) {
	ctx := t.Context()
	passphrase := "correct horse"
	var out bytes.Buffer
	app := App{
		DBPath:     filepath.Join(t.TempDir(), "clavis.db"),
		Passphrase: func(string) ([]byte, error) { return []byte(passphrase), nil },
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
