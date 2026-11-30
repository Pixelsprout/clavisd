package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/reznik99/clavisd/internal/store"
)

// answers scripts the terminal: each ReadLine returns the next answer, and records every label.
type answers struct {
	queue  []string
	labels []string
}

func (q *answers) readLine(_ context.Context, label string, _ bool) ([]byte, error) {
	q.labels = append(q.labels, label)
	if len(q.queue) == 0 {
		return nil, errors.New("asked more than scripted")
	}
	next := q.queue[0]
	q.queue = q.queue[1:]
	return []byte(next), nil
}

func (q *answers) selectOption(ctx context.Context, label string, options []string) (int, error) {
	answer, err := q.readLine(ctx, label+"\n"+strings.Join(options, "\n"), false)
	if err != nil {
		return 0, err
	}
	choice, err := strconv.Atoi(string(answer))
	return choice - 1, err
}

func TestMissingFlagsAreAskedForOnATerminal(t *testing.T) {
	ctx := t.Context()
	fakeFIDO2(t, "key-A")
	// init with no backend picks fido2 from the menu; two keys listed, the second is chosen.
	q := &answers{queue: []string{"2", "2", ""}}
	var diagnostics bytes.Buffer
	app := App{
		Err:         &diagnostics,
		DBPath:      filepath.Join(t.TempDir(), "clavis.db"),
		ReadLine:    q.readLine,
		Select:      q.selectOption,
		Out:         &bytes.Buffer{},
		Interactive: true,
	}
	twoKeys(t)
	if err := app.Init(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(diagnostics.String(), "What wraps the DBEK?: a FIDO2 security key\n") || !strings.Contains(diagnostics.String(), "Which key?: Nitrokey 3") {
		t.Fatalf("completed selections disappeared: %s", diagnostics.String())
	}
	if len(q.labels) != 3 || !strings.Contains(q.labels[0], "a passphrase") || !strings.Contains(q.labels[1], "Nitrokey 3  vendor=0x20a0, product=0x42b2  /dev/nopin10") ||
		!strings.Contains(q.labels[2], "Name for this key") {
		t.Fatalf("menus shown: %q", q.labels)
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
	slots, err := st.Slots(ctx)
	if err != nil || len(slots) != 1 || slots[0].Backend != store.BackendFIDO2 || slots[0].Label != "Nitrokey 3" || slots[0].PIN {
		t.Fatalf("slots = %+v, %v", slots, err)
	}

	// import with nothing on the command line asks for name and hosts.
	q.queue = []string{"github", "api.github.com, uploads.github.com"}
	app.ReadSecret = func() ([]byte, error) { return []byte("token"), nil }
	if err := app.Import(ctx, "", ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(diagnostics.String(), "Secret name: github\n") || !strings.Contains(diagnostics.String(), "Hosts it may be sent to, comma-separated: api.github.com, uploads.github.com\n") {
		t.Fatalf("completed text input disappeared: %s", diagnostics.String())
	}
	secrets, err := st.ListSecrets(ctx)
	if err != nil || len(secrets) != 1 || secrets[0].Name != "github" || len(secrets[0].Hosts) != 2 {
		t.Fatalf("imported %+v, %v", secrets, err)
	}

	// Without a terminal a missing flag is an error, not a hang.
	app.Interactive = false
	if err := app.Import(ctx, "", "api.github.com"); err == nil || !strings.Contains(err.Error(), "missing --name") {
		t.Fatalf("non-interactive import: %v", err)
	}
	fresh := App{Err: io.Discard, DBPath: filepath.Join(t.TempDir(), "clavis.db"), ReadLine: q.readLine, Out: &bytes.Buffer{}}
	if err := fresh.Init(ctx, ""); err == nil || !strings.Contains(err.Error(), "no terminal") {
		t.Fatalf("non-interactive init: %v", err)
	}
}

// twoKeys makes the fake fido2-token list a second key, so the menu has something to choose.
func twoKeys(t *testing.T) {
	t.Helper()
	dir, _, _ := strings.Cut(os.Getenv("PATH"), string(os.PathListSeparator))
	script := "#!/bin/sh\ncase \"$1\" in -I) case \"$2\" in *nopin*) echo 'options: rk, up, noclientPin';; *) echo 'options: rk, up, clientPin';; esac; exit 0;; esac\necho '/dev/hidraw9: vendor=0x1050, product=0x0407 (test key)'\necho '/dev/nopin10: vendor=0x20a0, product=0x42b2 (Nitrokey 3)'\n"
	if err := os.WriteFile(filepath.Join(dir, "fido2-token"), []byte(script), 0o700); err != nil { //nolint:gosec // test tool
		t.Fatal(err)
	}
}
