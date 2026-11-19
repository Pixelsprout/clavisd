// Package cli implements each clavisd command on top of the other packages.
package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"golang.org/x/term"

	"clavisd/internal/crypto"
	"clavisd/internal/prompt"
	"clavisd/internal/proxy"
	"clavisd/internal/store"
)

// Associated data that ties each sealed blob in meta to its role.
var (
	aadDBEK  = []byte("dbek")
	aadCAKey = []byte("ca-key")
)

type App struct {
	DBPath string
	// Store is the open database. Every command except Init needs it.
	Store      *store.Store
	Passphrase func(label string) ([]byte, error)
	ReadSecret func() ([]byte, error)
	Out        io.Writer
}

// Default wires the App to the terminal. CLAVIS_DB overrides the database path.
func Default() (App, error) {
	path := os.Getenv("CLAVIS_DB")
	if path == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return App{}, fmt.Errorf("find config directory: %w", err)
		}
		path = filepath.Join(dir, "clavisd", "clavis.db")
	}
	return App{DBPath: path, Passphrase: readTTY, ReadSecret: readSecret, Out: os.Stdout}, nil
}

func (a App) Init(ctx context.Context, backend string) error {
	if store.Backend(backend) != store.BackendPassphrase {
		return fmt.Errorf("unknown backend %q (valid: %s)", backend, store.BackendPassphrase)
	}
	// Checked again by store.Create; this only saves typing a passphrase for nothing.
	if _, err := os.Stat(a.DBPath); err == nil {
		return fmt.Errorf("database %s already exists", a.DBPath)
	}
	passphrase, err := a.Passphrase("New passphrase: ")
	if err != nil {
		return fmt.Errorf("read passphrase: %w", err)
	}
	repeat, err := a.Passphrase("Repeat passphrase: ")
	if err != nil {
		return fmt.Errorf("read passphrase: %w", err)
	}
	if len(passphrase) == 0 || !bytes.Equal(passphrase, repeat) {
		return errors.New("passphrases are empty or do not match")
	}
	salt, err := crypto.RandomBytes(16)
	if err != nil {
		return fmt.Errorf("generate salt: %w", err)
	}
	dbek, err := crypto.RandomBytes(crypto.KeySize)
	if err != nil {
		return fmt.Errorf("generate DBEK: %w", err)
	}
	wrapped, err := crypto.Seal(crypto.DeriveKey(passphrase, salt), dbek, aadDBEK)
	if err != nil {
		return fmt.Errorf("wrap DBEK: %w", err)
	}
	caCert, caKey, err := crypto.GenerateCA()
	if err != nil {
		return fmt.Errorf("generate CA: %w", err)
	}
	sealedKey, err := crypto.Seal(dbek, caKey, aadCAKey)
	if err != nil {
		return fmt.Errorf("seal CA key: %w", err)
	}
	err = store.Create(ctx, a.DBPath, store.Meta{
		Backend: store.BackendPassphrase, KDFSalt: salt, WrappedDBEK: wrapped, CACert: caCert, CAKey: sealedKey,
	})
	if err != nil {
		return fmt.Errorf("create database: %w", err)
	}
	return nil
}

// Import prints the stub to use in the VM in place of the secret.
func (a App) Import(ctx context.Context, name string, hosts []string) error {
	_, dbek, err := a.unlock(ctx)
	if err != nil {
		return fmt.Errorf("unlock database: %w", err)
	}
	value, err := a.ReadSecret()
	if err != nil {
		return fmt.Errorf("read secret: %w", err)
	}
	// A piped secret ends in a newline, which is not valid in a header.
	stub, err := a.Store.AddSecret(ctx, dbek, name, hosts, bytes.TrimRight(value, "\r\n"))
	if err != nil {
		return fmt.Errorf("add secret: %w", err)
	}
	if _, err := fmt.Fprintln(a.Out, stub); err != nil {
		return fmt.Errorf("print stub: %w", err)
	}
	return nil
}

// List prints secret metadata. The stub is listed because it is not a secret.
func (a App) List(ctx context.Context) error {
	secrets, err := a.Store.ListSecrets(ctx)
	if err != nil {
		return fmt.Errorf("list secrets: %w", err)
	}
	table := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(table, "NAME\tCREATED (UTC)\tHOSTS\tSTUB"); err != nil {
		return fmt.Errorf("print header: %w", err)
	}
	for _, sec := range secrets {
		_, err := fmt.Fprintf(table, "%s\t%s\t%s\t%s\n", sec.Name, sec.CreatedAt, strings.Join(sec.Hosts, ","), sec.Stub)
		if err != nil {
			return fmt.Errorf("print secret: %w", err)
		}
	}
	if err := table.Flush(); err != nil {
		return fmt.Errorf("print table: %w", err)
	}
	return nil
}

func (a App) Delete(ctx context.Context, name string) error {
	if err := a.Store.DeleteSecret(ctx, name); err != nil {
		return fmt.Errorf("delete %s: %w", name, err)
	}
	return nil
}

// CA prints the interception CA certificate to install in the VM.
func (a App) CA(ctx context.Context) error {
	meta, err := a.Store.GetMeta(ctx)
	if err != nil {
		return fmt.Errorf("load meta: %w", err)
	}
	if _, err := a.Out.Write(meta.CACert); err != nil {
		return fmt.Errorf("print CA certificate: %w", err)
	}
	return nil
}

func (a App) Serve(ctx context.Context, listen string) error {
	meta, dbek, err := a.unlock(ctx)
	if err != nil {
		return fmt.Errorf("unlock database: %w", err)
	}
	caKey, err := crypto.Open(dbek, meta.CAKey, aadCAKey)
	if err != nil {
		return fmt.Errorf("decrypt CA key: %w", err)
	}
	ca, err := tls.X509KeyPair(meta.CACert, caKey)
	if err != nil {
		return fmt.Errorf("load CA: %w", err)
	}
	auditKey, err := crypto.SubKey(dbek, "audit")
	if err != nil {
		return fmt.Errorf("derive audit key: %w", err)
	}
	p := &proxy.Proxy{Store: a.Store, DBEK: dbek, AuditKey: auditKey, CA: ca, Ask: prompt.Ask}
	slog.Info("Listening", "addr", listen)
	server := &http.Server{Addr: listen, Handler: p.Handler()}
	if err := server.ListenAndServe(); err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}

func (a App) AuditVerify(ctx context.Context) error {
	_, dbek, err := a.unlock(ctx)
	if err != nil {
		return fmt.Errorf("unlock database: %w", err)
	}
	auditKey, err := crypto.SubKey(dbek, "audit")
	if err != nil {
		return fmt.Errorf("derive audit key: %w", err)
	}
	count, err := a.Store.VerifyAudit(ctx, auditKey)
	if err != nil {
		return fmt.Errorf("verify audit log: %w", err)
	}
	if _, err := fmt.Fprintf(a.Out, "%d entries, chain intact\n", count); err != nil {
		return fmt.Errorf("print result: %w", err)
	}
	return nil
}

// unlock unwraps the DBEK. The master key exists only inside this function.
func (a App) unlock(ctx context.Context) (store.Meta, []byte, error) {
	meta, err := a.Store.GetMeta(ctx)
	if err != nil {
		return store.Meta{}, nil, fmt.Errorf("load meta: %w", err)
	}
	if meta.Backend != store.BackendPassphrase {
		return store.Meta{}, nil, fmt.Errorf("unknown backend %q", meta.Backend)
	}
	passphrase, err := a.Passphrase("Passphrase: ")
	if err != nil {
		return store.Meta{}, nil, fmt.Errorf("read passphrase: %w", err)
	}
	dbek, err := crypto.Open(crypto.DeriveKey(passphrase, meta.KDFSalt), meta.WrappedDBEK, aadDBEK)
	if err != nil {
		return store.Meta{}, nil, fmt.Errorf("unwrap DBEK (wrong passphrase?): %w", err)
	}
	return meta, dbek, nil
}

// readTTY reads without echo from the terminal, so stdin stays free for a piped secret.
func readTTY(label string) (_ []byte, err error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open terminal: %w", err)
	}
	defer func() { err = errors.Join(err, tty.Close()) }()
	if _, err := fmt.Fprint(tty, label); err != nil {
		return nil, fmt.Errorf("write prompt: %w", err)
	}
	input, err := term.ReadPassword(int(tty.Fd()))
	if err != nil {
		return nil, fmt.Errorf("read terminal: %w", err)
	}
	if _, err := fmt.Fprintln(tty); err != nil {
		return nil, fmt.Errorf("write newline: %w", err)
	}
	return input, nil
}

// readSecret never takes the secret from an argument: arguments show in ps and shell history.
func readSecret() ([]byte, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return readTTY("Secret: ")
	}
	value, err := io.ReadAll(os.Stdin)
	if err != nil {
		return nil, fmt.Errorf("read stdin: %w", err)
	}
	return value, nil
}
