// Package cli implements each clavisd command on top of the other packages.
package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"golang.org/x/term"

	"clavisd/internal/crypto"
	"clavisd/internal/fido2"
	"clavisd/internal/harden"
	"clavisd/internal/oauth"
	"clavisd/internal/prompt"
	"clavisd/internal/proxy"
	"clavisd/internal/store"
)

var (
	aadDBEK  = []byte("dbek")   // associated data that marks a sealed blob as the DBEK
	aadCAKey = []byte("ca-key") // associated data that marks a sealed blob as the CA key
)

// App runs the clavisd commands. Tests replace the terminal with their own functions.
type App struct {
	DBPath      string                                            // database file
	Store       *store.Store                                      // open database; every command except Init needs it
	Providers   map[string]oauth.Provider                         // OAuth providers of the login command, by name
	Ask         func(label string, isHidden bool) ([]byte, error) // asks on the terminal; a hidden answer is not shown
	ReadSecret  func() ([]byte, error)                            // reads the secret to import
	Out         io.Writer                                         // where command output goes
	Interactive bool                                              // a terminal is attached: missing flags are asked for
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
	return App{
		DBPath: path, Providers: oauth.Providers, Ask: readTTY, ReadSecret: readSecret, Out: os.Stdout,
		Interactive: term.IsTerminal(int(os.Stdin.Fd())),
	}, nil
}

// fill returns the flag's value, or asks for it when a terminal is attached. Without one, a missing flag
// is an error, so a script fails instead of hanging on a prompt.
func (a App) fill(value, flag, label string) (string, error) {
	if value != "" {
		return value, nil
	}
	if !a.Interactive {
		return "", fmt.Errorf("missing --%s", flag)
	}
	answer, err := a.Ask(label+": ", false)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", flag, err)
	}
	if value = strings.TrimSpace(string(answer)); value == "" {
		return "", fmt.Errorf("missing --%s", flag)
	}
	return value, nil
}

// choose asks the user to pick one of options by number, on the terminal. The first is the default.
func (a App) choose(label string, options []string) (int, error) {
	if len(options) == 1 {
		return 0, nil
	}
	if !a.Interactive {
		return 0, fmt.Errorf("%s: %d choices and no terminal to ask on", label, len(options))
	}
	var menu strings.Builder
	menu.WriteString(label + "\n")
	for i, option := range options {
		fmt.Fprintf(&menu, "  %d) %s\n", i+1, option)
	}
	menu.WriteString("Choice [1]: ")
	answer, err := a.Ask(menu.String(), false)
	if err != nil {
		return 0, fmt.Errorf("read choice: %w", err)
	}
	text := strings.TrimSpace(string(answer))
	if text == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(text)
	if err != nil || n < 1 || n > len(options) {
		return 0, fmt.Errorf("choice %q is not between 1 and %d", text, len(options))
	}
	return n - 1, nil
}

// Init creates the database, with a new DBEK and a new interception CA. The backend decides what wraps
// the DBEK: a passphrase, or a FIDO2 key.
func (a App) Init(ctx context.Context, backend string) error {
	// Checked again by store.Create; this only saves typing a passphrase for nothing.
	if _, err := os.Stat(a.DBPath); err == nil {
		return fmt.Errorf("database %s already exists", a.DBPath)
	}
	if backend == "" {
		choice, err := a.choose("What wraps the master key?",
			[]string{"a passphrase", "a FIDO2 security key, with its PIN and a touch"})
		if err != nil {
			return err
		}
		backend = string([]store.Backend{store.BackendPassphrase, store.BackendFIDO2}[choice])
	}
	meta := store.Meta{Backend: store.Backend(backend)}
	kek, err := a.newWrappingKey(ctx, &meta)
	if err != nil {
		return err
	}
	defer clear(kek)
	dbek, err := crypto.RandomBytes(crypto.KeySize)
	if err != nil {
		return fmt.Errorf("generate DBEK: %w", err)
	}
	if meta.WrappedDBEK, err = crypto.Seal(kek, dbek, aadDBEK); err != nil {
		return fmt.Errorf("wrap DBEK: %w", err)
	}
	caCert, caKey, err := crypto.GenerateCA()
	if err != nil {
		return fmt.Errorf("generate CA: %w", err)
	}
	meta.CACert = caCert
	if meta.CAKey, err = crypto.Seal(dbek, caKey, aadCAKey); err != nil {
		return fmt.Errorf("seal CA key: %w", err)
	}
	if err := store.Create(ctx, a.DBPath, meta); err != nil {
		return fmt.Errorf("create database: %w", err)
	}
	return nil
}

// newWrappingKey derives the new key that wraps the DBEK of a new database and records in meta what wrappingKey
// will need: the Argon2 salt for a passphrase, the credential id and hmac salt for a FIDO2 key.
func (a App) newWrappingKey(ctx context.Context, meta *store.Meta) ([]byte, error) {
	switch meta.Backend {
	case store.BackendPassphrase:
		passphrase, err := a.Ask("New passphrase: ", true)
		if err != nil {
			return nil, fmt.Errorf("read passphrase: %w", err)
		}
		repeat, err := a.Ask("Repeat passphrase: ", true)
		if err != nil {
			return nil, fmt.Errorf("read passphrase: %w", err)
		}
		if len(passphrase) == 0 || !bytes.Equal(passphrase, repeat) {
			return nil, errors.New("passphrases are empty or do not match")
		}
		if meta.KDFSalt, err = crypto.RandomBytes(16); err != nil {
			return nil, fmt.Errorf("generate salt: %w", err)
		}
		return crypto.KeyFromPassphrase(passphrase, meta.KDFSalt), nil
	case store.BackendFIDO2:
		devices, err := fido2.ListDevices(ctx)
		if err != nil {
			return nil, err
		}
		names := make([]string, 0, len(devices))
		for _, d := range devices {
			names = append(names, d.Path+"  "+d.Description)
		}
		choice, err := a.choose("Which key?", names)
		if err != nil {
			return nil, err
		}
		if meta.Credential, err = fido2.Enroll(ctx, devices[choice].Path); err != nil {
			return nil, fmt.Errorf("enroll key: %w", err)
		}
		if meta.KDFSalt, err = crypto.RandomBytes(fido2.SaltSize); err != nil {
			return nil, fmt.Errorf("generate salt: %w", err)
		}
		return a.wrappingKey(ctx, *meta)
	default:
		return nil, fmt.Errorf("unknown backend %q (valid: %s, %s)", meta.Backend, store.BackendPassphrase, store.BackendFIDO2)
	}
}

// wrappingKey derives the key that wraps the DBEK from what meta recorded, asking the user or the key.
func (a App) wrappingKey(ctx context.Context, meta store.Meta) ([]byte, error) {
	switch meta.Backend {
	case store.BackendPassphrase:
		passphrase, err := a.Ask("Passphrase: ", true)
		if err != nil {
			return nil, fmt.Errorf("read passphrase: %w", err)
		}
		return crypto.KeyFromPassphrase(passphrase, meta.KDFSalt), nil
	case store.BackendFIDO2:
		secret, err := fido2.HMACSecret(ctx, meta.Credential, meta.KDFSalt)
		if err != nil {
			return nil, fmt.Errorf("ask key: %w", err)
		}
		defer clear(secret)
		return crypto.SubKey(secret, "dbek")
	default:
		return nil, fmt.Errorf("unknown backend %q", meta.Backend)
	}
}

// Import stores a secret and prints the stub to use in its place.
func (a App) Import(ctx context.Context, name, hosts string) error {
	name, err := a.fill(name, "name", "Secret name")
	if err != nil {
		return err
	}
	hosts, err = a.fill(hosts, "hosts", "Hosts it may be sent to, comma-separated")
	if err != nil {
		return err
	}
	// The URL parser gives each host the form that the proxy compares requests with.
	var bound []string
	for host := range strings.SplitSeq(hosts, ",") {
		host = strings.TrimSpace(host)
		u, err := url.Parse("https://" + host)
		if err != nil {
			return fmt.Errorf("parse host %q: %w", host, err)
		}
		if u.Host == "" || u.Host != host {
			return fmt.Errorf("host %q must be a host name, with an optional port", host)
		}
		bound = append(bound, store.HostOf(u))
	}
	_, dbek, err := a.unlock(ctx)
	if err != nil {
		return fmt.Errorf("unlock database: %w", err)
	}
	value, err := a.ReadSecret()
	if err != nil {
		return fmt.Errorf("read secret: %w", err)
	}
	// A piped secret ends in a newline, which is not valid in a header.
	stub, err := a.Store.AddSecret(ctx, dbek, store.KindStatic, name, bound, bytes.TrimRight(value, "\r\n"))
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
	if _, err := fmt.Fprintln(table, "NAME\tKIND\tCREATED (UTC)\tHOSTS\tSTUB"); err != nil {
		return fmt.Errorf("print header: %w", err)
	}
	for _, sec := range secrets {
		_, err := fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\n", sec.Name, sec.Kind, sec.CreatedAt, strings.Join(sec.Hosts, ","), sec.Stub)
		if err != nil {
			return fmt.Errorf("print secret: %w", err)
		}
	}
	if err := table.Flush(); err != nil {
		return fmt.Errorf("print table: %w", err)
	}
	return nil
}

// Login logs in to a provider in the browser, stores the login and prints how to give its stub to the tool.
func (a App) Login(ctx context.Context, name string) error {
	valid := slices.Sorted(maps.Keys(a.Providers))
	if name == "" {
		choice, err := a.choose("Which provider?", valid)
		if err != nil {
			return err
		}
		name = valid[choice]
	}
	provider, ok := a.Providers[name]
	if !ok {
		return fmt.Errorf("unknown provider %q (valid: %s)", name, strings.Join(valid, ", "))
	}
	// Asked first, so a wrong passphrase does not waste a login.
	_, dbek, err := a.unlock(ctx)
	if err != nil {
		return fmt.Errorf("unlock database: %w", err)
	}
	random, err := crypto.RandomBytes(64)
	if err != nil {
		return fmt.Errorf("generate login secrets: %w", err)
	}
	state := base64.RawURLEncoding.EncodeToString(random[:32])
	verifier := base64.RawURLEncoding.EncodeToString(random[32:])
	loginURL, err := provider.LoginURL(state, verifier)
	if err != nil {
		return fmt.Errorf("build login URL: %w", err)
	}
	if _, err := fmt.Fprintf(a.Out, "Open this page and approve the login:\n\n%s\n\n", loginURL); err != nil {
		return fmt.Errorf("print login URL: %w", err)
	}
	// The code is shown: it works once, and only together with the verifier, which never leaves this process.
	answer, err := a.Ask("Paste the code from the page, or the address of the page if it does not load: ", false)
	if err != nil {
		return fmt.Errorf("read code: %w", err)
	}
	pasted := strings.TrimSpace(string(answer))

	// A page shows the code as "code#state".
	code, pastedState, _ := strings.Cut(pasted, "#")
	// A redirect to this machine has the code and the state in its address.
	if strings.HasPrefix(pasted, "http") {
		redirect, err := url.Parse(pasted)
		if err != nil {
			return fmt.Errorf("parse pasted address: %w", err)
		}
		code = redirect.Query().Get("code")
		pastedState = redirect.Query().Get("state")
	}
	if pastedState != "" && pastedState != state {
		return errors.New("the code is from another login attempt")
	}

	client := &http.Client{Timeout: 30 * time.Second}
	login, err := provider.ExchangeCode(ctx, client, code, state, verifier)
	if err != nil {
		return fmt.Errorf("log in: %w", err)
	}
	value, err := json.Marshal(login)
	if err != nil {
		return fmt.Errorf("encode login: %w", err)
	}
	stub, err := a.Store.AddSecretOAuth(ctx, dbek, name, provider.Hosts, value)
	if err != nil {
		return fmt.Errorf("store login: %w", err)
	}
	setup, err := provider.Setup(stub, login)
	if err != nil {
		return fmt.Errorf("prepare setup: %w", err)
	}
	if _, err := fmt.Fprintf(a.Out, "Logged in. Run this to give the stub to the tool:\n\n%s\n", setup); err != nil {
		return fmt.Errorf("print setup: %w", err)
	}
	return nil
}

// Delete removes a secret. Its stub stops working.
func (a App) Delete(ctx context.Context, name string) error {
	name, err := a.fill(name, "name", "Secret name")
	if err != nil {
		return err
	}
	if err := a.Store.DeleteSecret(ctx, name); err != nil {
		return fmt.Errorf("delete %s: %w", name, err)
	}
	return nil
}

// CA prints the interception CA certificate that clients must trust.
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

// Serve unlocks the database and runs the proxy until it fails.
func (a App) Serve(ctx context.Context, listen string) error {
	// Locked before the passphrase is typed, so neither it nor the DBEK can be swapped out.
	slog.Info(harden.LockMemory())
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
	p := &proxy.Proxy{Store: a.Store, DBEK: dbek, AuditKey: auditKey, CA: ca, Ask: prompt.Ask, Providers: a.Providers}
	slog.Info("Listening", "addr", listen)
	server := &http.Server{Addr: listen, Handler: p.Handler()}
	if err := server.ListenAndServe(); err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}

// Logs prints the newest audit entries as stored, newest first. It does not check the chain.
func (a App) Logs(ctx context.Context, limit int) error {
	entries, err := a.Store.ListAudit(ctx, limit)
	if err != nil {
		return fmt.Errorf("load audit log: %w", err)
	}
	if err := a.printEntries(entries); err != nil {
		return fmt.Errorf("print audit log: %w", err)
	}
	return nil
}

// Audit checks the audit chain. It prints the entries that fail, and fails if there are any.
func (a App) Audit(ctx context.Context) error {
	_, dbek, err := a.unlock(ctx)
	if err != nil {
		return fmt.Errorf("unlock database: %w", err)
	}
	auditKey, err := crypto.SubKey(dbek, "audit")
	if err != nil {
		return fmt.Errorf("derive audit key: %w", err)
	}
	count, failed, err := a.Store.VerifyAudit(ctx, auditKey)
	if err != nil {
		return fmt.Errorf("verify audit log: %w", err)
	}
	if len(failed) == 0 {
		if _, err := fmt.Fprintf(a.Out, "%d entries, chain intact\n", count); err != nil {
			return fmt.Errorf("print result: %w", err)
		}
		return nil
	}
	if err := a.printEntries(failed); err != nil {
		return fmt.Errorf("print failed entries: %w", err)
	}
	return fmt.Errorf("%d of %d entries fail the chain check", len(failed), count)
}

// printEntries prints audit entries as a table.
func (a App) printEntries(entries []store.AuditEntry) error {
	table := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(table, "TIME (UTC)\tSECRET\tDECISION\tMETHOD\tURL"); err != nil {
		return fmt.Errorf("print header: %w", err)
	}
	for _, e := range entries {
		_, err := fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\n", e.At.Format(time.DateTime), e.Secret, e.Decision, e.Method, e.URL)
		if err != nil {
			return fmt.Errorf("print entry: %w", err)
		}
	}
	if err := table.Flush(); err != nil {
		return fmt.Errorf("print table: %w", err)
	}
	return nil
}

// unlock asks the backend for its key and returns the settings and the DBEK.
func (a App) unlock(ctx context.Context) (store.Meta, []byte, error) {
	meta, err := a.Store.GetMeta(ctx)
	if err != nil {
		return store.Meta{}, nil, fmt.Errorf("load meta: %w", err)
	}
	kek, err := a.wrappingKey(ctx, meta)
	if err != nil {
		return store.Meta{}, nil, err
	}
	defer clear(kek)
	dbek, err := crypto.Open(kek, meta.WrappedDBEK, aadDBEK)
	if err != nil {
		return store.Meta{}, nil, fmt.Errorf("unwrap DBEK (wrong passphrase or key?): %w", err)
	}
	return meta, dbek, nil
}

// readTTY reads one line from the terminal, so stdin stays free for a piped secret. A hidden line is not shown.
func readTTY(label string, isHidden bool) (_ []byte, err error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open terminal: %w", err)
	}
	defer func() { err = errors.Join(err, tty.Close()) }()
	if _, err := fmt.Fprint(tty, label); err != nil {
		return nil, fmt.Errorf("write prompt: %w", err)
	}
	if !isHidden {
		line, err := bufio.NewReader(tty).ReadBytes('\n')
		if err != nil {
			return nil, fmt.Errorf("read terminal: %w", err)
		}
		return line, nil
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

// readSecret reads from stdin, never from an argument: arguments show in ps and in shell history.
func readSecret() ([]byte, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return readTTY("Secret: ", true)
	}
	value, err := io.ReadAll(os.Stdin)
	if err != nil {
		return nil, fmt.Errorf("read stdin: %w", err)
	}
	return value, nil
}
