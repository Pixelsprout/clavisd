// Package cli implements each clavisd command on top of the other packages.
package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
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
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"golang.org/x/term"

	"github.com/reznik99/clavisd/internal/crypto"
	"github.com/reznik99/clavisd/internal/fido2"
	"github.com/reznik99/clavisd/internal/harden"
	"github.com/reznik99/clavisd/internal/oauth"
	"github.com/reznik99/clavisd/internal/prompt"
	"github.com/reznik99/clavisd/internal/proxy"
	"github.com/reznik99/clavisd/internal/store"
)

var (
	aadDBEK  = []byte("dbek")   // associated data that marks a sealed blob as the DBEK
	aadCAKey = []byte("ca-key") // associated data that marks a sealed blob as the CA key
)

// App runs the clavisd commands. Tests replace the terminal with their own functions.
type App struct {
	Version     string                                            // shown at startup
	DBPath      string                                            // database file
	Store       *store.Store                                      // open database; every command except Init needs it
	Providers   map[string]oauth.Provider                         // OAuth providers of the login command, by name
	MCPClient   *http.Client                                      // optional HTTP client for MCP login
	Ask         func(label string, isHidden bool) ([]byte, error) // asks on the terminal; a hidden answer is not shown
	ReadSecret  func() ([]byte, error)                            // reads the secret to import
	Out         io.Writer                                         // where command output goes
	Interactive bool                                              // a terminal is attached: missing flags are asked for
	Notify      func(text string) func()                          // shows guidance until the returned function is called; nil means stderr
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

// Init creates the database: a new DBEK, a new interception CA, and the first slot.
func (a App) Init(ctx context.Context, backend string) error {
	// Checked again by store.Create; this only saves asking for a factor for nothing.
	if _, err := os.Stat(a.DBPath); err == nil {
		return fmt.Errorf("database %s already exists", a.DBPath)
	}
	dbek, err := crypto.RandomBytes(crypto.KeySize)
	if err != nil {
		return fmt.Errorf("generate DBEK: %w", err)
	}
	slot, err := a.newSlot(ctx, backend, false, dbek, nil)
	if err != nil {
		return err
	}
	caCert, caKey, err := crypto.GenerateCA()
	if err != nil {
		return fmt.Errorf("generate CA: %w", err)
	}
	sealedKey, err := crypto.Seal(dbek, caKey, aadCAKey)
	if err != nil {
		return fmt.Errorf("seal CA key: %w", err)
	}
	if err := store.Create(ctx, a.DBPath, store.Meta{CACert: caCert, CAKey: sealedKey}, slot); err != nil {
		return fmt.Errorf("create database: %w", err)
	}
	return nil
}

// Enroll adds a slot: the DBEK wrapped under one more factor, which then opens the database too.
func (a App) Enroll(ctx context.Context, backend string, generate bool) error {
	slots, err := a.Store.Slots(ctx)
	if err != nil {
		return fmt.Errorf("load slots: %w", err)
	}
	_, dbek, err := a.unlockWith(ctx, slots)
	if err != nil {
		return err
	}
	slot, err := a.newSlot(ctx, backend, generate, dbek, slots)
	if err != nil {
		return err
	}
	id, err := a.Store.AddSlot(ctx, slot)
	if err != nil {
		return fmt.Errorf("store slot: %w", err)
	}
	if _, err := fmt.Fprintf(a.Out, "Enrolled slot %d: %s\n", id, slot.Label); err != nil {
		return fmt.Errorf("print slot: %w", err)
	}
	return nil
}

// Slots prints the slots as a table.
func (a App) Slots(ctx context.Context) error {
	slots, err := a.Store.Slots(ctx)
	if err != nil {
		return fmt.Errorf("load slots: %w", err)
	}
	table := tabwriter.NewWriter(a.Out, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(table, "ID\tBACKEND\tLABEL\tCREATED (UTC)"); err != nil {
		return fmt.Errorf("print header: %w", err)
	}
	for _, sl := range slots {
		if _, err := fmt.Fprintf(table, "%d\t%s\t%s\t%s\n", sl.ID, sl.Backend, sl.Label, sl.CreatedAt); err != nil {
			return fmt.Errorf("print slot: %w", err)
		}
	}
	if err := table.Flush(); err != nil {
		return fmt.Errorf("print table: %w", err)
	}
	return nil
}

// Revoke removes a slot once another slot has opened the database, which proves it stays openable.
func (a App) Revoke(ctx context.Context, id int64) error {
	slots, err := a.Store.Slots(ctx)
	if err != nil {
		return fmt.Errorf("load slots: %w", err)
	}
	if id == 0 {
		names := make([]string, 0, len(slots))
		for _, sl := range slots {
			names = append(names, fmt.Sprintf("%d  %s  %s", sl.ID, sl.Backend, sl.Label))
		}
		choice, err := a.choose("Which slot?", names)
		if err != nil {
			return err
		}
		id = slots[choice].ID
	}
	others := slices.DeleteFunc(slices.Clone(slots), func(sl store.Slot) bool { return sl.ID == id })
	if len(others) == len(slots) {
		return fmt.Errorf("no slot %d (see slot list)", id)
	}
	if len(others) == 0 {
		return errors.New("the last slot cannot be revoked")
	}
	if _, _, err := a.unlockWith(ctx, others); err != nil {
		return err
	}
	if err := a.Store.DeleteSlot(ctx, id); err != nil {
		return fmt.Errorf("revoke slot %d: %w", id, err)
	}
	return nil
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

// Login logs in to an agent provider in the browser, stores the login and prints how to give its stub to the tool.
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
	setup, err := provider.Setup(ctx, client, stub, login)
	if err != nil {
		return fmt.Errorf("prepare setup: %w", err)
	}
	if _, err := fmt.Fprintf(a.Out, "Logged in. Run this to give the stub to the tool:\n\n%s\n", setup); err != nil {
		return fmt.Errorf("print setup: %w", err)
	}
	return nil
}

// LoginMCP logs in to an MCP server in the browser, stores the login and prints how to give its stub to the tool.
func (a App) LoginMCP(ctx context.Context, name, address, scope string) error {
	server, err := url.Parse(address)
	if err != nil || server.Scheme != "https" || server.Hostname() == "" || server.User != nil || server.Fragment != "" {
		return errors.New("MCP URL must use HTTPS, with no user information or fragment")
	}
	name, err = a.fill(name, "name", "MCP connection name")
	if err != nil {
		return err
	}
	if !regexp.MustCompile(`^[a-z0-9-]+$`).MatchString(name) {
		return errors.New("MCP name must contain only lowercase letters, digits, or hyphens")
	}
	if _, reserved := oauth.Providers[name]; reserved {
		return fmt.Errorf("name %q is reserved for agent login", name)
	}
	sec, err := a.Store.GetSecretByName(ctx, name)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err == nil && sec.Kind != store.KindOAuth {
		return fmt.Errorf("name %q belongs to a static secret; choose another name for MCP login", name)
	}
	_, dbek, err := a.unlock(ctx)
	if err != nil {
		return fmt.Errorf("unlock database: %w", err)
	}
	client := a.MCPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	login, err := oauth.AuthorizeMCP(ctx, client, address, scope, a.readMCPCallback)
	if err != nil {
		return err
	}
	value, err := json.Marshal(login)
	if err != nil {
		return fmt.Errorf("encode login: %w", err)
	}
	stub, err := a.Store.AddSecretOAuth(ctx, dbek, name, []string{store.HostOf(server)}, value)
	if err != nil {
		return fmt.Errorf("store login: %w", err)
	}
	_, err = fmt.Fprintf(a.Out, "Logged in. Give the stub to the tool:\n\n%s\n", mcpSetup(name, address, stub))
	return err
}

// keys unlocks the database and derives what the proxy needs from it.
func (a App) keys(ctx context.Context) (dbek, auditKey []byte, ca tls.Certificate, err error) {
	meta, dbek, err := a.unlock(ctx)
	if err != nil {
		return nil, nil, tls.Certificate{}, fmt.Errorf("unlock database: %w", err)
	}
	caKey, err := crypto.Open(dbek, meta.CAKey, aadCAKey)
	if err != nil {
		return nil, nil, tls.Certificate{}, fmt.Errorf("decrypt CA key: %w", err)
	}
	if ca, err = tls.X509KeyPair(meta.CACert, caKey); err != nil {
		return nil, nil, tls.Certificate{}, fmt.Errorf("load CA: %w", err)
	}
	if auditKey, err = crypto.SubKey(dbek, "audit"); err != nil {
		return nil, nil, tls.Certificate{}, fmt.Errorf("derive audit key: %w", err)
	}
	return dbek, auditKey, ca, nil
}

// Delete removes a secret. Its stub stops working.
func (a App) Delete(ctx context.Context, name string) error {
	if name == "" {
		secrets, err := a.Store.ListSecrets(ctx)
		if err != nil {
			return fmt.Errorf("list secrets: %w", err)
		}
		if len(secrets) == 0 {
			return errors.New("no secrets to delete")
		}
		names := make([]string, 0, len(secrets))
		for _, sec := range secrets {
			names = append(names, sec.Name+"  "+strings.Join(sec.Hosts, ","))
		}
		choice, err := a.choose("Which secret?", names)
		if err != nil {
			return err
		}
		name = secrets[choice].Name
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
	if err := harden.LockMemory(); err != nil {
		// Debug: where swap is encrypted or in RAM, as on macOS and Fedora, nothing is lost.
		slog.Debug("Memory not locked", "reason", err)
	} else {
		slog.Info("Memory locked")
	}
	// The database stays locked until the first connection, so nothing is asked at startup. The unlock is
	// asked in dialogs: by then nobody is watching the terminal serve was started from, if it had one.
	a.Ask = func(label string, _ bool) ([]byte, error) { return prompt.Password(strings.TrimSuffix(label, ": ")) }
	a.Notify = prompt.Notice
	p := &proxy.Proxy{Store: a.Store, Unlock: a.keys, Ask: prompt.Ask, Providers: a.Providers}
	slog.Info("Clavis "+a.Version+" listening", "addr", listen)
	server := &http.Server{Addr: listen, Handler: p.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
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

// --- helpers ---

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
	if !a.Interactive {
		// A script gets the only option; with more it has to say which, so it is told how.
		if len(options) == 1 {
			return 0, nil
		}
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

// newSlot wraps dbek under a new factor of the given backend, asked from the user or enrolled on a key.
// generate makes the passphrase instead of asking for it, and prints it once.
func (a App) newSlot(ctx context.Context, backend string, generate bool, dbek []byte, existing []store.Slot) (store.Slot, error) {
	if backend == "" {
		choice, err := a.choose("What wraps the master key?", []string{"a passphrase", "a FIDO2 security key"})
		if err != nil {
			return store.Slot{}, err
		}
		backend = string([]store.Backend{store.BackendPassphrase, store.BackendFIDO2}[choice])
	}
	slot := store.Slot{Backend: store.Backend(backend)}
	var kek []byte
	var err error
	switch slot.Backend {
	case store.BackendPassphrase:
		if slices.ContainsFunc(existing, func(sl store.Slot) bool { return sl.Backend == store.BackendPassphrase }) {
			return store.Slot{}, errors.New("a passphrase slot exists already")
		}
		var passphrase []byte
		if generate {
			// 26 characters of base32, 130 bits: the backup for a user with one key.
			passphrase = []byte(rand.Text())
			if _, err := fmt.Fprintf(a.Out, "Recovery passphrase, shown once:\n\n  %s\n\n", passphrase); err != nil {
				return store.Slot{}, fmt.Errorf("print passphrase: %w", err)
			}
		} else if passphrase, err = a.newPassphrase(); err != nil {
			return store.Slot{}, err
		}
		slot.Label = "passphrase"
		if slot.Salt, err = crypto.RandomBytes(16); err != nil {
			return store.Slot{}, fmt.Errorf("generate salt: %w", err)
		}
		kek = crypto.KeyFromPassphrase(passphrase, slot.Salt)
	case store.BackendFIDO2:
		devices, err := fido2.ListDevices(ctx)
		if err != nil {
			return store.Slot{}, err
		}
		names := make([]string, 0, len(devices))
		for _, d := range devices {
			names = append(names, d.Name+"  "+d.Description+"  "+d.Path)
		}
		choice, err := a.choose("Which key?", names)
		if err != nil {
			return store.Slot{}, err
		}
		device := devices[choice]
		slot.Label = device.Name
		if a.Interactive {
			// Two keys of one model look the same; a name tells them apart in slots.
			answer, err := a.Ask("(Optional) Name for this key: ", false)
			if err != nil {
				return store.Slot{}, fmt.Errorf("read name: %w", err)
			}
			if name := strings.TrimSpace(string(answer)); name != "" {
				slot.Label = name
			}
		}
		// The unlock policy is fixed at enrolment: the secret differs with and without the PIN.
		var pin []byte
		if device.PIN {
			choice, err := a.choose("Unlock with", []string{"PIN + touch", "Touch only"})
			if err != nil {
				return store.Slot{}, err
			}
			slot.PIN = choice == 0
			// A key with a PIN may want it to make the credential, whatever the policy.
			if pin, err = a.Ask("PIN for "+slot.Label+": ", true); err != nil {
				return store.Slot{}, fmt.Errorf("read PIN: %w", err)
			}
			defer clear(pin)
		} else {
			say("%s has no PIN: touch only will unlock it", slot.Label)
		}
		dismiss := a.notice(slot.Label + ": touch your security key")
		slot.Credential, err = fido2.Enroll(ctx, device.Path, pin)
		dismiss()
		if err != nil {
			return store.Slot{}, fmt.Errorf("enroll key: %w", err)
		}
		if slot.Salt, err = crypto.RandomBytes(fido2.SaltSize); err != nil {
			return store.Slot{}, fmt.Errorf("generate salt: %w", err)
		}
		if kek, err = a.wrappingKey(ctx, slot, pin); err != nil {
			return store.Slot{}, err
		}
	default:
		return store.Slot{}, fmt.Errorf("unknown backend %q (valid: %s, %s)", backend, store.BackendPassphrase, store.BackendFIDO2)
	}
	defer clear(kek)
	if slot.WrappedDBEK, err = crypto.Seal(kek, dbek, aadDBEK); err != nil {
		return store.Slot{}, fmt.Errorf("wrap DBEK: %w", err)
	}
	return slot, nil
}

// newPassphrase asks for a passphrase twice.
func (a App) newPassphrase() ([]byte, error) {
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
	return passphrase, nil
}

// wrappingKey rebuilds the key that wraps the DBEK of a slot, asking the user or the key.
func (a App) wrappingKey(ctx context.Context, slot store.Slot, pin []byte) ([]byte, error) {
	switch slot.Backend {
	case store.BackendPassphrase:
		passphrase, err := a.Ask("Passphrase: ", true)
		if err != nil {
			return nil, fmt.Errorf("read passphrase: %w", err)
		}
		return crypto.KeyFromPassphrase(passphrase, slot.Salt), nil
	case store.BackendFIDO2:
		// Said before the guidance, so an absent key reads as what it is and the next slot gets its turn.
		device, err := fido2.DeviceWithCredential(ctx, slot.Credential)
		if err != nil {
			say("%s: %v", slot.Label, err)
			return nil, err
		}
		if !slot.PIN {
			pin = nil
		} else if pin == nil {
			if pin, err = a.Ask("PIN for "+slot.Label+": ", true); err != nil {
				return nil, fmt.Errorf("read PIN: %w", err)
			}
			defer clear(pin)
		}
		dismiss := a.notice(slot.Label + ": touch your security key")
		secret, err := fido2.HMACSecret(ctx, device, slot.Credential, slot.Salt, pin)
		dismiss()
		if err != nil {
			return nil, fmt.Errorf("ask key: %w", err)
		}
		defer clear(secret)
		return crypto.SubKey(secret, "dbek")
	default:
		return nil, fmt.Errorf("unknown backend %q", slot.Backend)
	}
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

// unlock opens the database with any slot and returns the settings and the DBEK.
func (a App) unlock(ctx context.Context) (store.Meta, []byte, error) {
	slots, err := a.Store.Slots(ctx)
	if err != nil {
		return store.Meta{}, nil, fmt.Errorf("load slots: %w", err)
	}
	return a.unlockWith(ctx, slots)
}

// unlockWith tries the FIDO2 slots first, which need no typing and are skipped when no key answers, then
// the passphrase slot.
func (a App) unlockWith(ctx context.Context, slots []store.Slot) (store.Meta, []byte, error) {
	meta, err := a.Store.GetMeta(ctx)
	if err != nil {
		return store.Meta{}, nil, fmt.Errorf("load meta: %w", err)
	}
	var failures []error
	for _, backend := range []store.Backend{store.BackendFIDO2, store.BackendPassphrase} {
		for _, slot := range slots {
			if slot.Backend != backend {
				continue
			}
			kek, err := a.wrappingKey(ctx, slot, nil)
			if err != nil {
				failures = append(failures, fmt.Errorf("slot %d (%s): %w", slot.ID, slot.Label, err))
				continue
			}
			dbek, err := crypto.Open(kek, slot.WrappedDBEK, aadDBEK)
			clear(kek)
			if err != nil {
				failures = append(failures, fmt.Errorf("slot %d (%s): wrong passphrase or key", slot.ID, slot.Label))
				continue
			}
			return meta, dbek, nil
		}
	}
	return store.Meta{}, nil, fmt.Errorf("unlock: %w", errors.Join(failures...))
}

// say prints a line for the user on stderr, so stdout stays what a command outputs.
func say(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
}

// notice shows text until the returned function is called: on stderr, or through Notify when set.
func (a App) notice(text string) func() {
	if a.Notify == nil {
		say("%s", text)
		return func() {}
	}
	return a.Notify(text)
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

// readMCPCallback asks for the browser's final URL; no local HTTP server is started.
// The SDK validates state and issuer after this function returns.
func (a App) readMCPCallback(_ context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
	if _, err := fmt.Fprintf(a.Out, "Open this page and approve the login:\n\n%s\n\n", args.URL); err != nil {
		return nil, err
	}
	answer, err := a.Ask("The localhost callback page will not load. Paste its complete address from the browser: ", false)
	if err != nil {
		return nil, err
	}
	callback, err := url.Parse(strings.TrimSpace(string(answer)))
	if err != nil || callback.Scheme+"://"+callback.Host+callback.Path != oauth.MCPRedirectURL || callback.User != nil || callback.Fragment != "" {
		return nil, errors.New("paste the complete MCP callback address from the browser")
	}
	query := callback.Query()
	if query.Get("error") != "" || query.Get("code") == "" {
		return nil, errors.New("MCP authorization failed or returned no code")
	}
	return &auth.AuthorizationResult{Code: query.Get("code"), State: query.Get("state"), Iss: query.Get("iss")}, nil
}

// mcpSetup prints additions to the client's existing configuration, never real credentials.
func mcpSetup(name, address, stub string) string {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
	return fmt.Sprintf(`Claude Code:
claude mcp add -s user --transport http %s %s --header %s

Codex: add to ~/.codex/config.toml
[mcp_servers.%s]
url = %q
http_headers = { Authorization = %q }

OpenCode v2: merge into opencode.json
{"mcp":{"servers":{%q:{"type":"remote","url":%q,"oauth":false,"headers":{"Authorization":%q}}}}}

The clients must trust the Clavis CA and use the Clavis HTTPS proxy.
`, name, quote(address), quote("Authorization: Bearer "+stub),
		name, address, "Bearer "+stub, name, address, "Bearer "+stub)
}
