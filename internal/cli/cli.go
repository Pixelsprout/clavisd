// Package cli implements each clavisd command on top of the other packages.
package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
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
	"github.com/reznik99/clavisd/internal/vault"
)

// App runs the clavisd commands. Tests replace the terminal with their own functions.
type App struct {
	Version     string                                                                 // shown at startup
	DBPath      string                                                                 // database file
	Store       *store.Store                                                           // open database; every command except Init needs it
	Providers   map[string]oauth.Provider                                              // OAuth providers of the login command, by name
	MCPClient   *http.Client                                                           // optional HTTP client for MCP login
	ReadLine    func(ctx context.Context, label string, isHidden bool) ([]byte, error) // reads a response; a hidden answer is not shown
	Select      func(ctx context.Context, label string, options []string) (int, error) // selects an option by index
	ReadSecret  func() ([]byte, error)                                                 // reads the secret to import
	Out         io.Writer                                                              // where command output goes
	Err         io.Writer                                                              // where progress and diagnostics go
	Interactive bool                                                                   // a terminal is attached: missing flags are asked for
	Notify      func(text string) func()                                               // shows guidance until the returned function is called; nil uses Err
	GitHubApp   func(clientID string) oauth.GitHubApp                                  // nil uses oauth.NewGitHubApp
	Sleep       func(ctx context.Context, d time.Duration) error                       // waits between device-flow polls; nil waits on a timer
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
		DBPath:      path,
		Providers:   oauth.Providers,
		ReadLine:    readLine,
		Select:      selectOption,
		ReadSecret:  readSecret,
		Out:         os.Stdout,
		Err:         os.Stderr,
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
	v, err := vault.Open(dbek, nil, nil)
	if err != nil {
		return err
	}
	sealedKey, err := v.EncryptSecret(caKey, []byte(crypto.CAKeyAAD))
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
		choice, err := a.choose(ctx, "Which slot?", names)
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
	name, err := a.fill(ctx, name, "name", "Secret name")
	if err != nil {
		return err
	}
	hosts, err = a.fill(ctx, hosts, "hosts", "Hosts it may be sent to, comma-separated")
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
	if err := a.unlock(ctx); err != nil {
		return fmt.Errorf("unlock database: %w", err)
	}
	value, err := a.ReadSecret()
	if err != nil {
		return fmt.Errorf("read secret: %w", err)
	}
	// A piped secret ends in a newline, which is not valid in a header.
	stub, err := a.Store.AddSecret(ctx, store.KindStatic, name, bound, bytes.TrimRight(value, "\r\n"))
	if err != nil {
		return fmt.Errorf("add secret: %w", err)
	}
	if _, err := fmt.Fprintln(a.Out, stub); err != nil {
		return fmt.Errorf("print stub: %w", err)
	}
	return nil
}

// ListSecrets prints secret metadata. The stub is listed because it is not a secret.
func (a App) ListSecrets(ctx context.Context) error {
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
		choice, err := a.choose(ctx, "Which provider?", valid)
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
	if err := a.unlock(ctx); err != nil {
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
	callback, err := a.readLoginCallback(ctx, loginURL, provider.RedirectURL)
	if err != nil {
		return err
	}

	client := &http.Client{Timeout: 30 * time.Second}
	login, err := provider.ExchangeCode(ctx, client, callback.Get("code"), state, verifier)
	if err != nil {
		return fmt.Errorf("log in: %w", err)
	}
	value, err := json.Marshal(login)
	if err != nil {
		return fmt.Errorf("encode login: %w", err)
	}
	stub, err := a.Store.AddSecretOAuth(ctx, name, provider.Hosts, value)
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
	name, err = a.fill(ctx, name, "name", "MCP connection name")
	if err != nil {
		return err
	}
	if !regexp.MustCompile(`^[a-z0-9-]+$`).MatchString(name) {
		return errors.New("MCP name must contain only lowercase letters, digits, or hyphens")
	}
	if _, reserved := a.Providers[name]; reserved {
		return fmt.Errorf("name %q is reserved for agent login", name)
	}
	sec, err := a.Store.GetSecretByName(ctx, name)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("look up MCP name %q: %w", name, err)
	}
	if err == nil && sec.Kind != store.KindOAuth {
		return fmt.Errorf("name %q belongs to a static secret; choose another name for MCP login", name)
	}
	if err := a.unlock(ctx); err != nil {
		return fmt.Errorf("unlock database: %w", err)
	}
	client := a.MCPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	login, err := oauth.AuthorizeMCP(ctx, client, address, scope, a.readMCPCallback)
	if err != nil {
		return fmt.Errorf("log in: %w", err)
	}
	value, err := json.Marshal(login)
	if err != nil {
		return fmt.Errorf("encode login: %w", err)
	}
	stub, err := a.Store.AddSecretOAuth(ctx, name, []string{store.HostOf(server)}, value)
	if err != nil {
		return fmt.Errorf("store login: %w", err)
	}
	if _, err := fmt.Fprintf(a.Out, "Logged in. Give the stub to the tool:\n\n%s\n", mcpSetup(name, address, stub)); err != nil {
		return fmt.Errorf("print setup: %w", err)
	}
	return nil
}

// LoginGitHub logs in to a GitHub App as the user with the device flow, stores the login and prints how to give
// its stub to gh and git.
func (a App) LoginGitHub(ctx context.Context, name, clientID string) error {
	if name == "" {
		name = "github"
	}
	if !regexp.MustCompile(`^[a-z0-9-]+$`).MatchString(name) {
		return errors.New("GitHub login name must contain only lowercase letters, digits, or hyphens")
	}
	if _, reserved := a.Providers[name]; reserved {
		return fmt.Errorf("name %q is reserved for agent login", name)
	}
	sec, err := a.Store.GetSecretByName(ctx, name)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("look up GitHub login name %q: %w", name, err)
	}
	if err == nil && sec.Kind != store.KindOAuth {
		return fmt.Errorf("name %q belongs to a static secret; choose another name for GitHub login", name)
	}
	if err := a.unlock(ctx); err != nil {
		return fmt.Errorf("unlock database: %w", err)
	}
	app := oauth.NewGitHubApp(clientID)
	if a.GitHubApp != nil {
		app = a.GitHubApp(clientID)
	}
	sleep := a.Sleep
	if sleep == nil {
		sleep = sleepOrDone
	}
	client := &http.Client{Timeout: 30 * time.Second}
	code, err := app.RequestDeviceCode(ctx, client)
	if err != nil {
		return fmt.Errorf("log in: %w", err)
	}
	a.say("Open %s and enter the code %s", code.VerificationURI, code.UserCode)
	login, err := app.PollToken(ctx, client, code, sleep)
	if err != nil {
		return fmt.Errorf("log in: %w", err)
	}
	value, err := json.Marshal(login)
	if err != nil {
		return fmt.Errorf("encode login: %w", err)
	}
	stub, err := a.Store.AddSecretOAuth(ctx, name, oauth.GitHubHosts, value)
	if err != nil {
		return fmt.Errorf("store login: %w", err)
	}
	if _, err := fmt.Fprintf(a.Out, "Logged in. Run this in the sandbox:\n\n%s\n", oauth.GitHubSetup(stub)); err != nil {
		return fmt.Errorf("print setup: %w", err)
	}
	if login.RefreshToken == "" {
		a.say(`Warning: the app does not expire user tokens. Turn on "Expire user authorization tokens" in the GitHub App settings, then log in again.`)
	}
	return nil
}

// sleepOrDone waits for d, or returns early with the error of ctx.
func sleepOrDone(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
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
		choice, err := a.choose(ctx, "Which secret?", names)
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
func (a App) Serve(ctx context.Context, listen string, lockAfter time.Duration) error {
	// Locked before the passphrase is typed, so neither it nor the DBEK can be swapped to disk.
	if err := harden.LockMemory(); err != nil {
		slog.Debug("Memory not locked", "reason", err)
	} else {
		slog.Info("Memory locked")
	}
	// The database stays locked until the first connection, so nothing is asked at startup. The unlock is asked in dialogs
	a.ReadLine = func(_ context.Context, label string, _ bool) ([]byte, error) {
		return prompt.Password(label)
	}
	if lockAfter < 0 {
		return errors.New("--lock-after must be zero or positive")
	}
	a.Notify = prompt.Notice
	a.Err = slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn).Writer()
	p := &proxy.Proxy{Store: a.Store, LockAfter: lockAfter, Unlock: a.unlock, Approve: prompt.Approve, Providers: a.Providers}
	slog.Info("Clavis "+a.Version+" listening", "addr", listen)
	server := &http.Server{Addr: listen, Handler: p.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	if err := server.ListenAndServe(); err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	return nil
}

// ListAudit prints the newest audit entries as stored, newest first. It does not check the chain.
func (a App) ListAudit(ctx context.Context, limit int) error {
	entries, err := a.Store.ListAudit(ctx, limit)
	if err != nil {
		return fmt.Errorf("load audit log: %w", err)
	}
	if err := a.printEntries(entries); err != nil {
		return fmt.Errorf("print audit log: %w", err)
	}
	return nil
}

// VerifyAudit checks the audit chain. It prints the entries that fail, and fails if there are any.
func (a App) VerifyAudit(ctx context.Context) error {
	if err := a.unlock(ctx); err != nil {
		return fmt.Errorf("unlock database: %w", err)
	}
	count, failed, err := a.Store.VerifyAudit(ctx)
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

// newSlot wraps dbek under a new factor of the given backend, asked from the user or enrolled on a key.
// generate makes the passphrase instead of asking for it, and prints it once.
func (a App) newSlot(ctx context.Context, backend string, generate bool, dbek []byte, existing []store.Slot) (store.Slot, error) {
	if backend == "" {
		choice, err := a.choose(ctx, "What wraps the DBEK?", []string{"a passphrase", "a FIDO2 security key"})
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
		} else if passphrase, err = a.newPassphrase(ctx); err != nil {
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
		choice, err := a.choose(ctx, "Which key?", names)
		if err != nil {
			return store.Slot{}, err
		}
		device := devices[choice]
		slot.Label = device.Name
		if a.Interactive {
			// Two keys of one model look the same; a name tells them apart in slots.
			answer, err := a.ReadLine(ctx, "(Optional) Name for this key", false)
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
			choice, err := a.choose(ctx, "Unlock with", []string{"PIN + touch", "Touch only"})
			if err != nil {
				return store.Slot{}, err
			}
			slot.PIN = choice == 0
			// A key with a PIN may want it to make the credential, whatever the policy.
			if pin, err = a.ReadLine(ctx, "PIN for "+slot.Label, true); err != nil {
				return store.Slot{}, fmt.Errorf("read PIN: %w", err)
			}
			defer clear(pin)
		} else {
			a.say("%s has no PIN: touch only will unlock it", slot.Label)
		}
		touchPrompt := slot.Label + ": touch your security key"
		dismiss := a.notice(touchPrompt)
		slot.Credential, err = fido2.Enroll(ctx, device.Path, pin)
		dismiss()
		if err != nil {
			return store.Slot{}, fmt.Errorf("enroll key: %w", err)
		}
		if slot.Salt, err = crypto.RandomBytes(fido2.SaltSize); err != nil {
			return store.Slot{}, fmt.Errorf("generate salt: %w", err)
		}
		if kek, err = a.wrappingKey(ctx, slot, pin, touchPrompt); err != nil {
			return store.Slot{}, err
		}
	default:
		return store.Slot{}, fmt.Errorf("unknown backend %q (valid: %s, %s)", backend, store.BackendPassphrase, store.BackendFIDO2)
	}
	defer clear(kek)
	if slot.WrappedDBEK, err = crypto.Seal(kek, dbek, []byte(crypto.DBEKAAD)); err != nil {
		return store.Slot{}, fmt.Errorf("wrap DBEK: %w", err)
	}
	return slot, nil
}

// newPassphrase asks for a passphrase twice.
func (a App) newPassphrase(ctx context.Context) ([]byte, error) {
	passphrase, err := a.ReadLine(ctx, "New passphrase", true)
	if err != nil {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}
	repeat, err := a.ReadLine(ctx, "Repeat passphrase", true)
	if err != nil {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}
	if len(passphrase) == 0 || !bytes.Equal(passphrase, repeat) {
		return nil, errors.New("passphrases are empty or do not match")
	}
	return passphrase, nil
}

// wrappingKey rebuilds the key that wraps the DBEK of a slot, asking the user or the key.
func (a App) wrappingKey(ctx context.Context, slot store.Slot, pin []byte, touchPrompt string) ([]byte, error) {
	switch slot.Backend {
	case store.BackendPassphrase:
		passphrase, err := a.ReadLine(ctx, "Enter your passphrase to unlock the Clavis database", true)
		if err != nil {
			return nil, fmt.Errorf("read passphrase: %w", err)
		}
		return crypto.KeyFromPassphrase(passphrase, slot.Salt), nil
	case store.BackendFIDO2:
		device, err := fido2.DeviceWithCredential(ctx, slot.Credential)
		if err != nil {
			return nil, fmt.Errorf("find security key: %w", err)
		}
		if !slot.PIN {
			pin = nil
		} else if pin == nil {
			if pin, err = a.ReadLine(ctx, "Enter the PIN for "+slot.Label+" to unlock the Clavis database", true); err != nil {
				return nil, fmt.Errorf("read PIN: %w", err)
			}
			defer clear(pin)
		}
		dismiss := a.notice(touchPrompt)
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

// unlock opens the vault using an enrolled keyslot.
func (a App) unlock(ctx context.Context) error {
	slots, err := a.Store.Slots(ctx)
	if err != nil {
		return fmt.Errorf("load slots: %w", err)
	}
	meta, dbek, err := a.unlockWith(ctx, slots)
	if err != nil {
		return err
	}
	v, err := vault.Open(dbek, meta.CACert, meta.CAKey)
	if err != nil {
		return err
	}
	a.Store.SetVault(v)
	return nil
}

// unlockWith tries the FIDO2 slots first (skipped when no key answers) then the passphrase slot.
func (a App) unlockWith(ctx context.Context, slots []store.Slot) (store.Meta, []byte, error) {
	meta, err := a.Store.GetMeta(ctx)
	if err != nil {
		return store.Meta{}, nil, fmt.Errorf("load meta: %w", err)
	}
	var failure error
	for _, backend := range []store.Backend{store.BackendFIDO2, store.BackendPassphrase} {
		for _, slot := range slots {
			if slot.Backend != backend {
				continue
			}
			if failure != nil {
				a.say("%v", failure)
			}
			kek, err := a.wrappingKey(ctx, slot, nil, "Touch "+slot.Label+" to unlock the Clavis database")
			if err != nil {
				failure = fmt.Errorf("slot %d (%s): %w", slot.ID, slot.Label, err)
				continue
			}
			dbek, err := crypto.Open(kek, slot.WrappedDBEK, []byte(crypto.DBEKAAD))
			clear(kek)
			if err != nil {
				failure = fmt.Errorf("slot %d (%s): wrong passphrase or key: %w", slot.ID, slot.Label, err)
				continue
			}
			return meta, dbek, nil
		}
	}
	if failure == nil {
		failure = errors.New("no slots available to unlock the database")
	}
	return store.Meta{}, nil, failure
}

// readMCPCallback receives the browser response. The SDK also validates state and issuer.
func (a App) readMCPCallback(ctx context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
	query, err := a.readLoginCallback(ctx, args.URL, oauth.MCPRedirectURL)
	if err != nil {
		return nil, err
	}
	return &auth.AuthorizationResult{Code: query.Get("code"), State: query.Get("state"), Iss: query.Get("iss")}, nil
}

// readLoginCallback accepts a pasted authorization response, or a browser callback that stops the terminal read.
func (a App) readLoginCallback(ctx context.Context, loginURL, redirectURL string) (url.Values, error) {
	login, err := url.Parse(loginURL)
	if err != nil {
		return nil, fmt.Errorf("parse login URL: %w", err)
	}
	redirect, err := url.Parse(redirectURL)
	if err != nil {
		return nil, fmt.Errorf("parse callback URL: %w", err)
	}
	state := login.Query().Get("state")
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	authorizationResponse := make(chan url.Values, 1)

	// Bind before showing the URL. A busy port leaves paste input available.
	var listener net.Listener
	host := redirect.Hostname()
	if redirect.Scheme == "http" && (host == "localhost" || net.ParseIP(host).IsLoopback()) {
		listener, err = new(net.ListenConfig).Listen(ctx, "tcp", redirect.Host)
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		a.say("Callback port unavailable (%v). Paste the code or callback URL after approving login.", err)
	}
	if listener != nil {
		defer func() { _ = listener.Close() }()
		server := &http.Server{
			Handler:           receiveLoginCallback(redirect, state, authorizationResponse, cancel),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
		}
		defer func() {
			shutdownCtx, stop := context.WithTimeout(context.Background(), time.Second)
			defer stop()
			if err := server.Shutdown(shutdownCtx); err != nil {
				_ = server.Close()
			}
		}()
		go func() {
			if err := server.Serve(listener); !errors.Is(err, http.ErrServerClosed) {
				a.say("Callback server stopped (%v). Paste the code or callback URL to continue.", err)
			}
		}()
	}
	a.say("Open this page and approve the login:\n\n%s\n\nWaiting for the browser callback... You can also paste below.", loginURL)
	query, err := a.readLoginPaste(ctx, redirect, state)
	select {
	case query = <-authorizationResponse:
		err = nil // the callback cancelled the terminal read
	default:
	}
	if err == nil && query.Get("error") != "" {
		err = errors.New("authorization failed; run login again")
	}
	return query, err
}

// readLoginPaste accepts a code, code#state, or the full callback URL from the browser.
func (a App) readLoginPaste(ctx context.Context, redirect *url.URL, state string) (url.Values, error) {
	answer, err := a.ReadLine(ctx, "Paste the code or complete callback URL from the browser", false)
	if err != nil {
		return nil, fmt.Errorf("read code: %w", err)
	}
	response := strings.TrimSpace(string(answer))
	var query url.Values
	if strings.HasPrefix(response, "http") {
		callback, err := url.Parse(response)
		if err != nil || callback.Scheme != redirect.Scheme || callback.Host != redirect.Host || callback.Path != redirect.Path || callback.User != nil {
			return nil, errors.New("the callback URL does not match this login")
		}
		query, err = url.ParseQuery(callback.RawQuery)
		if err != nil {
			return nil, errors.New("invalid callback query")
		}
	} else {
		code, pastedState, hasState := strings.Cut(response, "#")
		if !hasState {
			pastedState = state // a bare code has no state to check; the exchange still uses PKCE
		}
		query = url.Values{"code": {code}, "state": {pastedState}}
	}
	return query, validateLoginResponse(query, state)
}

// validateLoginResponse checks the fields shared by browser callbacks and pasted responses.
func validateLoginResponse(query url.Values, state string) error {
	for _, field := range []string{"code", "state", "iss", "error"} {
		if len(query[field]) > 1 {
			return fmt.Errorf("duplicate %s in authorization response", field)
		}
	}
	if state == "" || query.Get("state") != state {
		return errors.New("missing state or response from another login attempt")
	}
	if query.Get("code") == "" && query.Get("error") == "" {
		return errors.New("authorization response has no code")
	}
	return nil
}

// receiveLoginCallback sends the browser's authorization response directly and stops the terminal read.
func receiveLoginCallback(redirect *url.URL, state string, authorizationResponse chan<- url.Values, cancel context.CancelFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if r.Method != http.MethodGet || r.Host != redirect.Host || r.URL.Path != redirect.Path {
			http.NotFound(w, r)
			return
		}
		query, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || validateLoginResponse(query, state) != nil {
			http.Error(w, "Invalid login callback. Return to the authorization page.", http.StatusBadRequest)
			return
		}
		select {
		case authorizationResponse <- query:
			cancel()
		default:
		}
		if query.Get("error") != "" {
			http.Error(w, "Authorization failed. Return to the terminal.", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = fmt.Fprint(w, "<!doctype html><title>Clavis</title><h1>Authorization received</h1><p>You can close this tab and return to the terminal.</p>")
	})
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
