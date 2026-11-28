// Package store owns the SQLite database: metadata, secrets and the audit log.
package store

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"github.com/reznik99/clavisd/internal/crypto"
)

const (
	// BackendPassphrase derives the master key from a passphrase that the user types.
	BackendPassphrase Backend = "passphrase"

	// BackendFIDO2 derives the master key from the hmac-secret of a FIDO2 security key.
	BackendFIDO2 Backend = "fido2"

	KindStatic Kind = "static" // a secret that the user imported, such as an API key
	KindOAuth  Kind = "oauth"  // a token that the proxy took from an OAuth login

	// schema is applied once, by Create.
	schema = `
CREATE TABLE meta (
	ca_cert BLOB NOT NULL,
	ca_key  BLOB NOT NULL
);
CREATE TABLE slots (
	id           INTEGER PRIMARY KEY AUTOINCREMENT,
	backend      TEXT NOT NULL,
	label        TEXT NOT NULL,
	salt         BLOB NOT NULL,
	credential   BLOB NOT NULL,
	pin          INTEGER NOT NULL DEFAULT 1,
	wrapped_dbek BLOB NOT NULL,
	created_at   TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE secrets (
	name       TEXT PRIMARY KEY,
	stub       TEXT NOT NULL UNIQUE,
	hosts      TEXT NOT NULL,
	sealed     BLOB NOT NULL,
	created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
	kind       TEXT NOT NULL DEFAULT 'static'
);
CREATE TABLE audit (
	id    INTEGER PRIMARY KEY AUTOINCREMENT,
	entry TEXT NOT NULL,
	mac   BLOB NOT NULL
);`
)

var (
	// ErrNotFound means that no secret has the given stub or name.
	ErrNotFound = errors.New("not found")

	// StubPattern matches every stub that AddSecret creates.
	StubPattern = regexp.MustCompile(`clavis_stub_[a-z0-9-]+_[0-9a-f]{16}`)

	// namePattern keeps a secret name safe to put inside a stub.
	namePattern = regexp.MustCompile(`^[a-z0-9-]+$`)
)

// Backend names the way the master key is obtained.
type Backend string

// Kind tells an imported secret from an OAuth token, so a login can never replace an imported secret.
type Kind string

// Meta is the single row of settings.
type Meta struct {
	CACert []byte // interception CA certificate, PEM
	CAKey  []byte // interception CA key, PEM, sealed with the DBEK
}

// Slot is one way to unlock the database: the DBEK wrapped under the key of one factor. Any slot opens
// the database; a second one is the backup.
type Slot struct {
	ID          int64
	Backend     Backend // how the wrapping key is obtained
	Label       string  // what the user called the factor
	Salt        []byte  // for the key derivation: Argon2 for a passphrase, hmac-secret for a FIDO2 key
	Credential  []byte  // FIDO2 credential id; empty for a passphrase
	PIN         bool    // the FIDO2 key is asked for its PIN, not just a touch
	WrappedDBEK []byte  // database key, sealed with the wrapping key
	CreatedAt   string  // UTC, set by SQLite
}

// Secret is one stored credential. Its value stays sealed until Decrypt.
type Secret struct {
	Name      string   // unique name
	Stub      string   // what a client holds in place of the value
	Hosts     []string // where the value may be sent: hosts, or the token URL of a refresh token
	CreatedAt string   // UTC, set by SQLite
	Kind      Kind     // imported secret or OAuth token
	sealed    []byte   // the value, encrypted with the DBEK
}

// AuditEntry records one decision about one use of a secret.
type AuditEntry struct {
	At       time.Time `json:"at"`       // time of the decision, UTC
	Secret   string    `json:"secret"`   // name of the secret
	Method   string    `json:"method"`   // HTTP method of the request
	URL      string    `json:"url"`      // where the request went
	Decision string    `json:"decision"` // what the user or the proxy decided
}

// Store is an open database.
type Store struct {
	db      *sql.DB    // SQLite connection pool
	auditMu sync.Mutex // one audit append at a time, so the chain cannot fork
}

// HostOf returns the host of a URL in the form that secrets are bound to: lower case, no default port.
func HostOf(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" && port != "443" {
		host = net.JoinHostPort(host, port)
	}
	return host
}

// Create makes a new database that holds m and its first slot. It fails if the file exists.
func Create(ctx context.Context, path string, m Meta, first Slot) (err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create database directory: %w", err)
	}
	// O_EXCL: overwriting a database destroys its wrapped DBEK and every secret.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create database file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close database file: %w", err)
	}
	s, err := Open(path)
	if err != nil {
		return fmt.Errorf("open new database: %w", err)
	}
	defer func() { err = errors.Join(err, s.Close()) }()
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("create schema: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO meta VALUES (?, ?)`, m.CACert, m.CAKey); err != nil {
		return fmt.Errorf("insert meta: %w", err)
	}
	if _, err := s.AddSlot(ctx, first); err != nil {
		return fmt.Errorf("insert first slot: %w", err)
	}
	return nil
}

// Open opens a database that Create made.
func Open(path string) (*Store, error) {
	if _, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("find database (run `clavisd init` first): %w", err)
	}
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	return &Store{db: db}, nil
}

// Close releases the database.
func (s *Store) Close() error {
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("close database: %w", err)
	}
	return nil
}

// GetMeta returns the settings.
func (s *Store) GetMeta(ctx context.Context) (Meta, error) {
	var m Meta
	err := s.db.QueryRowContext(ctx, `SELECT ca_cert, ca_key FROM meta`).Scan(&m.CACert, &m.CAKey)
	if err != nil {
		return Meta{}, fmt.Errorf("read meta: %w", err)
	}
	return m, nil
}

// Slots returns every slot, oldest first.
func (s *Store) Slots(ctx context.Context) (slots []Slot, err error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, backend, label, salt, credential, pin, wrapped_dbek, created_at FROM slots ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("query slots: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var sl Slot
		if err := rows.Scan(&sl.ID, &sl.Backend, &sl.Label, &sl.Salt, &sl.Credential, &sl.PIN, &sl.WrappedDBEK, &sl.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan slot: %w", err)
		}
		slots = append(slots, sl)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read slots: %w", err)
	}
	return slots, nil
}

// AddSlot stores a slot and returns its id.
func (s *Store) AddSlot(ctx context.Context, sl Slot) (int64, error) {
	// A nil slice would bind as NULL, and the column is NOT NULL.
	if sl.Credential == nil {
		sl.Credential = []byte{}
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO slots (backend, label, salt, credential, pin, wrapped_dbek) VALUES (?, ?, ?, ?, ?, ?)`,
		sl.Backend, sl.Label, sl.Salt, sl.Credential, sl.PIN, sl.WrappedDBEK)
	if err != nil {
		return 0, fmt.Errorf("insert slot: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("slot id: %w", err)
	}
	return id, nil
}

// DeleteSlot removes a slot. The last slot stays: without it the database could never be opened again.
func (s *Store) DeleteSlot(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM slots WHERE id = ? AND (SELECT COUNT(*) FROM slots) > 1`, id)
	if err != nil {
		return fmt.Errorf("delete slot: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("count deleted slots: %w", err)
	} else if n == 0 {
		return fmt.Errorf("slot %d is missing or the last one", id)
	}
	return nil
}

// AddSecret stores a new secret and returns its stub. It fails if the name is taken.
func (s *Store) AddSecret(ctx context.Context, dbek []byte, kind Kind, name string, hosts []string, value []byte) (string, error) {
	if !namePattern.MatchString(name) {
		return "", fmt.Errorf("secret name %q must match %s", name, namePattern)
	}
	if len(hosts) == 0 || len(value) == 0 {
		return "", errors.New("a secret needs a value and at least one host")
	}
	suffix, err := crypto.RandomBytes(8)
	if err != nil {
		return "", fmt.Errorf("generate stub: %w", err)
	}
	// The random suffix stops one stub from being a substring of another.
	sec := Secret{Name: name, Stub: fmt.Sprintf("clavis_stub_%s_%x", name, suffix), Hosts: hosts}
	sealed, err := sec.seal(dbek, value)
	if err != nil {
		return "", fmt.Errorf("seal secret: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO secrets (name, stub, hosts, sealed, kind) VALUES (?, ?, ?, ?, ?)`,
		sec.Name, sec.Stub, strings.Join(sec.Hosts, ","), sealed, kind)
	if err != nil {
		return "", fmt.Errorf("insert secret: %w", err)
	}
	return sec.Stub, nil
}

// AddSecretOAuth stores a login and returns its stub. A login with a known name replaces the value and the hosts.
func (s *Store) AddSecretOAuth(ctx context.Context, dbek []byte, name string, hosts []string, value []byte) (string, error) {
	sec, err := s.GetSecretByName(ctx, name)
	if errors.Is(err, ErrNotFound) {
		stub, err := s.AddSecret(ctx, dbek, KindOAuth, name, hosts, value)
		if err != nil {
			return "", fmt.Errorf("add secret: %w", err)
		}
		return stub, nil
	}
	if err != nil {
		return "", fmt.Errorf("find secret: %w", err)
	}
	if sec.Kind != KindOAuth {
		return "", fmt.Errorf("the name %q belongs to a %s secret, which a login must not replace", name, sec.Kind)
	}
	// The stub stays, so what a client holds keeps working after a refresh or a new login.
	sec.Hosts = hosts
	sealed, err := sec.seal(dbek, value)
	if err != nil {
		return "", fmt.Errorf("seal secret: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `UPDATE secrets SET hosts = ?, sealed = ? WHERE name = ?`, strings.Join(hosts, ","), sealed, name)
	if err != nil {
		return "", fmt.Errorf("update secret: %w", err)
	}
	return sec.Stub, nil
}

// ListSecrets returns every secret, sorted by name.
func (s *Store) ListSecrets(ctx context.Context) (secrets []Secret, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, stub, hosts, sealed, created_at, kind FROM secrets ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("query secrets: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var sec Secret
		var hosts string
		if err := rows.Scan(&sec.Name, &sec.Stub, &hosts, &sec.sealed, &sec.CreatedAt, &sec.Kind); err != nil {
			return nil, fmt.Errorf("scan secret: %w", err)
		}
		sec.Hosts = strings.Split(hosts, ",")
		secrets = append(secrets, sec)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read secrets: %w", err)
	}
	return secrets, nil
}

// GetSecretByStub returns the secret that a stub stands for, or ErrNotFound.
func (s *Store) GetSecretByStub(ctx context.Context, stub string) (Secret, error) {
	row := s.db.QueryRowContext(ctx, `SELECT name, stub, hosts, sealed, created_at, kind FROM secrets WHERE stub = ?`, stub)
	sec, err := scanSecret(row)
	if err != nil {
		return Secret{}, fmt.Errorf("secret for stub %s: %w", stub, err)
	}
	return sec, nil
}

// GetSecretByName returns the secret with this name, or ErrNotFound.
func (s *Store) GetSecretByName(ctx context.Context, name string) (Secret, error) {
	row := s.db.QueryRowContext(ctx, `SELECT name, stub, hosts, sealed, created_at, kind FROM secrets WHERE name = ?`, name)
	sec, err := scanSecret(row)
	if err != nil {
		return Secret{}, fmt.Errorf("secret named %s: %w", name, err)
	}
	return sec, nil
}

// scanSecret reads the one secret that a query selected.
func scanSecret(row *sql.Row) (Secret, error) {
	var sec Secret
	var hosts string
	err := row.Scan(&sec.Name, &sec.Stub, &hosts, &sec.sealed, &sec.CreatedAt, &sec.Kind)
	if errors.Is(err, sql.ErrNoRows) {
		return Secret{}, ErrNotFound
	}
	if err != nil {
		return Secret{}, fmt.Errorf("scan secret: %w", err)
	}
	sec.Hosts = strings.Split(hosts, ",")
	return sec, nil
}

// DeleteSecret removes the secret with this name. It fails if there is none.
func (s *Store) DeleteSecret(ctx context.Context, name string) error {
	result, err := s.db.ExecContext(ctx, `DELETE FROM secrets WHERE name = ?`, name)
	if err != nil {
		return fmt.Errorf("delete secret: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("count deleted secrets: %w", err)
	}
	if deleted == 0 {
		return fmt.Errorf("no secret named %q", name)
	}
	return nil
}

// seal encrypts value so that it opens only with this name, stub and host list.
func (sec Secret) seal(dbek, value []byte) ([]byte, error) {
	aad := []byte(sec.Name + "\n" + sec.Stub + "\n" + strings.Join(sec.Hosts, ","))
	sealed, err := crypto.Seal(dbek, value, aad)
	if err != nil {
		return nil, fmt.Errorf("encrypt secret %s: %w", sec.Name, err)
	}
	return sealed, nil
}

// Decrypt returns the value. It fails if the name, stub or host list changed since seal.
func (sec Secret) Decrypt(dbek []byte) ([]byte, error) {
	aad := []byte(sec.Name + "\n" + sec.Stub + "\n" + strings.Join(sec.Hosts, ","))
	value, err := crypto.Open(dbek, sec.sealed, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt secret %s: %w", sec.Name, err)
	}
	return value, nil
}

// AppendAudit adds an entry and chains it to the entry before it.
func (s *Store) AppendAudit(ctx context.Context, key []byte, e AuditEntry) error {
	entry, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("encode audit entry: %w", err)
	}
	// Two appends that read the same previous MAC would fork the chain.
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	prev := make([]byte, crypto.MACSize)
	err = s.db.QueryRowContext(ctx, `SELECT mac FROM audit ORDER BY id DESC LIMIT 1`).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read last audit entry: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO audit (entry, mac) VALUES (?, ?)`,
		string(entry), crypto.ChainMAC(key, prev, entry))
	if err != nil {
		return fmt.Errorf("insert audit entry: %w", err)
	}
	return nil
}

// ListAudit returns the newest entries as stored, newest first. It does not check the chain.
func (s *Store) ListAudit(ctx context.Context, limit int) (entries []AuditEntry, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT entry FROM audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("query audit log: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("scan audit entry: %w", err)
		}
		var e AuditEntry
		if err := json.Unmarshal(raw, &e); err != nil {
			return nil, fmt.Errorf("decode audit entry: %w", err)
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read audit log: %w", err)
	}
	return entries, nil
}

// VerifyAudit checks the chain. It returns the number of entries and the entries that fail.
func (s *Store) VerifyAudit(ctx context.Context, key []byte) (count int, failed []AuditEntry, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT entry, mac FROM audit ORDER BY id`)
	if err != nil {
		return 0, nil, fmt.Errorf("query audit log: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	prev := make([]byte, crypto.MACSize)
	for rows.Next() {
		var raw []byte
		var mac []byte
		if err := rows.Scan(&raw, &mac); err != nil {
			return 0, nil, fmt.Errorf("scan audit entry: %w", err)
		}
		count++
		if !hmac.Equal(mac, crypto.ChainMAC(key, prev, raw)) {
			var e AuditEntry
			if err := json.Unmarshal(raw, &e); err != nil {
				return 0, nil, fmt.Errorf("decode audit entry: %w", err)
			}
			failed = append(failed, e)
		}
		prev = mac
	}
	if err := rows.Err(); err != nil {
		return 0, nil, fmt.Errorf("read audit log: %w", err)
	}
	return count, failed, nil
}
