// Package store owns the SQLite database: metadata, secrets and the audit log.
package store

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"clavisd/internal/crypto"
)

const schema = `
CREATE TABLE meta (
	backend      TEXT NOT NULL,
	kdf_salt     BLOB NOT NULL,
	wrapped_dbek BLOB NOT NULL,
	ca_cert      BLOB NOT NULL,
	ca_key       BLOB NOT NULL
);
CREATE TABLE secrets (
	name       TEXT PRIMARY KEY,
	stub       TEXT NOT NULL UNIQUE,
	hosts      TEXT NOT NULL,
	sealed     BLOB NOT NULL,
	created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE audit (
	id    INTEGER PRIMARY KEY AUTOINCREMENT,
	entry TEXT NOT NULL,
	mac   BLOB NOT NULL
);`

type Backend string

const BackendPassphrase Backend = "passphrase"

type Meta struct {
	Backend     Backend
	KDFSalt     []byte
	WrappedDBEK []byte
	CACert      []byte // PEM
	CAKey       []byte // PEM, sealed with the DBEK
}

type Secret struct {
	Name      string
	Stub      string
	Hosts     []string
	CreatedAt string // UTC, set by SQLite
	sealed    []byte
}

type AuditEntry struct {
	At       time.Time `json:"at"`
	Secret   string    `json:"secret"`
	Method   string    `json:"method"`
	URL      string    `json:"url"`
	Decision string    `json:"decision"`
}

type Store struct {
	db      *sql.DB
	auditMu sync.Mutex
}

var nameRE = regexp.MustCompile(`^[a-z0-9-]+$`)

// StubPattern matches every stub that AddSecret creates.
var StubPattern = regexp.MustCompile(`clavis_stub_[a-z0-9-]+_[0-9a-f]{16}`)

var ErrNotFound = errors.New("not found")

func Create(ctx context.Context, path string, m Meta) (err error) {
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
	_, err = s.db.ExecContext(ctx, `INSERT INTO meta VALUES (?, ?, ?, ?, ?)`,
		m.Backend, m.KDFSalt, m.WrappedDBEK, m.CACert, m.CAKey)
	if err != nil {
		return fmt.Errorf("insert meta: %w", err)
	}
	return nil
}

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

func (s *Store) Close() error {
	if err := s.db.Close(); err != nil {
		return fmt.Errorf("close database: %w", err)
	}
	return nil
}

func (s *Store) GetMeta(ctx context.Context) (Meta, error) {
	var m Meta
	err := s.db.QueryRowContext(ctx, `SELECT backend, kdf_salt, wrapped_dbek, ca_cert, ca_key FROM meta`).
		Scan(&m.Backend, &m.KDFSalt, &m.WrappedDBEK, &m.CACert, &m.CAKey)
	if err != nil {
		return Meta{}, fmt.Errorf("read meta: %w", err)
	}
	return m, nil
}

// AddSecret seals value and returns the stub that stands in for it inside the VM.
func (s *Store) AddSecret(ctx context.Context, dbek []byte, name string, hosts []string, value []byte) (string, error) {
	if !nameRE.MatchString(name) {
		return "", fmt.Errorf("secret name %q must match %s", name, nameRE)
	}
	hosts = canonicalHosts(hosts)
	if len(hosts) == 0 || len(value) == 0 {
		return "", errors.New("a secret needs a value and at least one host")
	}
	suffix, err := crypto.RandomBytes(8)
	if err != nil {
		return "", fmt.Errorf("generate stub: %w", err)
	}
	// The random suffix stops one stub from being a substring of another.
	stub := fmt.Sprintf("clavis_stub_%s_%x", name, suffix)
	sealed, err := crypto.Seal(dbek, value, secretAAD(name, stub, hosts))
	if err != nil {
		return "", fmt.Errorf("seal secret: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO secrets (name, stub, hosts, sealed) VALUES (?, ?, ?, ?)`,
		name, stub, strings.Join(hosts, ","), sealed)
	if err != nil {
		return "", fmt.Errorf("insert secret: %w", err)
	}
	return stub, nil
}

func (s *Store) ListSecrets(ctx context.Context) (secrets []Secret, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, stub, hosts, sealed, created_at FROM secrets ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("query secrets: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	for rows.Next() {
		var sec Secret
		var hosts string
		if err := rows.Scan(&sec.Name, &sec.Stub, &hosts, &sec.sealed, &sec.CreatedAt); err != nil {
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

func (s *Store) GetSecretByStub(ctx context.Context, stub string) (Secret, error) {
	var sec Secret
	var hosts string
	err := s.db.QueryRowContext(ctx, `SELECT name, stub, hosts, sealed, created_at FROM secrets WHERE stub = ?`, stub).
		Scan(&sec.Name, &sec.Stub, &hosts, &sec.sealed, &sec.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Secret{}, fmt.Errorf("secret for stub %s: %w", stub, ErrNotFound)
	}
	if err != nil {
		return Secret{}, fmt.Errorf("query secret: %w", err)
	}
	sec.Hosts = strings.Split(hosts, ",")
	return sec, nil
}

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

// Decrypt fails if the name, stub or host list changed since the secret was sealed.
func (sec Secret) Decrypt(dbek []byte) ([]byte, error) {
	value, err := crypto.Open(dbek, sec.sealed, secretAAD(sec.Name, sec.Stub, sec.Hosts))
	if err != nil {
		return nil, fmt.Errorf("decrypt secret %s: %w", sec.Name, err)
	}
	return value, nil
}

// Allows reports whether host is one of the exact hosts the secret is bound to.
func (sec Secret) Allows(host string) bool {
	return slices.Contains(sec.Hosts, normalizeHost(host))
}

// AppendAudit chains the entry to the one before it.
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

// VerifyAudit recomputes the chain from the stored bytes and returns the entry count.
func (s *Store) VerifyAudit(ctx context.Context, key []byte) (count int, err error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id, entry, mac FROM audit ORDER BY id`)
	if err != nil {
		return 0, fmt.Errorf("query audit log: %w", err)
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	prev := make([]byte, crypto.MACSize)
	for rows.Next() {
		var id int
		var entry string
		var mac []byte
		if err := rows.Scan(&id, &entry, &mac); err != nil {
			return 0, fmt.Errorf("scan audit entry: %w", err)
		}
		if !hmac.Equal(mac, crypto.ChainMAC(key, prev, []byte(entry))) {
			return 0, fmt.Errorf("audit chain broken at entry %d", id)
		}
		count, prev = count+1, mac
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("read audit log: %w", err)
	}
	return count, nil
}

func secretAAD(name, stub string, hosts []string) []byte {
	return []byte(name + "\n" + stub + "\n" + strings.Join(hosts, ","))
}

// canonicalHosts gives the one form that is stored, compared and authenticated.
func canonicalHosts(hosts []string) []string {
	var out []string
	for _, h := range hosts {
		if h = normalizeHost(h); h != "" {
			out = append(out, h)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// normalizeHost drops the default HTTPS port. Any other port is part of the host.
func normalizeHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ":443")
}
