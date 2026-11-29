package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCommandFlags(t *testing.T) {
	t.Setenv("CLAVIS_DB", filepath.Join(t.TempDir(), "missing.db"))
	for _, tt := range []struct{ args, want string }{
		{"serve --id 5", "not defined: -id"},
		{"audit verify --limit 5", "not defined: -limit"},
		{"secret list --backend passphrase", "not defined: -backend"},
		{"slot list --generate", "not defined: -generate"},
		{"init --url https://mcp.example", "not defined: -url"},
		{"login --hosts mcp.example", "not defined: -hosts"},
		{"ca show --listen localhost:8177", "not defined: -listen"},
		{"slot revoke --id invalid", "invalid value"},
		{"secret list extra", "unexpected arguments"},
		{"unknown", "unknown command"},
	} {
		t.Run(tt.args, func(t *testing.T) {
			if err := run(strings.Fields(tt.args)); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("run(%q) = %v; want %q before opening a database", tt.args, err, tt.want)
			}
		})
	}
	// The same flags must work on their own commands. Help stops before opening the database.
	for _, args := range []string{
		"init --backend passphrase", "login --name example --url https://mcp.example --scope read",
		"serve --listen localhost:8177", "secret import --name example --hosts mcp.example",
		"secret list", "secret delete --name example", "slot enroll --backend passphrase --generate",
		"slot list", "slot revoke --id 5", "audit list --limit 5", "audit verify", "ca show",
	} {
		t.Run(args, func(t *testing.T) {
			if err := run(append(strings.Fields(args), "--help")); err != nil {
				t.Fatal(err)
			}
		})
	}
}
