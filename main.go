package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"strings"

	"github.com/reznik99/clavisd/internal/cli"
	"github.com/reznik99/clavisd/internal/harden"
	"github.com/reznik99/clavisd/internal/store"
)

// usage is printed when the command line is wrong.
const usage = `usage: clavisd <command> [flags]

  init            create the database                 [--backend passphrase|fido2]
  login           log in to an agent or remote MCP    [--name NAME] [--url URL] [--scope SCOPES]
  serve           run the proxy                       [--listen ADDR]
  secret import   store a secret, print its stub      [--name NAME] [--hosts HOST[,HOST...]]
  secret list     show secret metadata
  secret delete   remove a secret                     [--name NAME]
  slot enroll     add a way to unlock                 [--backend passphrase|fido2] [--generate]
  slot list       show the ways to unlock
  slot revoke     remove a way to unlock              [--id ID]
  audit list      print the newest audit log entries  [--limit N]
  audit verify    check the audit log chain, print the entries that fail
  ca show         print the CA certificate that clients must trust

A flag in brackets is asked for when it is missing and a terminal is attached.`

// version is set by the Makefile from git describe. A go install build has no Makefile, but carries the
// module version it was asked for.
var version = "dev"

// groups are the commands that take a verb, with their verbs for the error message.
var groups = map[string]string{
	"secret": "import, list, delete",
	"slot":   "enroll, list, revoke",
	"audit":  "list, verify",
	"ca":     "show",
}

// main prints the error of run and sets the exit code.
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "clavisd:", err)
		os.Exit(1)
	}
}

// run parses the command line and runs one command.
func run(args []string) (err error) {
	if len(args) == 0 {
		return fmt.Errorf("no command\n%s", usage)
	}
	// Before anything else: most commands hold the DBEK at some point.
	if err := harden.Process(); err != nil {
		return fmt.Errorf("harden process: %w", err)
	}
	// A command is one word, or a group and a verb.
	command, rest := args[0], args[1:]
	if verbs, isGroup := groups[command]; isGroup {
		if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
			return fmt.Errorf("%s: which? %s", command, verbs)
		}
		command, rest = command+" "+rest[0], rest[1:]
	}
	flags := flag.NewFlagSet(command, flag.ExitOnError)
	backend := flags.String("backend", "", "what wraps the master key: passphrase or fido2")
	name := flags.String("name", "", "secret or provider name")
	mcpURL := flags.String("url", "", "login: remote MCP URL; omit for an agent provider")
	scope := flags.String("scope", "", "login: MCP OAuth scopes, separated by spaces; default from server metadata")
	hosts := flags.String("hosts", "", "comma-separated exact hosts the secret may be sent to")
	listen := flags.String("listen", "127.0.0.1:8177", "proxy listen address")
	limit := flags.Int("limit", 50, "number of audit log entries to print")
	generate := flags.Bool("generate", false, "slot enroll: make the passphrase and print it once")
	id := flags.Int64("id", 0, "slot revoke: the slot id, as slot list shows it")
	if err := flags.Parse(rest); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}
	app, err := cli.Default()
	if err != nil {
		return fmt.Errorf("set up: %w", err)
	}
	app.Version = version
	if info, ok := debug.ReadBuildInfo(); version == "dev" && ok && info.Main.Version != "(devel)" {
		app.Version = info.Main.Version
	}
	ctx := context.Background()
	commands := map[string]func() error{
		"init": func() error { return app.Init(ctx, *backend) },
		"login": func() error {
			if *mcpURL != "" {
				return app.LoginMCP(ctx, *name, *mcpURL, *scope)
			}
			if *scope != "" {
				return errors.New("--scope requires --url")
			}
			return app.Login(ctx, *name)
		},
		"serve":         func() error { return app.Serve(ctx, *listen) },
		"secret import": func() error { return app.Import(ctx, *name, *hosts) },
		"secret list":   func() error { return app.List(ctx) },
		"secret delete": func() error { return app.Delete(ctx, *name) },
		"slot enroll":   func() error { return app.Enroll(ctx, *backend, *generate) },
		"slot list":     func() error { return app.Slots(ctx) },
		"slot revoke":   func() error { return app.Revoke(ctx, *id) },
		"audit list":    func() error { return app.Logs(ctx, *limit) },
		"audit verify":  func() error { return app.Audit(ctx) },
		"ca show":       func() error { return app.CA(ctx) },
	}
	action, ok := commands[command]
	if !ok {
		return fmt.Errorf("unknown command %q\n%s", command, usage)
	}
	// init creates the database. Every other command needs it open.
	if command != "init" {
		if app.Store, err = store.Open(app.DBPath); err != nil {
			return fmt.Errorf("open database: %w", err)
		}
		defer func() { err = errors.Join(err, app.Store.Close()) }()
	}
	err = action()
	if err != nil {
		return fmt.Errorf("%s: %w", command, err)
	}
	return nil
}
