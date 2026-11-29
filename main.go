package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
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
	if args[0] == "--help" || args[0] == "-h" {
		_, err := fmt.Fprintln(os.Stdout, usage)
		return err
	}
	command, rest := args[0], args[1:]
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		command += " " + rest[0]
		rest = rest[1:]
	}
	app, err := cli.Default()
	if err != nil {
		return fmt.Errorf("set up: %w", err)
	}
	ctx := context.Background()
	flags := flag.NewFlagSet("clavisd "+command, flag.ContinueOnError)
	flags.SetOutput(io.Discard) // main reports errors once; help is printed below
	var action func() error
	switch command {
	case "init":
		backend := flags.String("backend", "", "what wraps the DBEK: passphrase or fido2")
		action = func() error { return app.Init(ctx, *backend) }
	case "login":
		name := flags.String("name", "", "agent provider or MCP connection name")
		address := flags.String("url", "", "remote MCP URL; omit for an agent provider")
		scope := flags.String("scope", "", "MCP OAuth scopes, separated by spaces; default from server metadata")
		action = func() error {
			if *address != "" {
				return app.LoginMCP(ctx, *name, *address, *scope)
			}
			if *scope != "" {
				return errors.New("--scope requires --url")
			}
			return app.Login(ctx, *name)
		}
	case "serve":
		listen := flags.String("listen", "127.0.0.1:8177", "proxy listen address")
		action = func() error { return app.Serve(ctx, *listen) }
	case "secret import":
		name := flags.String("name", "", "secret name")
		hosts := flags.String("hosts", "", "comma-separated exact hosts the secret may be sent to")
		action = func() error { return app.Import(ctx, *name, *hosts) }
	case "secret list":
		action = func() error { return app.ListSecrets(ctx) }
	case "secret delete":
		name := flags.String("name", "", "secret name")
		action = func() error { return app.Delete(ctx, *name) }
	case "slot enroll":
		backend := flags.String("backend", "", "what wraps the DBEK: passphrase or fido2")
		generate := flags.Bool("generate", false, "make the recovery passphrase and print it once")
		action = func() error { return app.Enroll(ctx, *backend, *generate) }
	case "slot list":
		action = func() error { return app.Slots(ctx) }
	case "slot revoke":
		id := flags.Int64("id", 0, "slot id, as slot list shows it")
		action = func() error { return app.Revoke(ctx, *id) }
	case "audit list":
		limit := flags.Int("limit", 50, "number of audit log entries to print")
		action = func() error { return app.ListAudit(ctx, *limit) }
	case "audit verify":
		action = func() error { return app.VerifyAudit(ctx) }
	case "ca show":
		action = func() error { return app.CA(ctx) }
	default:
		return fmt.Errorf("unknown command %q\n%s", command, usage)
	}
	if err := flags.Parse(rest); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			flags.SetOutput(os.Stdout)
			flags.Usage()
			return nil
		}
		return fmt.Errorf("%s: %w", command, err)
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("%s: unexpected arguments: %s", command, strings.Join(flags.Args(), " "))
	}
	// Before opening the database or reading any key material.
	if err := harden.Process(); err != nil {
		return fmt.Errorf("harden process: %w", err)
	}
	app.Version = version
	if info, ok := debug.ReadBuildInfo(); version == "dev" && ok && info.Main.Version != "(devel)" {
		app.Version = info.Main.Version
	}
	// init creates the database. Every other command needs it open.
	if command != "init" {
		if app.Store, err = store.Open(app.DBPath); err != nil {
			return fmt.Errorf("open database: %w", err)
		}
		defer func() { err = errors.Join(err, app.Store.Close()) }()
	}
	if err := action(); err != nil {
		return fmt.Errorf("%s: %w", command, err)
	}
	return nil
}
