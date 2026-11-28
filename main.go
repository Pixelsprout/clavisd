package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"

	"clavisd/internal/cli"
	"clavisd/internal/harden"
	"clavisd/internal/store"
)

// usage is printed when the command line is wrong.
const usage = `usage: clavisd <command> [flags]

  init          create the database              [--backend passphrase|fido2]
  enroll        add a way to unlock              [--backend passphrase|fido2] [--generate]
  slots         show the ways to unlock
  revoke        remove a way to unlock           [--slot ID]
  import        store a secret, print its stub   [--name NAME] [--hosts HOST[,HOST...]]
  list          show secret metadata
  delete        remove a secret                  [--name NAME]
  login         log in to an OAuth provider      [--name PROVIDER]
  ca            print the CA certificate that clients must trust
  serve         run the proxy                    [--listen ADDR]
  logs          print the newest audit log entries  [--limit N]
  audit         check the audit log chain, print the entries that fail

A flag in brackets is asked for when it is missing and a terminal is attached.`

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
	// Before anything else: every command but ca and list holds the DBEK at some point.
	if err := harden.Process(); err != nil {
		return fmt.Errorf("harden process: %w", err)
	}
	flags := flag.NewFlagSet(args[0], flag.ExitOnError)
	backend := flags.String("backend", "", "what wraps the master key: passphrase or fido2")
	name := flags.String("name", "", "secret or provider name")
	hosts := flags.String("hosts", "", "comma-separated exact hosts the secret may be sent to")
	listen := flags.String("listen", "127.0.0.1:8177", "proxy listen address")
	limit := flags.Int("limit", 50, "number of audit log entries to print")
	generate := flags.Bool("generate", false, "enroll: make the passphrase and print it once")
	slot := flags.Int64("slot", 0, "revoke: the slot id, as slots shows it")
	if err := flags.Parse(args[1:]); err != nil {
		return fmt.Errorf("parse flags: %w", err)
	}
	app, err := cli.Default()
	if err != nil {
		return fmt.Errorf("set up: %w", err)
	}
	ctx := context.Background()

	// init creates the database. Every other command needs it open.
	if args[0] == "init" {
		if err := app.Init(ctx, *backend); err != nil {
			return fmt.Errorf("init: %w", err)
		}
		return nil
	}
	app.Store, err = store.Open(app.DBPath)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() { err = errors.Join(err, app.Store.Close()) }()

	switch args[0] {
	case "enroll":
		err = app.Enroll(ctx, *backend, *generate)
	case "slots":
		err = app.Slots(ctx)
	case "revoke":
		err = app.Revoke(ctx, *slot)
	case "import":
		err = app.Import(ctx, *name, *hosts)
	case "list":
		err = app.List(ctx)
	case "delete":
		err = app.Delete(ctx, *name)
	case "login":
		err = app.Login(ctx, *name)
	case "ca":
		err = app.CA(ctx)
	case "serve":
		err = app.Serve(ctx, *listen)
	case "logs":
		err = app.Logs(ctx, *limit)
	case "audit":
		err = app.Audit(ctx)
	default:
		return fmt.Errorf("unknown command %q\n%s", args[0], usage)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", args[0], err)
	}
	return nil
}
