package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime/debug"
	"strings"

	ucli "github.com/urfave/cli/v3"

	"github.com/reznik99/clavisd/internal/cli"
	"github.com/reznik99/clavisd/internal/harden"
	"github.com/reznik99/clavisd/internal/store"
)

// version is set by the Makefile from git describe. A go install build has no Makefile, but carries the
// module version it was asked for.
var version = "dev"

func command(app cli.App) *ucli.Command {
	root := &ucli.Command{
		Name:           "clavisd",
		Usage:          "Keep credentials on the host and give sandboxed tools stubs",
		Description:    "With a terminal attached, Clavis prompts for missing names, hosts, backends, and slot IDs.\nOther flags use the defaults shown in each command's help.",
		Version:        app.Version,
		Writer:         app.Out,
		ErrWriter:      app.Err,
		ExitErrHandler: func(context.Context, *ucli.Command, error) {}, // main reports errors once
		Commands: []*ucli.Command{
			{
				Name:  "init",
				Usage: "Create the database",
				Flags: []ucli.Flag{
					&ucli.StringFlag{
						Name:  "backend",
						Usage: "passphrase or fido2; prompts if omitted",
					},
				},
				Action: execute(&app, func(ctx context.Context, cmd *ucli.Command) error {
					return app.Init(ctx, cmd.String("backend"))
				}),
			},
			{
				Name:  "login",
				Usage: "Log in to an agent or remote MCP server",
				Flags: []ucli.Flag{
					&ucli.StringFlag{
						Name:  "name",
						Usage: "Agent provider (anthropic or openai), MCP connection name, or GitHub login name (default github); prompts if omitted",
					},
					&ucli.StringFlag{
						Name:  "url",
						Usage: "Remote MCP URL; omit for an agent provider",
					},
					&ucli.StringFlag{
						Name:  "scope",
						Usage: "MCP OAuth scopes, separated by spaces; defaults to server metadata; requires --url",
					},
					&ucli.StringFlag{
						Name:  "github-client-id",
						Usage: "GitHub App client ID; logs in with the device flow",
					},
				},
				Before: func(ctx context.Context, cmd *ucli.Command) (context.Context, error) {
					if cmd.String("github-client-id") != "" && (cmd.String("url") != "" || cmd.String("scope") != "") {
						return ctx, errors.New("--github-client-id cannot be used with --url or --scope")
					}
					if cmd.String("scope") != "" && cmd.String("url") == "" {
						return ctx, errors.New("--scope requires --url")
					}
					return ctx, nil
				},
				Action: execute(&app, func(ctx context.Context, cmd *ucli.Command) error {
					if clientID := cmd.String("github-client-id"); clientID != "" {
						return app.LoginGitHub(ctx, cmd.String("name"), clientID)
					}
					if address := cmd.String("url"); address != "" {
						return app.LoginMCP(ctx, cmd.String("name"), address, cmd.String("scope"))
					}
					return app.Login(ctx, cmd.String("name"))
				}),
			},
			{
				Name:  "serve",
				Usage: "Run the proxy",
				Flags: []ucli.Flag{
					&ucli.StringFlag{
						Name:  "listen",
						Value: "127.0.0.1:8177",
						Usage: "Proxy listen address",
					},
					&ucli.DurationFlag{
						Name:  "lock-after",
						Usage: "Lock this long after each successful unlock (e.g. 5m, 0 disables)",
					},
				},
				Action: execute(&app, func(ctx context.Context, cmd *ucli.Command) error {
					return app.Serve(ctx, cmd.String("listen"), cmd.Duration("lock-after"))
				}),
			},
			{
				Name:  "secret",
				Usage: "Import, list, or delete secrets",
				Commands: []*ucli.Command{
					{
						Name:  "import",
						Usage: "Store a secret and print its stub",
						Flags: []ucli.Flag{
							&ucli.StringFlag{
								Name:  "name",
								Usage: "Secret name; prompts if omitted",
							},
							&ucli.StringFlag{
								Name:  "hosts",
								Usage: "Comma-separated exact hosts the secret may be sent to; prompts if omitted",
							},
						},
						Action: execute(&app, func(ctx context.Context, cmd *ucli.Command) error {
							return app.Import(ctx, cmd.String("name"), cmd.String("hosts"))
						}),
					},
					{
						Name:  "list",
						Usage: "Show secret metadata",
						Action: execute(&app, func(ctx context.Context, _ *ucli.Command) error {
							return app.ListSecrets(ctx)
						}),
					},
					{
						Name:  "delete",
						Usage: "Remove a secret",
						Flags: []ucli.Flag{
							&ucli.StringFlag{
								Name:  "name",
								Usage: "Secret name; prompts if omitted",
							},
						},
						Action: execute(&app, func(ctx context.Context, cmd *ucli.Command) error {
							return app.Delete(ctx, cmd.String("name"))
						}),
					},
				},
			},
			{
				Name:  "slot",
				Usage: "Enroll, list, or revoke ways to unlock the database",
				Commands: []*ucli.Command{
					{
						Name:  "enroll",
						Usage: "Add a way to unlock",
						Flags: []ucli.Flag{
							&ucli.StringFlag{
								Name:  "backend",
								Usage: "passphrase or fido2; prompts if omitted",
							},
							&ucli.BoolFlag{
								Name:  "generate",
								Usage: "Generate a recovery passphrase and print it once",
							},
						},
						Action: execute(&app, func(ctx context.Context, cmd *ucli.Command) error {
							return app.Enroll(ctx, cmd.String("backend"), cmd.Bool("generate"))
						}),
					},
					{
						Name:  "list",
						Usage: "Show the ways to unlock",
						Action: execute(&app, func(ctx context.Context, _ *ucli.Command) error {
							return app.Slots(ctx)
						}),
					},
					{
						Name:  "revoke",
						Usage: "Remove a way to unlock",
						Flags: []ucli.Flag{
							&ucli.Int64Flag{
								Name:  "id",
								Usage: "Slot ID from slot list; prompts if omitted",
							},
						},
						Action: execute(&app, func(ctx context.Context, cmd *ucli.Command) error {
							return app.Revoke(ctx, cmd.Int64("id"))
						}),
					},
				},
			},
			{
				Name:  "audit",
				Usage: "Read or verify the audit log",
				Commands: []*ucli.Command{
					{
						Name:  "list",
						Usage: "Print the newest audit log entries",
						Flags: []ucli.Flag{
							&ucli.IntFlag{
								Name:  "limit",
								Value: 50,
								Usage: "Number of audit entries to print",
							},
						},
						Action: execute(&app, func(ctx context.Context, cmd *ucli.Command) error {
							return app.ListAudit(ctx, cmd.Int("limit"))
						}),
					},
					{
						Name:  "verify",
						Usage: "Check the audit log chain and print entries that fail",
						Action: execute(&app, func(ctx context.Context, _ *ucli.Command) error {
							return app.VerifyAudit(ctx)
						}),
					},
				},
			},
			{
				Name:  "ca",
				Usage: "Show the proxy's CA certificate",
				Commands: []*ucli.Command{
					{
						Name:  "show",
						Usage: "Print the CA certificate that clients must trust",
						Action: execute(&app, func(ctx context.Context, _ *ucli.Command) error {
							return app.CA(ctx)
						}),
					},
				},
			},
		},
	}
	// Return parse errors to main instead of printing an error and then returning it again.
	_ = root.Walk(func(cmd *ucli.Command) error {
		cmd.OnUsageError = func(_ context.Context, _ *ucli.Command, err error, _ bool) error {
			return fmt.Errorf("parse flags: %w", err)
		}
		return nil
	})
	return root
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "clavisd:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	app, err := cli.Default()
	if err != nil {
		return fmt.Errorf("set up: %w", err)
	}
	app.Version = version
	if info, ok := debug.ReadBuildInfo(); version == "dev" && ok && info.Main.Version != "(devel)" {
		app.Version = info.Main.Version
	}
	return command(app).Run(context.Background(), append([]string{"clavisd"}, args...))
}

// Only command actions open the database. Help and parse errors never reach this wrapper.
func execute(app *cli.App, action ucli.ActionFunc) ucli.ActionFunc {
	return func(ctx context.Context, cmd *ucli.Command) (err error) {
		if cmd.Args().Present() {
			return fmt.Errorf("%s: unexpected arguments: %s", cmd.Name, strings.Join(cmd.Args().Slice(), " "))
		}
		if err := harden.Process(); err != nil {
			return fmt.Errorf("harden process: %w", err)
		}
		if cmd.Name != "init" {
			if app.Store, err = store.Open(app.DBPath); err != nil {
				return fmt.Errorf("open database: %w", err)
			}
			defer func() { err = errors.Join(err, app.Store.Close()) }()
		}
		if err := action(ctx, cmd); err != nil {
			return fmt.Errorf("%s: %w", strings.Join(cmd.Path()[1:], " "), err)
		}
		return nil
	}
}
