package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"

	"github.com/reznik99/clavisd/internal/cli"
)

func TestHelpNeedsNoDatabase(t *testing.T) {
	for _, tt := range []struct {
		args string
		want []string
	}{
		{"", []string{"COMMANDS:", "init", "login", "serve", "secret", "slot", "audit", "ca"}},
		{"--help", []string{"COMMANDS:", "prompts for missing names, hosts, backends, and slot IDs"}},
		{"secret", []string{"import", "list", "delete"}},
		{"secret import --help", []string{"--name", "--hosts", "prompts if omitted"}},
	} {
		t.Run(tt.args, func(t *testing.T) {
			var out bytes.Buffer
			app := cli.App{DBPath: filepath.Join(t.TempDir(), "missing.db"), Out: &out, Err: io.Discard}
			if err := command(app).Run(t.Context(), append([]string{"clavisd"}, strings.Fields(tt.args)...)); err != nil {
				t.Fatal(err)
			}
			for _, want := range tt.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("help lacks %q: %s", want, out.String())
				}
			}
			if strings.Contains(out.String(), "--listen") {
				t.Fatal("serve flags leaked into unrelated help")
			}
		})
	}
}

func TestInvalidArgumentsFailBeforeOpeningDatabase(t *testing.T) {
	t.Setenv("CLAVIS_DB", filepath.Join(t.TempDir(), "missing.db"))
	for _, args := range []string{
		"serve --id 5", "slot revoke --id invalid", "secret list extra", "login --scope read", "unknown",
		"login --github-client-id x --url https://a.test", "login --github-client-id x --scope read",
	} {
		t.Run(args, func(t *testing.T) {
			if err := run(strings.Fields(args)); err == nil || strings.Contains(err.Error(), "open database") {
				t.Fatalf("run(%q) = %v; want argument rejection before database access", args, err)
			}
		})
	}
}

func TestCommandsReadFromTerminal(t *testing.T) {
	// The child runs the real entry point with its own controlling terminal.
	if args := os.Getenv("CLAVIS_TEST_COMMAND"); args != "" {
		if err := run(strings.Fields(args)); err != nil {
			t.Fatal(err)
		}
		return
	}
	database := filepath.Join(t.TempDir(), "clavis.db")
	for _, tc := range []struct {
		command string
		replies [][2]string
		want    string
		stdin   io.Reader
		wantErr bool
	}{
		{
			command: "init",
			replies: [][2]string{
				{"What wraps the DBEK?", ""},
				{"New passphrase", "terminal-test-passphrase"},
				{"Repeat passphrase", "terminal-test-passphrase"},
			},
		},
		{
			command: "secret import",
			replies: [][2]string{
				{"Secret name", "example"},
				{"Hosts it may be sent to, comma-separated", "api.example"},
				{"Enter your passphrase to unlock the Clavis database", "terminal-test-passphrase"},
				{"Secret", "terminal-test-secret"},
			},
			want: "clavis_stub_example_",
		},
		{
			command: "secret list",
			want:    "api.example",
		},
		{
			command: "secret import --name piped --hosts api.example",
			replies: [][2]string{{"Enter your passphrase to unlock the Clavis database", "terminal-test-passphrase"}},
			stdin:   strings.NewReader("terminal-test-piped-secret\n"),
			want:    "clavis_stub_piped_",
		},
		{
			command: "secret import",
			stdin:   strings.NewReader("terminal-test-piped-secret\n"),
			want:    "missing --name",
			wantErr: true,
		},
		{
			command: "secret import --name cancelled --hosts api.example",
			replies: [][2]string{{"Enter your passphrase to unlock the Clavis database", "\x03"}},
			want:    "user aborted",
			wantErr: true,
		},
	} {
		t.Run(tc.command, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCommandsReadFromTerminal$")
			cmd.Env = append(os.Environ(), "CLAVIS_TEST_COMMAND="+tc.command, "CLAVIS_DB="+database)
			cmd.Stdin = tc.stdin
			cmd.SysProcAttr = &syscall.SysProcAttr{Ctty: 2} // stderr stays on the terminal when stdin is a pipe.
			var result bytes.Buffer
			cmd.Stdout = &result
			terminal, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 30, Cols: 120})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				cancel()
				if cmd.ProcessState == nil {
					_ = cmd.Wait()
				}
				if err := terminal.Close(); err != nil {
					t.Error(err)
				}
			})
			reader := bufio.NewReader(terminal)
			var output strings.Builder
			for _, reply := range tc.replies {
				for !strings.HasSuffix(output.String(), reply[0]) {
					b, err := reader.ReadByte()
					if err != nil {
						t.Fatalf("waiting for %q: %v\n%s", reply[0], err, output.String())
					}
					_ = output.WriteByte(b)
				}
				if _, err := io.WriteString(terminal, reply[1]+"\r"); err != nil {
					t.Fatal(err)
				}
			}
			rest, err := io.ReadAll(reader)
			if err != nil && !errors.Is(err, syscall.EIO) { // Linux returns EIO when the terminal child exits.
				t.Fatal(err)
			}
			_, _ = output.Write(rest)
			if err := cmd.Wait(); (err != nil) != tc.wantErr || ctx.Err() != nil {
				t.Fatalf("%v\n%s\n%s", err, output.String(), result.String())
			}
			if !strings.Contains(result.String(), tc.want) || strings.Contains(result.String(), "\x1b") || strings.Contains(output.String()+result.String(), "terminal-test-") {
				t.Fatalf("missing command output, prompt on stdout, or echoed hidden input:\n%s\n%s", output.String(), result.String())
			}
		})
	}
}

func TestGitHubClientIDFlagReachesTheDatabase(t *testing.T) {
	t.Setenv("CLAVIS_DB", filepath.Join(t.TempDir(), "missing.db"))
	if err := run([]string{"login", "--github-client-id", "Iv23-test"}); err == nil || !strings.Contains(err.Error(), "open database") {
		t.Fatalf("run = %v; want the flag accepted and the database opened", err)
	}
}
