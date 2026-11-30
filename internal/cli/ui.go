package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"charm.land/huh/v2"
	"golang.org/x/term"

	"github.com/reznik99/clavisd/internal/store"
)

// fill returns the flag's value, or asks for it when a terminal is attached. Without one, a missing flag
// is an error, so a script fails instead of hanging on a prompt.
func (a App) fill(ctx context.Context, value, flag, label string) (string, error) {
	if value != "" {
		return value, nil
	}
	if !a.Interactive {
		return "", fmt.Errorf("missing --%s", flag)
	}
	answer, err := a.ReadLine(ctx, label, false)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", flag, err)
	}
	if value = strings.TrimSpace(string(answer)); value == "" {
		return "", fmt.Errorf("missing --%s", flag)
	}
	a.say("%s: %s", label, value)
	return value, nil
}

// choose offers a menu on the terminal. The first option is the default.
func (a App) choose(ctx context.Context, label string, options []string) (int, error) {
	if !a.Interactive {
		// Use the only option when no interactive terminal is available.
		if len(options) == 1 {
			return 0, nil
		}
		return 0, fmt.Errorf("%s: %d choices and no terminal to ask on", label, len(options))
	}
	choice, err := a.Select(ctx, label, options)
	if err != nil {
		return 0, fmt.Errorf("read choice: %w", err)
	}
	a.say("%s: %s", label, options[choice])
	return choice, nil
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

// say prints guidance and diagnostics. A failed write does not fail the command.
func (a App) say(format string, args ...any) {
	_, _ = fmt.Fprintf(a.Err, format+"\n", args...)
}

// notice shows text through Notify until dismissed, or prints it to Err when Notify is nil.
func (a App) notice(text string) func() {
	if a.Notify == nil {
		a.say("%s", text)
		return func() {}
	}
	return a.Notify(text)
}

func readLine(ctx context.Context, label string, isHidden bool) ([]byte, error) {
	var answer string
	input := huh.NewInput().
		Title(label).
		Value(&answer)
	if isHidden {
		input.EchoMode(huh.EchoModePassword)
	}
	if err := runPrompt(ctx, input); err != nil {
		return nil, err
	}
	return []byte(answer), nil
}

func selectOption(ctx context.Context, label string, options []string) (int, error) {
	var choice string
	input := huh.NewSelect[string]().
		Title(label).
		Options(huh.NewOptions(options...)...).
		Value(&choice)
	if err := runPrompt(ctx, input); err != nil {
		return 0, err
	}
	return slices.Index(options, choice), nil
}

// Huh reads from the terminal when stdin is a pipe, leaving a piped secret untouched.
func runPrompt(ctx context.Context, field huh.Field) error {
	// Accessible mode ignores context cancellation, including a completed browser callback.
	err := huh.NewForm(huh.NewGroup(field)).
		WithAccessible(false).
		RunWithContext(ctx)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("prompt: %w", err)
	}
	return nil
}

// readSecret reads from stdin, never from an argument: arguments show in ps and in shell history.
func readSecret() ([]byte, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		return readLine(context.Background(), "Secret", true)
	}
	value, err := io.ReadAll(os.Stdin)
	if err != nil {
		return nil, fmt.Errorf("read stdin: %w", err)
	}
	return value, nil
}
