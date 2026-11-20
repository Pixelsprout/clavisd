package prompt

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

const (
	exitOK      = 0 // zenity exit code: the OK button
	exitOther   = 1 // zenity exit code: Deny, the extra button, or a closed window
	exitTimeout = 5 // zenity exit code: nobody answered
)

// Ask shows a GNOME dialog. The client's ctx closes it if the client gives up first.
func Ask(ctx context.Context, r Request) (Decision, error) {
	out, err := exec.CommandContext(ctx, "zenity", "--question",
		"--title=Clavis",
		"--text="+r.message(),
		"--no-markup",
		"--ok-label="+labelOnce,
		"--cancel-label="+labelDeny,
		"--extra-button="+labelSession,
		"--default-cancel",
		"--timeout="+timeoutSeconds,
	).Output()

	exitCode := exitOK
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		exitCode = exit.ExitCode()
	case err != nil:
		return Deny, fmt.Errorf("run zenity: %w", err)
	}
	if exitCode != exitOK && exitCode != exitOther && exitCode != exitTimeout {
		return Deny, fmt.Errorf("zenity exited with %d: %s", exitCode, exit.Stderr)
	}
	return zenityDecision(exitCode, string(out)), nil
}

// zenityDecision reads the extra button from the output: zenity prints its label and exits 1.
func zenityDecision(exitCode int, output string) Decision {
	switch {
	case exitCode == exitOK:
		return AllowOnce
	case exitCode == exitTimeout:
		return Timeout
	case strings.TrimSpace(output) == labelSession:
		return AllowSession
	default:
		return Deny
	}
}
