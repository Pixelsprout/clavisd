// Package prompt asks the user to approve one use of a secret.
package prompt

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

type Decision string

const (
	Deny         Decision = "deny"
	AllowOnce    Decision = "allow-once"
	AllowSession Decision = "allow-session"
	Timeout      Decision = "timeout"
)

type Request struct {
	Secret string
	Method string
	Host   string
	Path   string
}

// The message arrives as an argument and is never spliced into the script,
// because the VM controls the URL.
const script = `on run argv
	display dialog (item 1 of argv) with title "Clavis" buttons {"Deny", "Allow once", "Allow until restart"} default button "Deny" with icon caution giving up after 60
end run`

// Ask shows a macOS dialog. The client's ctx closes it if the client gives up first.
func Ask(ctx context.Context, r Request) (Decision, error) {
	// A long path must not push the host line out of view.
	message := fmt.Sprintf("Use secret %q?\n\nHost: %s\n%s %.200s", r.Secret, r.Host, r.Method, r.Path)
	out, err := exec.CommandContext(ctx, "osascript", "-e", script, message).Output()
	if err != nil {
		return Deny, fmt.Errorf("show dialog: %w", err)
	}
	switch result := string(out); {
	case strings.Contains(result, "gave up:true"):
		return Timeout, nil
	case strings.HasPrefix(result, "button returned:Allow once"):
		return AllowOnce, nil
	case strings.HasPrefix(result, "button returned:Allow until restart"):
		return AllowSession, nil
	default:
		return Deny, nil
	}
}
