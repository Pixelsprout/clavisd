package prompt

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

const (
	lockIcon = "/System/Library/CoreServices/CoreTypes.bundle/Contents/Resources/LockedIcon.icns" // padlock that ships with macOS

	// script shows the dialog. The message is argument 1, so AppleScript never parses it.
	script = `on run argv
	display dialog (item 1 of argv) with title "Clavis" buttons {"` + labelDeny + `", "` + labelOnce + `", "` + labelSession + `"} default button "` + labelDeny + `" with icon POSIX file "` + lockIcon + `" giving up after ` + timeoutSeconds + `
end run`

	// passwordScript asks for a passphrase or PIN with a hidden answer and prints only the answer.
	passwordScript = `on run argv
	set answer to display dialog (item 1 of argv) with title "Clavis" default answer "" with hidden answer with icon POSIX file "` + lockIcon + `" giving up after ` + timeoutSeconds + `
	if gave up of answer then error "nobody answered"
	return text returned of answer
end run`
)

// osascriptEnv is what osascript needs. The dialog itself comes from the session's WindowServer, not from a
// variable.
var osascriptEnv = []string{"HOME", "PATH", "USER", "LANG", "TMPDIR"}

// Approve shows a macOS dialog. The client's ctx closes it if the client gives up first.
func Approve(ctx context.Context, r Request) (Decision, error) {
	cmd := exec.CommandContext(ctx, "osascript", "-e", script, r.message())
	cmd.Env = environment(osascriptEnv)
	out, err := cmd.Output()
	if err != nil {
		return Deny, fmt.Errorf("show dialog: %w", err)
	}
	switch result := string(out); {
	case strings.Contains(result, "gave up:true"):
		return Timeout, nil
	case strings.HasPrefix(result, "button returned:"+labelOnce):
		return AllowOnce, nil
	case strings.HasPrefix(result, "button returned:"+labelSession):
		return AllowSession, nil
	default:
		return Deny, nil
	}
}

// Password asks for a passphrase or PIN in a dialog, for a daemon with no terminal.
func Password(label string) ([]byte, error) {
	cmd := exec.CommandContext(context.Background(), "osascript", "-e", passwordScript, label)
	cmd.Env = environment(osascriptEnv)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("password dialog: %w", err)
	}
	return bytes.TrimSuffix(out, []byte("\n")), nil
}

// Notice shows text as a notification, for a daemon with no terminal. It goes away by itself, so the
// returned function has nothing to do.
func Notice(text string) func() {
	cmd := exec.CommandContext(context.Background(), "osascript", "-e", `on run argv
	display notification (item 1 of argv) with title "Clavis"
end run`, text)
	cmd.Env = environment(osascriptEnv)
	_ = cmd.Run()
	return func() {}
}
