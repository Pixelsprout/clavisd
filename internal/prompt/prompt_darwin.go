package prompt

import (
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
)

// osascriptEnv is what osascript needs. The dialog itself comes from the session's WindowServer, not from a
// variable.
var osascriptEnv = []string{"HOME", "PATH", "USER", "LANG", "TMPDIR"}

// Ask shows a macOS dialog. The client's ctx closes it if the client gives up first.
func Ask(ctx context.Context, r Request) (Decision, error) {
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
