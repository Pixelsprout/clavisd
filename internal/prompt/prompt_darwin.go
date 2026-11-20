package prompt

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// script shows the dialog. The message is argument 1, so AppleScript never parses it.
const script = `on run argv
	display dialog (item 1 of argv) with title "Clavis" buttons {"` + labelDeny + `", "` + labelOnce + `", "` + labelSession + `"} default button "` + labelDeny + `" with icon caution giving up after ` + timeoutSeconds + `
end run`

// Ask shows a macOS dialog. The client's ctx closes it if the client gives up first.
func Ask(ctx context.Context, r Request) (Decision, error) {
	out, err := exec.CommandContext(ctx, "osascript", "-e", script, r.message()).Output()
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
