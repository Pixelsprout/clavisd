// Package prompt asks the user to approve one use of a secret. Each operating system has its own Approve.
package prompt

import (
	"fmt"
	"os"
)

const (
	Deny         Decision = "deny"          // the request is blocked
	AllowOnce    Decision = "allow-once"    // this request only
	AllowSession Decision = "allow-session" // every request until the daemon restarts
	Timeout      Decision = "timeout"       // nobody answered the dialog

	labelDeny    = "Deny"                   // button for Deny
	labelOnce    = "Allow once"             // button for AllowOnce
	labelSession = "Allow for this session" // button for AllowSession

	timeoutSeconds = "60" // the dialog closes itself after this time, which gives Timeout
)

// Decision is the result of one dialog.
type Decision string

// Request is what the dialog shows.
type Request struct {
	Question string // what the user decides
	Method   string // HTTP method of the request
	Host     string // where the request goes
	Path     string // path and query of the request
}

// message is given to the dialog tool as plain data, never as script or markup: the client controls the URL.
func (r Request) message() string {
	// A long path must not push the host line out of view.
	return fmt.Sprintf("%s\n\nHost: %s\nRequest: %s %.200s", r.Question, r.Host, r.Method, r.Path)
}

// environment is what the dialog tool runs with: the keep variables as clavisd has them, then extra. The rest
// of clavisd's environment is dropped, so nothing it was started with (LD_PRELOAD, GTK_MODULES) reaches the
// process that shows the dialog. The host is trusted; this guards against a stray variable, not an attacker.
func environment(keep []string, extra ...string) []string {
	env := make([]string, 0, len(keep)+len(extra))
	for _, name := range keep {
		if value, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+value)
		}
	}
	return append(env, extra...)
}
