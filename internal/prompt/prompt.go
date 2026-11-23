// Package prompt asks the user to approve one use of a secret. Each operating system has its own Ask.
package prompt

import "fmt"

const (
	Deny         Decision = "deny"          // the request is blocked
	AllowOnce    Decision = "allow-once"    // this request only
	AllowSession Decision = "allow-session" // every request until the daemon restarts
	Timeout      Decision = "timeout"       // nobody answered the dialog

	labelDeny    = "Deny"                // button for Deny
	labelOnce    = "Allow once"          // button for AllowOnce
	labelSession = "Allow until restart" // button for AllowSession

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
