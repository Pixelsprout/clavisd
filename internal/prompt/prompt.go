// Package prompt asks the user to approve one use of a secret.
// Each operating system has its own Ask, in prompt_<os>.go.
package prompt

import "fmt"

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

const (
	labelDeny    = "Deny"
	labelOnce    = "Allow once"
	labelSession = "Allow until restart"
	// The dialog closes itself after this time, which counts as a timeout.
	timeoutSeconds = "60"
)

// message is given to the dialog tool as plain data, never as script or markup,
// because the VM controls the URL.
func (r Request) message() string {
	// A long path must not push the host line out of view.
	return fmt.Sprintf("Use secret %q?\n\nHost: %s\n%s %.200s", r.Secret, r.Host, r.Method, r.Path)
}
