// Package harden closes the ways key material could leave the process. Each OS has its own file with the
// same two functions. Nothing here is a substitute for the host being trusted; it removes the easy reads.
package harden

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Process makes the process a poor target. Call it first thing in main, before any key is in memory.
func Process() error {
	// Every file we create is readable by us alone, whatever umask the shell had.
	unix.Umask(0o077)
	// A crash must not write our memory, DBEK included, to a core file.
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return fmt.Errorf("disable core dumps: %w", err)
	}
	return denyDebugger()
}
