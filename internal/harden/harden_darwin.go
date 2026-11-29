package harden

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// denyDebugger sets PT_DENY_ATTACH: a debugger cannot attach, and one already attached gets the process
// killed. Weaker than the Linux flag, since the Mach task port is a separate path, but that one is closed
// to non-root processes by System Integrity Protection.
func denyDebugger() error {
	if err := unix.PtraceDenyAttach(); err != nil {
		return fmt.Errorf("deny debugger: %w", err)
	}
	return nil
}

// LockMemory tries mlockall. macOS does not implement it, so the call fails; swap is encrypted by default
// on macOS, which is what stands in for it.
func LockMemory() error {
	return unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE)
}
