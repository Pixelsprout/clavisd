package harden

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// denyDebugger marks the process non-dumpable: no process with our uid can ptrace it or read
// /proc/<pid>/mem, and the kernel writes no core dump for it either. Debugging clavisd with dlv needs
// this call removed.
func denyDebugger() error {
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("deny debugger: %w", err)
	}
	return nil
}

// LockMemory keeps every page of the process out of swap, so the DBEK and decrypted secrets never reach
// disk. It returns one line for the log.
//
// It locks only when the memlock limit is unlimited. With a finite limit an early mlockall can succeed and
// a later allocation then fail, which kills the process; refusing is safer than crashing under load.
func LockMemory() string {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		return "memory not locked: " + err.Error()
	}
	// The soft limit may be raised to the hard one without privileges.
	if lim.Cur != lim.Max {
		lim.Cur = lim.Max
		if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
			return "memory not locked: " + err.Error()
		}
	}
	if lim.Max != unix.RLIM_INFINITY {
		return fmt.Sprintf("memory not locked: memlock limit is %d KiB, needs unlimited", lim.Max/1024)
	}
	// MCL_ONFAULT locks pages as they are touched, so the locked set is what we use, not everything mapped.
	if err := unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE | unix.MCL_ONFAULT); err != nil {
		return "memory not locked: " + err.Error()
	}
	return "memory locked"
}
