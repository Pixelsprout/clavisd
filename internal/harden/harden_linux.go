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
// disk. It returns why when it cannot.
//
// It locks only when the memlock limit is unlimited. With a finite limit an early mlockall can succeed and
// a later allocation then fail, which kills the process; refusing is safer than crashing under load.
func LockMemory() error {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		return err
	}
	// The soft limit may be raised to the hard one without privileges.
	if lim.Cur != lim.Max {
		lim.Cur = lim.Max
		if err := unix.Setrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
			return err
		}
	}
	if lim.Max != unix.RLIM_INFINITY {
		return fmt.Errorf("memlock limit is %d KiB, needs unlimited", lim.Max/1024)
	}
	// MCL_ONFAULT locks pages as they are touched, so the locked set is what we use, not everything mapped.
	return unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE | unix.MCL_ONFAULT)
}
