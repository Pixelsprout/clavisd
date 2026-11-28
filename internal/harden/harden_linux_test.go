package harden

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestProcessClosesTheEasyReads(t *testing.T) {
	if err := Process(); err != nil {
		t.Fatal(err)
	}
	if dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err != nil || dumpable != 0 {
		t.Errorf("dumpable = %d, %v; want 0", dumpable, err)
	}
	var core unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &core); err != nil || core.Cur != 0 {
		t.Errorf("core limit = %d, %v; want 0", core.Cur, err)
	}
	if mask := unix.Umask(0o077); mask != 0o077 {
		t.Errorf("umask = %04o, want 0077", mask)
	}
}

func TestLockMemoryReportsItsOutcome(t *testing.T) {
	// Whether locking happens depends on the memlock limit of the machine, but the answer never lies.
	status := LockMemory()
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		t.Fatal(err)
	}
	if locked := status == "memory locked"; locked != (lim.Max == unix.RLIM_INFINITY) || !strings.HasPrefix(status, "memory") {
		t.Errorf("status %q with memlock limit %d", status, lim.Max)
	}
}
