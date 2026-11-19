package prompt

import "testing"

func TestZenityDecision(t *testing.T) {
	for _, c := range []struct {
		exitCode int
		output   string
		want     Decision
	}{
		{exitOK, "", AllowOnce},
		{exitTimeout, "", Timeout},
		{exitOther, labelSession + "\n", AllowSession},
		{exitOther, "", Deny},
	} {
		if got := zenityDecision(c.exitCode, c.output); got != c.want {
			t.Errorf("zenityDecision(%d, %q) = %q, want %q", c.exitCode, c.output, got, c.want)
		}
	}
}
