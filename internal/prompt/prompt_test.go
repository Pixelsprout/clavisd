package prompt

import (
	"slices"
	"testing"
)

func TestEnvironment(t *testing.T) {
	t.Setenv("CLAVIS_TEST_KEEP", "kept")
	t.Setenv("CLAVIS_TEST_DROP", "dropped")
	got := environment([]string{"CLAVIS_TEST_KEEP", "CLAVIS_TEST_UNSET"}, "EXTRA=1")
	want := []string{"CLAVIS_TEST_KEEP=kept", "EXTRA=1"}
	if !slices.Equal(got, want) {
		t.Errorf("environment() = %q, want %q", got, want)
	}
}
