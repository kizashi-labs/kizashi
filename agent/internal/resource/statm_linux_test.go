//go:build linux

package resource

import "testing"

// TestReadStatmOnThisProcess — the live read, so a kernel whose statm lacks
// the shared field (or a refactor that drops it) shows up as a failure rather
// than as the ceiling silently falling back to RSS.
func TestReadStatmOnThisProcess(t *testing.T) {
	st, ok := readStatm()
	if !ok {
		t.Fatal("/proc/self/statm must be readable on Linux")
	}
	if st.RSS == 0 || st.Anon == 0 {
		t.Errorf("a live Go process is resident and has a heap: %+v", st)
	}
	if st.Anon > st.RSS {
		t.Errorf("the anonymous part cannot exceed the whole: %+v", st)
	}
	u, err := readSelfUsage()
	if err != nil {
		t.Fatal(err)
	}
	if !u.AnonKnown {
		t.Error("readSelfUsage must carry the anonymous part on Linux; without it the ceiling compares RSS (P5-45)")
	}
}
