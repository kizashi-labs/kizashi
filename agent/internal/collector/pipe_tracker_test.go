package collector

import (
	"reflect"
	"testing"
)

func TestPipeNameTracker(t *testing.T) {
	tr := NewPipeNameTracker()

	// First listing: everything present is reported (a pipe that survived the
	// agent restart must not stay invisible).
	got := tr.Observe([]string{"lsass", "msagent_5x", "", "msagent_5x"})
	if want := []string{`\lsass`, `\msagent_5x`}; !reflect.DeepEqual(got, want) {
		t.Fatalf("first Observe = %q, want %q", got, want)
	}

	// Unchanged listing: nothing new.
	if got := tr.Observe([]string{"lsass", "msagent_5x"}); len(got) != 0 {
		t.Fatalf("unchanged listing reported %q", got)
	}

	// A new pipe appears; one disappears.
	got = tr.Observe([]string{"lsass", "postex_1a2b"})
	if want := []string{`\postex_1a2b`}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Observe = %q, want %q", got, want)
	}

	// The vanished pipe is re-created: reported again.
	got = tr.Observe([]string{"lsass", "postex_1a2b", "msagent_5x"})
	if want := []string{`\msagent_5x`}; !reflect.DeepEqual(got, want) {
		t.Fatalf("re-created pipe: Observe = %q, want %q", got, want)
	}
}

func TestSysmonPipeName(t *testing.T) {
	for in, want := range map[string]string{
		"msagent_5x":       `\msagent_5x`,
		`\msagent_5x`:      `\msagent_5x`,
		`\\msagent_5x`:     `\msagent_5x`,
		`LOCAL\mojo.1.2.3`: `\LOCAL\mojo.1.2.3`,
		`MSSE-1234-server`: `\MSSE-1234-server`,
	} {
		if got := SysmonPipeName(in); got != want {
			t.Errorf("SysmonPipeName(%q) = %q, want %q", in, got, want)
		}
	}
}
