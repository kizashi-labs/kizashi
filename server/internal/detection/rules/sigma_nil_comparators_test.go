package rules

import (
	"context"
	"fmt"
	"testing"
)

// 欄が無いイベントに、文字列の条件が当たらないこと。
func TestAbsentFieldDoesNotMatchStringConditions(t *testing.T) {
	for _, c := range []struct {
		cond string
		hit  string // 当たるべき値
	}{
		{"CommandLine|contains: '>'", "echo x > /etc/hosts"},
		{"CommandLine|contains: 'nil'", "cat nil.txt"},
		{"CommandLine|startswith: '<'", "< /tmp/x cat"},
		{"CommandLine|endswith: '>'", "echo x >"},
		{"CommandLine|re: '>'", "echo x > y"},
		{"CommandLine|re: '^.+$'", "ls"},
		{"CommandLine|contains|all: ['>', 'ni']", "uniq > y"},
	} {
		e := NewRuleEngine()
		e.LoadRules([]*DetectionRule{{ID: "r", Name: "r", Type: "sigma", Enabled: true, Severity: 5, Content: fmt.Sprintf(`
title: nil probe
logsource:
  category: process_creation
detection:
  sel:
    %s
  condition: sel
level: medium
`, c.cond)}})
		if got := e.GetRule("r"); got == nil {
			t.Fatalf("%s: 読み込めていない", c.cond)
		}
		fires := func(cmd interface{}) bool {
			evt := map[string]interface{}{"type": "process", "agent_id": "a1", "imagePath": "/bin/x"}
			if cmd != nil {
				evt["commandLine"] = cmd
			}
			m, err := e.Evaluate(context.Background(), evt)
			if err != nil {
				t.Fatalf("%s: %v", c.cond, err)
			}
			return len(m) > 0
		}
		if fires(nil) {
			t.Errorf("%s: 欄が無いのに一致した", c.cond)
		}
		// 本体はあるが、対応表の別名（CommandLine / command_line）は無い。
		if fires("plain-value-!") && c.cond != "CommandLine|re: '^.+$'" {
			t.Errorf("%s: 無い別名の側で一致した", c.cond)
		}
		if !fires(c.hit) {
			t.Errorf("%s: %q に一致しない", c.cond, c.hit)
		}
	}
}
