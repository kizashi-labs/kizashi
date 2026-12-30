package detection

import "testing"

// TestRulepackAtJobRuleNeedsAtExeItself は、`At Job Scheduling (DB)` が at.exe 本体の
// 起動でだけ鳴ることを、出荷する rulepack の中身で確かめる。
//
// 以前は `CommandLine|contains|all: at.exe` だったので、**名前の末尾に at.exe を含む
// 別のコマンド**でも鳴った。2026-11-03 の ENDPOINT-02 の CI 計測では、ランナーの
// `netstat -ano`（netst**at.exe**）で T1053.002 sev 6 が出ていた。何も予約実行して
// いないのに、技法の違う検知が採点窓に混ざる。
func TestRulepackAtJobRuleNeedsAtExeItself(t *testing.T) {
	const ruleName = "At Job Scheduling (DB)"
	ev := NewSigmaEvaluator()
	if err := ev.LoadRule(rulepackRuleContent(t, ruleName)); err != nil {
		t.Fatalf("%s の読み込みに失敗: %v", ruleName, err)
	}
	if ev.RuleCount() != 1 {
		t.Fatalf("読み込めた規則が %d 件。評価できていない", ev.RuleCount())
	}
	fires := func(image, cmd string) bool {
		event := map[string]interface{}{"type": "process", "image_path": image, "command_line": cmd}
		addPipelineSigmaAliases(event)
		return len(ev.EvaluateEvent(event)) > 0
	}

	for _, tc := range []struct{ image, cmd string }{
		{`C:\Windows\System32\at.exe`, `at.exe 23:00 /every:M cmd /c C:\Temp\p.bat`},
		{`C:\Windows\System32\AT.EXE`, `AT 09:00 powershell -nop -w hidden -f C:\x.ps1`},
	} {
		if !fires(tc.image, tc.cmd) {
			t.Errorf("鳴るべき at.exe の実行で鳴らない: %s", tc.cmd)
		}
	}
	for _, tc := range []struct{ image, cmd string }{
		{`C:\Windows\System32\NETSTAT.EXE`, `"C:\Windows\system32\NETSTAT.EXE" -ano`},
		{`C:\Windows\System32\netstat.exe`, `netstat.exe -ano | findstr cmd`},
		{`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `powershell -c "netstat.exe -ano"`},
		{`C:\Windows\System32\cmd.exe`, `cmd /c C:\Tools\format.exe x`},
	} {
		if fires(tc.image, tc.cmd) {
			t.Errorf("at.exe ではない実行で鳴っている: %s", tc.cmd)
		}
	}
}
