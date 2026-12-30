package detection

import "testing"

// TestRulepackEventLogClearMatchesOnlyTheClearVerb は出荷する rulepack の
// "Clear Windows Event Logs (DB)" を実際に評価する (#672)。
//
// DB 版は `CommandLine|contains|all: [wevtutil, cl]` で、**"cl" を部分文字列として
// 含めば何でも**鳴った。エージェントは再起動のたびに ETW マニフェストを
//
//	wevtutil.exe uninstall-manifest "C:\Program Files\EDR Agent\…"
//	wevtutil.exe install-manifest   "C:\Program Files\EDR Agent\…"
//
// と登録し直すが、パスや引数に "cl" が紛れれば sev8 の「ログ消去」になり、
// 隔離解除の直後の相関（KILLCHAIN → 再隔離）の材料になっていた
// （2026-08-05 実測、33 秒差）。builtin 版（sigma_builtins.go）は
// " cl " / clear-log だけを見ており、同じ題で 2 つの経路が別の一致論理を
// 持っていた（CLAUDE.md の「二重管理」）。
func TestRulepackEventLogClearMatchesOnlyTheClearVerb(t *testing.T) {
	const ruleName = "Clear Windows Event Logs (DB)"

	ev := NewSigmaEvaluator()
	if err := ev.LoadRule(rulepackRuleContent(t, ruleName)); err != nil {
		t.Fatalf("%s の読み込みに失敗: %v", ruleName, err)
	}
	if ev.RuleCount() != 1 {
		t.Fatalf("読み込めた規則が %d 件。評価できていない", ev.RuleCount())
	}
	fires := func(image, cmd string) bool {
		event := map[string]interface{}{
			"type":         "process",
			"image_path":   image,
			"command_line": cmd,
		}
		addPipelineSigmaAliases(event)
		return len(ev.EvaluateEvent(event)) > 0
	}

	const wevtutil = `C:\Windows\System32\wevtutil.exe`
	for _, cmd := range []string{
		`wevtutil.exe cl Security`,
		`wevtutil cl System`,
		`"C:\Windows\System32\wevtutil.exe" cl Application`,
		`wevtutil.exe clear-log Security`,
		`wevtutil clear-log "Microsoft-Windows-Sysmon/Operational"`,
	} {
		if !fires(wevtutil, cmd) {
			t.Errorf("ログ消去で鳴らない: %s", cmd)
		}
	}
	if !fires(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, `powershell -c Clear-EventLog -LogName Security`) {
		t.Error("Clear-EventLog で鳴らない")
	}

	for _, cmd := range []string{
		// エージェント自身の ETW マニフェスト登録（パスに "cl" を含む例）
		`wevtutil.exe install-manifest "C:\Program Files\EDR Agent\edr-agent.man" /rf:"C:\Program Files\EDR Agent\edr-agent.exe" /mf:"C:\Program Files\EDR Agent\edr-agent.exe" /pf:"C:\Program Files\EDR Agent\Include\edr-agent.dll"`,
		`wevtutil.exe uninstall-manifest "C:\Program Files\EDR Agent\edr-agent.man"`,
		// ログの読み取り・一覧・設定（消去ではない）
		`wevtutil qe Security /c:5 /rd:true /f:text`,
		`wevtutil el`,
		`wevtutil gl "Microsoft-Windows-PowerShell/Operational"`,
		`wevtutil epl Security C:\backup\security-clone.evtx`,
	} {
		if fires(wevtutil, cmd) {
			t.Errorf("消去ではない wevtutil で鳴っている: %s", cmd)
		}
	}
}
