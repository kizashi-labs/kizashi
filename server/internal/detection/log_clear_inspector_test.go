package detection

import "testing"

// Amazon Inspector が自分の検査ログを消す動きでは鳴らさない。
//
// 届く形は検証 EC2 の実アラート（2026-12-19〜24 の 4 件、親は SSM が起動した sh）。
// 除くのは、引数がそのログ 1 種類だけのとき。
func TestLogClearingIgnoresInspectorOwnLogOnly(t *testing.T) {
	ev := NewSigmaEvaluator()
	LoadBuiltinRules(ev)
	fires := func(cmd string) bool {
		event := map[string]interface{}{
			"type": "process", "platform": "linux", "hostname": "h", "pid": 4242,
			"action": "create", "process_name": "rm", "image_path": "/usr/bin/rm",
			"username": "root", "parent_name": "sh", "command_line": cmd,
		}
		addPipelineSigmaAliases(event)
		for _, m := range ev.EvaluateEvent(event) {
			if m.RuleTitle == "System Log Clearing (Linux/macOS)" {
				return true
			}
		}
		return false
	}
	const own = "rm -f /var/log/amazon/inspector/scitor.log"
	for _, c := range []struct {
		cmd  string
		want bool
	}{
		{own + "*", false},
		{own, false},
		{own + " /var/log/amazon/inspector/scitor.log.1", false},
		{own + "* /var/log/auth.log", true},
		{own + "/../../../auth.log", true},
		{own + "; rm -rf /var/log", true},
		{own + "\nrm -f /var/log/syslog", true},
		{"rm -f /var/log/amazon/inspector/other.log", true},
		{"rm -rf /var/log/amazon/inspector/scitor.log", true},
		{"rm -f /var/log/auth.log", true},
		{"sh -c \"" + own + "; truncate -s 0 /var/log/wtmp\"", true},
	} {
		if got := fires(c.cmd); got != c.want {
			t.Errorf("%q: 発火 = %v, want %v", c.cmd, got, c.want)
		}
	}
}
