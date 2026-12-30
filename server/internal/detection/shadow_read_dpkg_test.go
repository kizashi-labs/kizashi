package detection

import "testing"

// パッケージ更新（dpkg-preconfigure）の /etc/shadow の読み取りでは鳴らさない。
//
// 届く形は検証 EC2 の実イベント（2026-12-26 06:59:30Z、unattended-upgrade が
// libexpat1 を更新した回）。名前は騙れるので、除くのは完全一致と root だけ。
func TestShadowRuleIgnoresPackageUpdatesOnly(t *testing.T) {
	ev := NewSigmaEvaluator()
	LoadBuiltinRules(ev)
	fires := func(process, user string) bool {
		event := map[string]interface{}{
			"type": "file", "platform": "linux", "hostname": "h", "pid": 566305,
			"path": "/etc/shadow", "old_path": "", "file_size": 0,
			"operation": "FILE_ACTION_ACCESS",
		}
		if process != "" {
			event["process_name"] = process
		}
		if user != "" {
			event["username"] = user
		}
		addPipelineSigmaAliases(event)
		for _, m := range ev.EvaluateEvent(event) {
			if m.RuleTitle == "Suspicious Read of /etc/shadow" {
				return true
			}
		}
		return false
	}

	for _, c := range []struct {
		process, user string
		want          bool
	}{
		{"dpkg-preconfigu", "root", false}, // comm は 15 文字で切れて届く
		{"dpkg-preconfigure", "root", false},
		{"cat", "root", true},
		{"dpkg", "root", true},
		{"dpkg-preconfigu", "www-data", true},
		{"dpkg-preconfigu", "notroot", true},
		{"dpkg-preconfigu", "", true},
		{"x-dpkg-preconfigu", "root", true},
		{"dpkg-preconfigu2", "root", true},
		{"", "root", true},
		{"", "", true},
	} {
		if got := fires(c.process, c.user); got != c.want {
			t.Errorf("process=%q user=%q: 発火 = %v, want %v", c.process, c.user, got, c.want)
		}
	}
}
