//go:build windows

package windows

import "testing"

// ネットワークと DNS の ETW は既定で試す（2026-11-10）。止めるのは明示の 0 だけ。
// 重いセンサーの opt-in（EDR_AGENT_ETW）とは別のスイッチであること。
func TestETWNetworkIsOnByDefault(t *testing.T) {
	cases := []struct {
		val  string
		want bool
	}{
		{"", true},
		{"1", true},
		{"true", true},
		{"0", false},
		{"false", false},
		{"No", false},
		{" off ", false},
	}
	for _, c := range cases {
		t.Setenv("EDR_AGENT_ETW_NETWORK", c.val)
		if got := etwNetworkEnabled(); got != c.want {
			t.Errorf("EDR_AGENT_ETW_NETWORK=%q: got %v, want %v", c.val, got, c.want)
		}
	}
}

// 重いセンサーは今までどおり opt-in のまま（既定で動かない）。
func TestHeavyETWSensorsStayOptIn(t *testing.T) {
	t.Setenv("EDR_AGENT_ETW", "")
	t.Setenv("EDR_AGENT_ETW_NETWORK", "")
	if etwEnabled() {
		t.Error("EDR_AGENT_ETW 未設定で重いセンサーが有効になっています")
	}
	if !etwNetworkEnabled() {
		t.Error("ネットワーク・DNS の ETW が既定で無効です")
	}
}
