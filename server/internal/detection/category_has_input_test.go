package detection

import "testing"

// 観測された種別だけでカテゴリが満たされるか。**DB を要らない純粋な判定。**
func TestCategoryHasInput(t *testing.T) {
	// 2026-11-16 に検証 EC2 の events_hourly（90 日窓）で観測された 15 種。
	observed := []string{
		"process", "image_load", "file", "network", "dns", "process_stats",
		"auth", "tls_handshake", "registry", "service_installed", "memory",
		"script", "credential_access", "wmi_activity", "ps_module",
	}

	cases := []struct {
		cat  string
		want bool
		why  string
	}{
		{"process_creation", true, "process が届いている"},
		{"image_load", true, "image_load が届いている"},
		{"registry_set", true, "registry が届いている"},
		// ★ここが本題。どちらの種別も観測されていない。
		{"pipe_created", false, "pipe_created も named_pipe も届いていない"},
		{"create_remote_thread", false, "2026-08-02 から届いていない"},
		// ★誤検出を防ぐ側。種別 ps_classic は無いが、script が同じカテゴリを満たす。
		{"ps_script", true, "ps_classic は無いが script が満たす"},
		{"process_access", true, "credential_access が満たす"},
		{"", true, "カテゴリが無いルールは見るものが無い"},
	}
	for _, c := range cases {
		if got := CategoryHasInput(observed, c.cat); got != c.want {
			t.Errorf("CategoryHasInput(%q) = %v, want %v（%s）", c.cat, got, c.want, c.why)
		}
	}
}

// 観測が空のときに「全部満たされている」と答えないこと。
// **測れていないのと満たされているのを混ぜない。**
func TestCategoryHasInputEmptyObservedIsNotSatisfied(t *testing.T) {
	if CategoryHasInput(nil, "process_creation") {
		t.Error("観測ゼロで process_creation を満たすと答えています" +
			"（0 件は「全部届いている」ではありません）")
	}
	if !CategoryHasInput(nil, "") {
		t.Error("カテゴリが空なら、観測ゼロでも true であるべきです")
	}
}

// 知らない種別は、どのカテゴリも満たさない（categoryCompatible と同じ性質）。
func TestCategoryHasInputUnknownEventType(t *testing.T) {
	if CategoryHasInput([]string{"no_such_event_type"}, "process_creation") {
		t.Error("対応表に無い種別で process_creation を満たすと答えています")
	}
}
