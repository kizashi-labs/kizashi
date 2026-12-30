package detection

import "testing"

// 2026-11-16 に検証 EC2 から取った**実測**を、そのまま判定に通す。
//
//	SELECT DISTINCT event_type FROM events_hourly
//	 WHERE bucket > now() - make_interval(days => 30)
//
// **合成の一覧ではない。** 対応表を書き換えたとき、現場の観測で何が死ぬかが
// ここで変わる（台帳 P1-22）。
var observed20261116 = []string{
	"auth", "credential_access", "dns", "file", "host_integrity",
	"image_load", "memory", "network", "process", "process_stats",
	"ps_module", "registry", "script", "service_installed",
	"tls_handshake", "wmi_activity",
}

// 同じ日に DB から取った、有効な sigma ルールの logsource.category と
// その中の最大 severity・自動隔離の有無。
//
//	SELECT (regexp_match(content,'category:[[:space:]]*([a-z0-9_]+)'))[1],
//	       count(*), max(severity), bool_or(auto_isolate)
//	  FROM rules WHERE enabled AND type='sigma' GROUP BY 1
func TestCategoryHasInputAgainstLiveSnapshot(t *testing.T) {
	cases := []struct {
		cat      string
		rules    int
		maxSev   int
		anyIso   bool
		wantLive bool
		why      string
	}{
		{"process_creation", 1603, 10, true, true, "process が届いている"},
		{"ps_script", 164, 9, false, true, "script が満たす（ps_classic は届いていないが関係ない）"},
		{"image_load", 102, 9, false, true, ""},
		{"registry_set", 210, 8, false, true, "registry が満たす"},
		{"registry_event", 33, 9, false, true, ""},
		{"registry_delete", 10, 7, false, true, ""},
		{"registry_add", 1, 5, false, true, ""},
		{"ps_module", 33, 9, false, true, ""},
		{"dns_query", 23, 9, false, true, ""},
		{"dns", 8, 9, false, true, ""},
		{"file_event", 21, 9, false, true, ""},
		{"file_rename", 1, 9, true, true, "file が file_rename も満たす"},
		{"network_connection", 54, 7, false, true, ""},
		{"firewall", 1, 3, false, true, "network が満たす"},
		{"authentication", 3, 6, false, true, "auth が満たす"},
		{"wmi_event", 1, 8, false, true, "wmi_activity が満たす"},
		{"host_integrity", 3, 8, false, true, "届いていた。-ebpf 版は prevention 付きで出荷されている（P1-22、11-17 解明）"},
		{"", 10, 9, true, true, "カテゴリが無いルールは見るものが無い"},

		// ★ここが台帳 P1-22。入力が無いので発火しえない。
		{"create_remote_thread", 9, 9, true, false, "2026-08-02 から届いていない"},
		{"pipe_created", 1, 9, true, false, "8 か月ゼロ。named_pipe も届いていない"},
		{"tamper", 6, 9, false, false, "改ざんが起きたときだけ出る。最後は 2026-10-01（手で入れた開発版の binary_modified）"},
	}

	deadRules, graveRules := 0, 0
	for _, c := range cases {
		got := CategoryHasInput(observed20261116, c.cat)
		if got != c.wantLive {
			t.Errorf("category=%q: CategoryHasInput=%v, want %v（%s）",
				c.cat, got, c.wantLive, c.why)
		}
		if !c.wantLive {
			deadRules += c.rules
			if c.maxSev >= 8 || c.anyIso {
				graveRules += c.rules
			}
		}
	}

	// 実測の規模。**この数が動いたら、現場かルールか対応表が変わっている。**
	if deadRules != 16 {
		t.Errorf("入力の無いルールが %d 本（実測 2026-11-16 は 16 本）", deadRules)
	}
	if graveRules != 16 {
		t.Errorf("うち severity 8 以上または自動隔離が %d 本（実測は 16 本）", graveRules)
	}
}
