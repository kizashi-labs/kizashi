package detection

import (
	"strings"
	"testing"
)

// この検知器は alerts テーブル最大の供給源(検証EC2 で 83,456 件)です。既存の
// anomaly_baseline_average_test.go はベースライン SQL の形を見張っていますが、
// **発報の判断そのものは #666 / #901 の 2 度のバグ修正を経てもテストされて
// いませんでした。** ここでテストするのは「どれを鳴らし、どう束ねるか」——
// 実際に誤検知を量産した判断です。

func finding(agent, proc string, actual int, avg, std, z float64) anomalyFinding {
	return anomalyFinding{
		row: anomalyRow{
			agentID:     agent,
			processName: proc,
			actualCount: actual,
			avgCount:    avg,
			stdDev:      std,
			hourOfDay:   22,
		},
		zScore: z,
	}
}

// SSH ログインのたびに動くスクリプト群は、平均が 1 回/時 未満なので
// calcZScore の分母が 1 に張り付き、z ≒ 実行回数になります。運用者が数回
// ログインしただけで 1 回の検知実行から 100 件近いアラートが出ていました。
func TestBuildAnomalyAlerts_LowBaselineBurstIsSuppressed(t *testing.T) {
	// 実測された顔ぶれ(検証EC2 2026-09-01, 同一秒に生成)。
	loginScripts := []string{
		"00-header", "10-help-text", "50-landscape-sy", "91-release-upgr",
		"91-contract-ua-", "95-hwe-eol", "97-overlayroot", "(sd-pam)",
		"(sd-executor)", "systemd-user-ru", "who", "date", "cat",
	}
	var findings []anomalyFinding
	for _, p := range loginScripts {
		// 実測どおり: 平均 0.14 回/時、1 時間に 6〜16 回。
		findings = append(findings, finding("agent-1", p, 10, 0.14, 0, 9.86))
	}

	alerts, suppressed := buildAnomalyAlerts(findings)

	if suppressed != len(loginScripts) {
		t.Errorf("抑制されたのは %d/%d 件。平均 1 回/時 未満のプロセスが 1 時間に "+
			"%d 回動いただけでは頻度異常として鳴らさない約束です。",
			suppressed, len(loginScripts), 10)
	}
	if len(alerts) != 0 {
		t.Errorf("アラートが %d 件生成されました。ログインのたびに動くスクリプトで "+
			"SOC 画面が埋まります (これが実際に 24 時間続いた RDP ブルートフォースを "+
			"埋もれさせました)。", len(alerts))
	}
}

// 抑制は「稀なプロセス」全部ではなく「稀かつ小規模」だけに効かせます。
func TestBuildAnomalyAlerts_LowBaselineLargeBurstStillAlerts(t *testing.T) {
	alerts, suppressed := buildAnomalyAlerts([]anomalyFinding{
		finding("agent-1", "mimikatz", anomalyLowBaselineMinCount, 0.14, 0, 63.86),
	})
	if suppressed != 0 || len(alerts) != 1 {
		t.Fatalf("実行数 %d は下限ちょうどなので鳴るべきです (alerts=%d, suppressed=%d)。"+
			"下限を「以上」ではなく「超過」で書くと、境界の 1 件を静かに失います。",
			anomalyLowBaselineMinCount, len(alerts), suppressed)
	}
}

// ベースラインが 1 以上あるプロセスは下限の対象外。実行回数が小さくても
// 統計的に有意なら鳴らします (下限を全体に掛けると、普段 2 回のプロセスが
// 15 回動いた本物の異常を落とします)。
func TestBuildAnomalyAlerts_EstablishedBaselineIgnoresTheFloor(t *testing.T) {
	alerts, suppressed := buildAnomalyAlerts([]anomalyFinding{
		finding("agent-1", "svchost.exe", 15, 2.0, 1.0, 9.19),
	})
	if suppressed != 0 || len(alerts) != 1 {
		t.Fatalf("平均 2.0 回/時 のプロセスが 15 回動いた異常が落ちました "+
			"(alerts=%d, suppressed=%d)。実行回数の下限は平均 1 未満の群だけに "+
			"掛ける約束です。", len(alerts), suppressed)
	}
}

// 束ねの本体: 1 回の実行 × 1 エージェント = アラート 1 件。
func TestBuildAnomalyAlerts_GroupsPerAgentPerRun(t *testing.T) {
	findings := []anomalyFinding{
		finding("agent-1", "proc-a", 100, 0.5, 0, 99.5),
		finding("agent-1", "proc-b", 40, 0.5, 0, 39.5),
		finding("agent-2", "proc-c", 60, 0.5, 0, 59.5),
		finding("agent-1", "proc-d", 80, 0.5, 0, 79.5),
	}

	alerts, _ := buildAnomalyAlerts(findings)

	if len(alerts) != 2 {
		t.Fatalf("アラートが %d 件。エージェント 2 台ぶんで 2 件になる約束です "+
			"(以前はプロセス 1 件ごとに 1 件で、同一秒に 100 件出ていました)。", len(alerts))
	}

	first := alerts[0]
	if first.AgentID != "agent-1" {
		t.Errorf("1 件目が %s。エージェントの順序は最初に現れた順で安定させる約束です。", first.AgentID)
	}
	// z 最大の proc-a が代表。
	if !strings.Contains(first.Title, "3件のプロセス") || !strings.Contains(first.Title, "proc-a") {
		t.Errorf("タイトルが %q。束ねた件数と z 最大のプロセス名が要ります "+
			"(件数が無いと 1 件の異常と区別できません)。", first.Title)
	}
	// 束ねても中身は落とさない。
	for _, p := range []string{"proc-a", "proc-b", "proc-d"} {
		if !strings.Contains(first.Description, p) {
			t.Errorf("説明文に %q がありません。束ねることは情報を捨てることでは "+
				"ないので、全プロセスが列挙されている必要があります。", p)
		}
	}
	if strings.Contains(first.Description, "proc-c") {
		t.Error("別エージェントの proc-c が混ざっています。エージェントを跨いで " +
			"束ねると、どの端末の異常か分からなくなります。")
	}
	// severity / score は群の最大値 (z=99.5 → 上限で頭打ち)。
	if first.Severity != anomalyMaxSeverity {
		t.Errorf("severity=%d。群の最大 z を採り、%d で頭打ちにする約束です。",
			first.Severity, anomalyMaxSeverity)
	}
}

// 1 件だけの実行では、束ねる前と同じ説明文のままにします
// (画面と既存の重複排除キーを不必要に変えないため)。
func TestBuildAnomalyAlerts_SingleFindingKeepsTheOriginalShape(t *testing.T) {
	alerts, _ := buildAnomalyAlerts([]anomalyFinding{
		finding("agent-1", "wget", 50, 1.5, 0.5, 39.6),
	})
	if len(alerts) != 1 {
		t.Fatalf("alerts=%d", len(alerts))
	}
	if alerts[0].Title != "異常なプロセス実行パターン: wget" {
		t.Errorf("タイトルが %q。1 件のときは従来どおりプロセス名だけの約束です。", alerts[0].Title)
	}
	if !strings.Contains(alerts[0].Description, "直近1時間の実行数: 50") {
		t.Errorf("説明文が %q。1 件のときの書式は変えない約束です。", alerts[0].Description)
	}
}

// 列挙を打ち切ったことは必ず本文に書きます。黙って上位だけ出すと
// 「これで全部」と読まれます。
func TestBuildAnomalyAlerts_TruncationIsStated(t *testing.T) {
	var findings []anomalyFinding
	const n = anomalyMaxProcessesInDescription + 7
	for i := 0; i < n; i++ {
		findings = append(findings,
			finding("agent-1", string(rune('a'+i))+"-proc", 100-i, 0.5, 0, float64(100-i)))
	}

	alerts, _ := buildAnomalyAlerts(findings)
	if len(alerts) != 1 {
		t.Fatalf("alerts=%d", len(alerts))
	}
	desc := alerts[0].Description

	if !strings.Contains(desc, "他 7 件") {
		t.Errorf("省略した 7 件が本文に書かれていません。説明文:\n%s", desc)
	}
	if !strings.Contains(alerts[0].Title, "17件のプロセス") {
		t.Errorf("タイトルが %q。列挙は打ち切っても、件数は実数の 17 でなければ "+
			"なりません。", alerts[0].Title)
	}
}
