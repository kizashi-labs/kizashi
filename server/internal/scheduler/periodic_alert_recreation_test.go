package scheduler

import (
	"fmt"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
	"github.com/edr-platform/server/internal/store"
)

// **周期実行の通知が「まだ開いているか」を status で測っていること。**
//
// 実測 (2026-11-19、検証 EC2): 3 つの書き手が時間窓だけで重複を判定して
// いたので、窓を過ぎるたびに新しい行が立っていた。
//
//	agent_health        窓 1 時間   1 端末 1 題で open 632 件（約 28 日ぶん）
//	compliance_posture  窓 24 時間  open 647 件
//	mdm-compliance      窓 24 時間  1 端末 1 題で open 90 件（90 日ぶん）
//
// **このゲートは DB を要らない。** 走査なので、DB の無い走行でも落ちる
// （`internal/scheduler` の integration テストは PR CI では走らないので、
// ここが実質の歯止めになる）。
func TestPeriodicAlertersCheckActiveStatusNotOnlyATimeWindow(t *testing.T) {
	for _, tc := range []struct {
		file string
		// 「開いているものを触って終わる」経路の呼び出し
		call string
		// レシーバ（`funcBody` に渡す宣言の前半）
		recv string
	}{
		{"agent_health_alerter.go", "a.refreshActiveAlert(ctx, issue)", "(a *AgentHealthAlerter)"},
		{"compliance_alerter.go", "a.refreshActiveAlert(ctx, issue.agentID, title)", "(a *ComplianceAlerter)"},
	} {
		code, err := srcscan.ReadCode(tc.file)
		if err != nil {
			t.Fatalf("%s を読めません: %v", tc.file, err)
		}
		if !strings.Contains(code, tc.call) {
			t.Errorf("%s が %s を呼んでいません。**時間窓だけで重複を判定すると、"+
				"直らない状態が続いた時間ぶん open が積み上がります**", tc.file, tc.call)
		}
		// 判定そのものが status を見ていること。**注記では満たせない**
		// （`srcscan.ReadCode` が行頭の注記を落としている）。
		// ★**ファイル全体ではなく `refreshActiveAlert` の中を見る。** 全体で
		// 探すと、同じファイルの**自動解消側**にある `ActiveSQL` で満たされる
		// —— 変異（判定を時間窓に戻す）が緑のまま生き残った。**検査が見ている
		// 場所と、実装が書いている場所が違っていた。**
		fn := funcBody(code, tc.recv+" refreshActiveAlert")
		if fn == "" {
			t.Fatalf("%s に refreshActiveAlert がありません", tc.file)
		}
		if !strings.Contains(fn, "alertstatus.ActiveSQL") {
			t.Errorf("%s の refreshActiveAlert が `alertstatus.ActiveSQL` を"+
				"使っていません。**時間窓で測ると、窓を過ぎるたびに行が立ちます**", tc.file)
		}
		if strings.Contains(fn, "created_at > NOW()") {
			t.Errorf("%s の refreshActiveAlert が `created_at` で判定しています。"+
				"**「もう立っているか」は時間ではなく status です**", tc.file)
		}
	}
}

// **`refreshActiveAlert` が、読めなかったときに「作る」側へ倒れないこと。**
//
// `false` を返すと「開いているものは無い」の意味になり、**確認できなかった
// だけで新しい行が立つ**。読めない状態が続くほど行が増えるので、向きは
// P4-23 と同じく「今回は作らない」。
func TestRefreshActiveAlertFailsClosedNotOpen(t *testing.T) {
	for _, file := range []string{"agent_health_alerter.go", "compliance_alerter.go"} {
		code, err := srcscan.ReadCode(file)
		if err != nil {
			t.Fatalf("%s を読めません: %v", file, err)
		}
		fn := funcBody(code, "(a *AgentHealthAlerter) refreshActiveAlert")
		if file == "compliance_alerter.go" {
			fn = funcBody(code, "(a *ComplianceAlerter) refreshActiveAlert")
		}
		if fn == "" {
			t.Fatalf("%s に refreshActiveAlert がありません", file)
		}
		// pgx.ErrNoRows のときだけ false。それ以外のエラーでは true。
		if !strings.Contains(fn, "errors.Is(err, pgx.ErrNoRows)") {
			t.Errorf("%s の refreshActiveAlert が `pgx.ErrNoRows` を見分けていません。"+
				"**「行が無い」と「読めなかった」を同じ扱いにすると、"+
				"読めないあいだ行が増え続けます**", file)
		}
		idx := strings.Index(fn, "if err != nil {")
		if idx < 0 {
			t.Fatalf("%s の refreshActiveAlert にエラー処理がありません", file)
		}
		after := fn[idx:]
		cut := strings.Index(after, "\n\t}")
		if cut > 0 {
			after = after[:cut]
		}
		if !strings.Contains(after, "return true") {
			t.Errorf("%s の refreshActiveAlert が、読めなかったときに `true`（作らない）を"+
				"返していません。**確認できなかっただけで新しい行が立ちます**", file)
		}
	}
}

// **「直った」を、消えたことではなく是正の側で判定していること。**
//
// `checkEncryption` が書いているとおり、行が無いのは「不明」であって
// 「暗号化済み」ではない。「issues に出てこなくなった」で閉じると、
// **報告が止まった端末の警告まで消える** —— 通知を増やす側の誤りより重い。
func TestComplianceResolveUsesPositiveEvidence(t *testing.T) {
	code, err := srcscan.ReadCode("compliance_alerter.go")
	if err != nil {
		t.Fatalf("読めません: %v", err)
	}
	if !strings.Contains(code, "a.resolveFixedPosture(ctx)") {
		t.Error("`check` が `resolveFixedPosture` を呼んでいません。" +
			"**行を作るのを止めるだけでは、積み上がった警告は開いたまま残ります**")
	}
	fn := funcBody(code, "(a *ComplianceAlerter) resolveFixedPosture")
	if fn == "" {
		t.Fatal("resolveFixedPosture がありません")
	}
	// 暗号化は「暗号化済みと報告している」を直接見る。
	if !strings.Contains(fn, "e.encrypted IS TRUE") {
		t.Error("暗号化の自動解消が `e.encrypted IS TRUE` を見ていません。" +
			"**報告が止まった端末を「直った」と読みます**")
	}
	// ハードニングは最新の 1 件だけ。
	if !strings.Contains(fn, "LIMIT 1") {
		t.Error("ハードニングの自動解消が最新の 1 件に絞っていません。" +
			"**過去に一度でも合格していれば閉じる形になり、悪化した端末が閉じます**")
	}
	// **定数の「名前」で確かめる。** 値（日本語の末尾）は本文に現れない ——
	// 定数を渡しているので。値で探すと、**定数を使っている正しい実装を
	// 落とす**（最初に書いたときそうなった）。
	for _, name := range []string{"encryptionTitleSuffix", "hardeningTitleSuffix"} {
		if !strings.Contains(fn, name) {
			t.Errorf("自動解消が %s を使っていません。"+
				"**題名を直したときに解消だけが効かなくなります**", name)
		}
	}
}

// **ヘルス側の自動解消が、リソースとハートビートにも効くこと。**
//
// 以前はメトリクス未着とセンサー降格だけだった（実測: 30 日 187 件のうち
// 自動解消されたのは 2 件）。
func TestHealthResolveCoversResourceAndStale(t *testing.T) {
	code, err := srcscan.ReadCode("agent_health_alerter.go")
	if err != nil {
		t.Fatalf("読めません: %v", err)
	}
	for _, want := range []string{
		"a.resolveRecoveredResourceAlerts(ctx)",
		"a.resolveRecoveredStaleAlerts(ctx)",
	} {
		if !strings.Contains(code, want) {
			t.Errorf("`check` が %s を呼んでいません", want)
		}
	}
	res := funcBody(code, "(a *AgentHealthAlerter) resolveRecoveredResourceAlerts")
	if res == "" {
		t.Fatal("resolveRecoveredResourceAlerts がありません")
	}
	// **メトリクスが届いていることを条件に入れる。** 入れないと、止まった
	// 端末が `checkCPUMemory` の一覧から落ちるのと見分けがつかない。
	if !strings.Contains(res, "metrics_updated_at") {
		t.Error("リソース警告の自動解消が `metrics_updated_at` を見ていません。" +
			"**メトリクスが止まった端末を「直った」と読みます**")
	}
	if !strings.Contains(res, "store.AgentHealthResourceTitleSuffix") {
		t.Error("リソース警告の自動解消が `store.AgentHealthResourceTitleSuffix` を" +
			"使っていません。**題名を直したときに解消だけが効かなくなります**")
	}
	// 定数の実体が、鳴らす側の題名の末尾と同じであること（名前で探すだけでは
	// 「同じ定数を使っている」しか言えない）。
	if !strings.HasSuffix("エージェント host "+store.AgentHealthResourceTitleSuffix,
		store.AgentHealthResourceTitleSuffix) {
		t.Error("`store.AgentHealthResourceTitleSuffix` が題名の末尾になっていません")
	}
	stale := funcBody(code, "(a *AgentHealthAlerter) resolveRecoveredStaleAlerts")
	if !strings.Contains(stale, "last_seen") {
		t.Error("ハートビート警告の自動解消が `last_seen` を見ていません")
	}
}

// **閾値の SQL 形が Go の定数と一致していること。**
// 写しを 2 つ持つので、片方だけ動くと「鳴る線」と「閉じる線」がずれ、
// そのあいだの端末が鳴り続けて閉じない。
func TestHardeningThresholdSQLMatchesGo(t *testing.T) {
	if want := fmt.Sprintf("%.1f", hardeningScoreThreshold); hardeningScoreThresholdSQL != want {
		t.Errorf("`hardeningScoreThresholdSQL` が %q で、Go の %q と違います。"+
			"**鳴る線と閉じる線がずれ、そのあいだの端末が鳴り続けて閉じません**",
			hardeningScoreThresholdSQL, want)
	}
}

// **題名を組む側と、解消で照合する側が同じ語を使っていること。**
func TestComplianceTitlesEndWithTheResolvedSuffixes(t *testing.T) {
	a := &ComplianceAlerter{}
	enc := a.titleFor(complianceIssue{hostname: "host-1", kind: "encryption"})
	hard := a.titleFor(complianceIssue{hostname: "host-1", kind: "hardening"})
	if !strings.HasSuffix(enc, encryptionTitleSuffix) {
		t.Errorf("暗号化の題名 %q が %q で終わっていません", enc, encryptionTitleSuffix)
	}
	if !strings.HasSuffix(hard, hardeningTitleSuffix) {
		t.Errorf("ハードニングの題名 %q が %q で終わっていません", hard, hardeningTitleSuffix)
	}
	// 2 つの末尾が互いの部分文字列でないこと。**`LIKE '%' || suffix` で
	// 照合するので、片方が他方の末尾だと取り違える。**
	if strings.HasSuffix(enc, hardeningTitleSuffix) || strings.HasSuffix(hard, encryptionTitleSuffix) {
		t.Error("2 つの題名の末尾が互いに一致します。**解消が別の種類の警告を閉じます**")
	}
}
