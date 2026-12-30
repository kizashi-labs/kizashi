package detection

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// **DB ルールが鳴らしたアラートは、そのルールの行を指していること。**
//
// これが欠けると `alerts.rule_id` が NULL で保存され、`alerts` と `rules` を
// 結合する検査が**そのルールは一度も発火していない**と読む。外形は正常で、
// アラートは画面に出ているので、誰も気づかない。
//
// 実測 (2026-09-15, 検証EC2):
//
//	直近 7 日の [Sigma] アラート           4,771 件がすべて rule_id NULL
//	うち rules に同名の行があるもの         2,317 件
//	Firewall Configuration Discovery …      7 日で 631 回発火
//	  ↑ curate 有効なのに InertRules では「7 日間発火 0」に数えられていた
//	edr_curate_inert_rules                  1,914（実態より大きい）
//
// **より重いのは MonitorFP の方。** 騒がしくなった curate 有効ルールを自動隔離
// する安全網が同じ結合を使っており、**一度も作動できていなかった**。
// `CurateScheduler` の doc は「被覆が上がる → 誤検知が出たら落ちる」で自己調整
// すると書いているが、ブレーキ側が配線されていないまま autoAdvance で回っていた。
//
// 組み込みルールには `rules` の行が無いので空のままが正しい（NULL になる）。
// ここが留めるのは「**DB 由来なら必ず id を運ぶ**」の一方向だけ。

const ruleIDTestYAML = `
title: RuleID Plumbing Probe
logsource:
  category: process_creation
detection:
  sel:
    Image|endswith: '\probe-rule-id.exe'
  condition: sel
level: medium
`

func TestDBSigmaMatchCarriesRuleID(t *testing.T) {
	const wantID = "7f3d2a10-0000-4000-8000-000000000001"

	// **本番と同じ入口を通す。** `loadDBRule` を直接呼ぶ検査では、
	// `LoadRulesFromDB` の側で id を落とす変異を素通りさせた（実測 2026-09-15:
	// 呼び出し側で `id` を `""` に差し替えても、この検査は緑のままだった）。
	ev := NewSigmaEvaluator()
	if err := ev.loadDBRuleRow(dbSigmaRow{
		ID:       wantID,
		Name:     "RuleID Plumbing Probe",
		Content:  ruleIDTestYAML,
		Severity: 5,
	}); err != nil {
		t.Fatalf("loadDBRuleRow: %v", err)
	}

	matches := ev.EvaluateEvent(map[string]interface{}{
		"type":  "process",
		"Image": `C:\tmp\probe-rule-id.exe`,
	})
	if len(matches) != 1 {
		t.Fatalf("マッチ数 = %d, want 1（テストのルールかイベントが噛み合っていません）", len(matches))
	}
	if matches[0].RuleID != wantID {
		t.Errorf("SigmaMatch.RuleID = %q, want %q\n"+
			"**DB ルールの id が評価結果まで運ばれていません。** このまま保存すると "+
			"alerts.rule_id が NULL になり、InertRules は発火しているルールを"+
			"「7 日間発火 0」と数え、MonitorFP は騒がしいルールを一度も隔離できません。",
			matches[0].RuleID, wantID)
	}
}

// 組み込みルールは `rules` に行が無い。**空であることが正しい** ——
// 適当な値を入れると存在しない行を指す外部キー違反になる。
func TestBuiltinSigmaMatchHasNoRuleID(t *testing.T) {
	ev := NewSigmaEvaluator()
	if err := ev.LoadRule(ruleIDTestYAML); err != nil {
		t.Fatalf("LoadRule: %v", err)
	}
	matches := ev.EvaluateEvent(map[string]interface{}{
		"type":  "process",
		"Image": `C:\tmp\probe-rule-id.exe`,
	})
	if len(matches) != 1 {
		t.Fatalf("マッチ数 = %d, want 1", len(matches))
	}
	if matches[0].RuleID != "" {
		t.Errorf("組み込みルールの SigmaMatch.RuleID = %q, want \"\"（行が無いので NULL にする）",
			matches[0].RuleID)
	}
}

// 評価側が id を持っていても、保存側が列に書かなければ同じことになる。
// **この 2 つは別々に壊れる**ので、両方を留める。
func TestInsertAlertWritesRuleIDColumn(t *testing.T) {
	src, err := os.ReadFile("alert_pipeline.go")
	if err != nil {
		t.Fatalf("alert_pipeline.go を読めませんでした: %v", err)
	}
	s := srcscan.Code(src)

	insert := regexp.MustCompile(`(?s)INSERT INTO alerts \((.*?)\)`).FindStringSubmatch(s)
	if insert == nil {
		t.Fatal("alerts への INSERT が見つかりません。走査が壊れています")
	}
	if !strings.Contains(insert[1], "rule_id") {
		t.Errorf("alerts への INSERT の列に rule_id がありません:\n  %s\n"+
			"列に無ければ、評価側が id を運んでいても保存されません（NULL のまま）",
			strings.Join(strings.Fields(insert[1]), " "))
	}

	// Sigma 経路が実際に渡していること。列があっても渡し忘れれば同じ。
	if !regexp.MustCompile(`RuleID:\s*match\.RuleID`).MatchString(s) {
		t.Error("createAlertFromSigma が match.RuleID を insertAlertParams に渡していません。" +
			"列は在るのに常に空が入る状態で、これは NULL と区別がつきません")
	}
}

// **読み出し側も別々に壊れる。** `loadDBRuleRow` を通す検査は「行に id が
// 入っていれば運ぶ」ことしか言えず、**その行に id を詰める前の SELECT と
// Scan** が抜けたら気づけない。`LoadRulesFromDB` は `*pgxpool.Pool` を直接
// 型アサートするので偽の pool を差せず、DB を前提にすると
// `TEST_DATABASE_URL` 無しで丸ごと skip して緑を返す（この repo で何度も
// 起きている偽の緑）。**なのでここは走査で留める。**
func TestSigmaDBQuerySelectsAndScansRuleID(t *testing.T) {
	src, err := os.ReadFile("sigma_db.go")
	if err != nil {
		t.Fatalf("sigma_db.go を読めませんでした: %v", err)
	}
	s := srcscan.Code(src)

	sel := regexp.MustCompile(`(?s)SELECT\s+(.*?)\s+FROM\s+rules`).FindStringSubmatch(s)
	if sel == nil {
		t.Fatal("rules への SELECT が見つかりません。走査が壊れています")
	}
	if !strings.Contains(sel[1], "id") {
		t.Errorf("rules の SELECT に id がありません:\n  %s\n"+
			"読み出さなければ、その先で運びようがありません",
			strings.Join(strings.Fields(sel[1]), " "))
	}
	if !regexp.MustCompile(`Scan\(\s*&row\.ID\b`).MatchString(s) {
		t.Error("Scan が &row.ID を束縛していません。SELECT に id が在っても、" +
			"行に入らなければ loadDBRuleRow には空が渡ります")
	}
}
