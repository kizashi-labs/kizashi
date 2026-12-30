package detection_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// **アラートを書く場所と、通知を出す場所が一致していません。**
//
// `AlertPipeline` は `notifyAlertCreated` を通しますが、スケジューラ系や
// ハンドラ系は `INSERT INTO alerts` を自前で撃っており、後段が付いて
// いません。この repo で繰り返している「所有権が移ったのに後段が移らない」
// の一例です。
//
// ## 実測 (2026-09-29, 検証EC2, 直近 24h)
//
//	出自                   sev>=8   対応する通知
//	sigma                      47   あり
//	behavioral                 42   あり（42 件一致）
//	heuristic                  15   あり（15 件一致）
//	vulnerability_scanner      43   **0 件**（全期間でも 0）
//	heartbeat                   2   **0 件**
//
// 件名に CVE / 脆弱 / vuln を含む通知は、**全期間で 0 件**でした。
// 1 日 43 件の sev>=8 が、誰にも届かないまま `alerts` に積まれています。
//
// ## この検査が守るもの
//
// **「直す」ことではありません。** 脆弱性は毎日同じものが再検出されるので、
// そのまま繋ぐと 1 日 43 通になります。繋ぐ／繋がないは出自ごとの判断で、
// 抑制の設計とセットです。
//
// ここで留めるのは **「新しい書き手が、黙って 30 個目になること」** です。
// 書き手を足したら、このどちらかの表に載せる必要があります。

// notifyingAlertWriters は、書いたアラートが通知経路に乗るファイル。
var notifyingAlertWriters = map[string]string{
	"detection/alert_pipeline.go": "notifyAlertCreated → Dispatcher.Notify（severity >= 5 で送信）",
	// **同じ PR で繋いだので、同じ PR で表を動かします。**
	// 事実を変える側が台帳を追随させないと、表だけが古い主張を続けます
	// —— この file 自身が「古い表は、直したつもりの箇所を隠します」と
	// 書いている、その状態になります。
	"scheduler/heartbeat_monitor.go": "notifyOffline → Notifier.Notify（severity 8 固定・1 回の離脱につき 1 件）",
	// 2026-11-16 に繋いだ。#1540 で「新しく見つかったときだけ作る」になり、
	// 30 日で sev>=8 が 4 件（通知 0 件）まで減ったので、新しい 1 件 = 1 通で済む。
	"scheduler/vulnerability_scanner.go": "notifyVulnAlert → Notifier.Notify（新しく見つかった脆弱性 1 件につき 1 件。最小深刻度はチャンネルが決める）",

	// 2026-12-04 に「未調査」19 件を 1 件ずつ決め、要る 8 件を繋いだ（台帳 P4-18）。
	// 実測 (検証EC2): 8 件とも直近 30 日の書き込みは 0 件（mobile-mtd は 2026-06-27 に
	// 最大深刻度 9 を含む 13 件、retro_ioc は 2026-07 に 526 件・最大 5）。今の量ではなく、
	// **書いたときに深刻度 8 以上を出しうるか**で決めた。
	"detection/risk_action.go":                   "notifyStored → AlertNotifier.Notify（自動隔離とその失敗、深刻度 10。失敗は最初の 1 回だけ）",
	"scheduler/cert_expiry_checker.go":           "sendAlertNotification（期限切れ 9・7 日以内 7。ドメインごと 24 時間に 1 件）",
	"scheduler/mdm_credential_expiry_checker.go": "sendAlertNotification（期限切れ 9・7 日以内 7。統合ごと 24 時間に 1 件）",
	"scheduler/retro_ioc_hunter.go":              "alertNotifyBatch（深刻度は IOC のまま最大 10。走査ごと・テナントごとに上位 3 件＋まとめ 1 通）",
	"scheduler/retro_rule_hunter.go":             "alertNotifyBatch（深刻度はルールのまま。1 回 200 件まで作るので、走査ごと・テナントごとに上位 3 件＋まとめ 1 通）",
}

// silentAlertWriters は、書いても通知しないファイル。**理由を書いたものだけが
// ここに入ります。** 「未調査」と書いてよい —— 推測を断定形で書くより、
// 調べていないことが分かる方が次の人の役に立ちます。
//
// **この表を短くするのが目的ではありません。** 消すときは、通知を繋いだか、
// 書き手そのものを消したかのどちらかであるべきです。
var silentAlertWriters = map[string]string{
	// ── 実測で「鳴るべきなのに鳴っていない」もの ──
	//
	// 出自ごとの分布 (2026-09-29, 検証EC2, 直近 30 日):
	//
	//	source                  全件    sev>=8   最大
	//	vulnerability_scanner   9281       482      9   ← 通知 0 件
	//	heartbeat               1357         7      8   ← 通知 0 件
	//
	// ── 下限に届かないので、繋いでも今は何も変わらないもの ──
	//
	// チャンネルの min_severity は 8（実測）。下の出自は 30 日間で一度も
	// 8 に達していないので、**通知経路を付けても 1 通も増えません。**
	// 「繋がっていない」ことと「届くべきものが届いていない」ことは別です。
	//
	//	source                    最大   全件
	//	memory                       7    579
	//	agent_health                 5    692
	//	frequency_anomaly            5    504
	//	mdm-compliance               5     90
	//	cryptomining                 5     57
	//	insider_threat_detector      4    160
	//	compliance_posture           4    150
	//
	"scheduler/agent_health_alerter.go": "出自 agent_health は 30 日の最大 severity が 5。下限 8 に届かない。",
	"scheduler/compliance_alerter.go":   "出自 compliance_posture は 30 日の最大が 4。下限 8 に届かない。",

	// ── 2026-12-04 に調べて「要らない」と決めたもの ──
	"scheduler/darkweb_scheduler.go":  "要らない。sendUrgentAlert が Slack・webhook・メールへ自前で即時通知している。Dispatcher にも送ると二重に鳴る。全期間 0 件。",
	"scheduler/dead_agent_cleanup.go": "要らない。深刻度 5 固定で下限 8 に届かない。全期間 2 件。",
	"remediation/engine.go":           "要らない。auto_remediation は深刻度 7 固定。修復の notify アクションは SetNotifier で別に Dispatcher へ繋いである（#2223）。全期間 0 件。",
	"api/handlers/ingest_handler.go":  "要らない。Wazuh からの転送で、鳴らすのは転送元（Wazuh の通知）の役目。量の上限も無い。全期間 0 件。",

	// ── 通知しないのが正しいもの ──
	"store/alerts.go":  "共通の書き込み口。呼び出し側が通知を決める。",
	"cmd/seed/main.go": "デモ用の投入（出自 custom、最終 2026-09-03）。通知しないのが正しい。",
}

// alertWriterFloor は走査で見つかる書き手の下限です。**上限ではありません。**
// 実測 (2026-09-29, origin/main): 29 ファイル。
// 実測 (2026-12-04): 28 ファイル（2 つの表の合計 11＋17 と一致）。下限を実数に揃えた。
// 実測 (2026-12-08): 27 ファイル。network_anomaly_detector.go を消した分（台帳 P3-7。
// 書き手の無い network_connections を読み、一度も鳴っていなかった）。
// 書き手を消したら（表からも消すことになるので）ここも下げてよい。
//
// 走査が壊れて 0 件になると、下の突き合わせは 1 度も回らず「全部一致」で
// 緑を返します。**それを防ぐためだけの数字です。**
const alertWriterFloor = 12

func TestEveryAlertWriterIsClassified(t *testing.T) {
	found := scanAlertWriters(t, "../..")

	if len(found) < alertWriterFloor {
		t.Fatalf("`INSERT INTO alerts` を %d ファイルしか見つけられていません（下限 %d）。"+
			"走査が壊れると、この検査は何も見ずに緑を返します", len(found), alertWriterFloor)
	}

	for _, rel := range found {
		_, notifying := notifyingAlertWriters[rel]
		_, silent := silentAlertWriters[rel]
		switch {
		case notifying && silent:
			t.Errorf("%s が両方の表にあります。どちらか一方にしてください", rel)
		case !notifying && !silent:
			t.Errorf("%s が `INSERT INTO alerts` を撃っていますが、どちらの表にもありません。\n"+
				"  **アラートを書く場所と通知を出す場所は一致していません。**\n"+
				"  通知経路を付けたなら notifyingAlertWriters に、付けないなら\n"+
				"  silentAlertWriters に理由つきで足してください（「未調査」と書いてよい）。\n"+
				"  実測 (2026-09-29): vulnerability_scanner は 24h で sev>=8 を 43 件作り、\n"+
				"  通知は全期間で 0 件でした。黙って 30 個目にならないための表です。", rel)
		}
	}

	// 表にあるのにファイルが無い（移動・削除）＝表が古い。
	have := map[string]bool{}
	for _, rel := range found {
		have[rel] = true
	}
	var stale []string
	for rel := range notifyingAlertWriters {
		if !have[rel] {
			stale = append(stale, rel)
		}
	}
	for rel := range silentAlertWriters {
		if !have[rel] {
			stale = append(stale, rel)
		}
	}
	sort.Strings(stale)
	for _, rel := range stale {
		t.Errorf("表に %s がありますが、`INSERT INTO alerts` を撃つファイルとして"+
			"見つかりません。移動か削除なら表も直してください —— **古い表は、"+
			"直したつもりの箇所を隠します**", rel)
	}
}

// **通知経路を持つ側が空にならないこと。** 1 件も無い状態は、
// `notifyAlertCreated` の結線が外れたときの形です（この repo で実際に
// 3 回起きています）。
func TestAtLeastOneAlertWriterNotifies(t *testing.T) {
	if len(notifyingAlertWriters) == 0 {
		t.Fatal("通知経路を持つ書き手が 0 件です。結線が外れています")
	}
	for rel := range notifyingAlertWriters {
		// 表のパスは server/ からの相対で internal/ を落としてあるので、
		// 読むときは両方の置き場所を試します。
		body, err := os.ReadFile(filepath.Join("../..", "internal", rel))
		if err != nil {
			body, err = os.ReadFile(filepath.Join("../..", rel))
		}
		if err != nil {
			t.Errorf("%s を読めません: %v", rel, err)
			continue
		}
		s := string(body)
		if !containsAny(s, notifyCalls) {
			t.Errorf("%s は通知する側の表に入っていますが、通知の呼び出しが"+
				"見つかりません。**表と実装がずれています**", rel)
		}
	}
}

// notifyCalls は「通知に渡している」と読める呼び出し。書き手ごとに形が違う
// （直接送る・溜めて送る・モバイル共通の送り口）ので、知っている形を並べる。
var notifyCalls = []string{
	"notifyAlertCreated(",
	"notifier.Notify(",
	"sendAlertNotification(",
	"h.batch.add(",
	"notifyMobileAlert(",
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// scanAlertWriters は `INSERT INTO alerts` を撃つ本番ファイルを返します。
// パスは server/ からの相対で、internal/ は落とします（表を読みやすくするため）。
func scanAlertWriters(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, readErr := os.ReadFile(filepath.Clean(path))
		if readErr != nil {
			// **握りつぶしません。** 読めないファイルを飛ばすと、その分だけ
			// 走査から消えて件数が減ります。
			return readErr
		}
		// **コメントでの言及を数えません。** `alert_pipeline_notify.go` は
		// 「`INSERT INTO alerts` はこの経路を通る」と注記しているだけで、
		// 自分では 1 行も書きません。それを書き手として数えると、表に
		// 「書かないファイル」が並び、**表そのものが信用できなくなります**。
		if !containsOutsideLineComment(string(b), "INSERT INTO alerts") {
			return nil
		}
		rel := filepath.ToSlash(path)
		rel = strings.TrimPrefix(rel, filepath.ToSlash(root)+"/")
		rel = strings.TrimPrefix(rel, "internal/")
		out = append(out, rel)
		return nil
	})
	if err != nil {
		t.Fatalf("走査できません: %v", err)
	}
	sort.Strings(out)
	return out
}

// containsOutsideLineComment は、行コメント (`//`) より後ろを除いて探します。
// SQL は生文字列（バッククォート）の中にあるので、この単純な切り方で足ります。
func containsOutsideLineComment(body, needle string) bool {
	for _, line := range strings.Split(body, "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		if strings.Contains(line, needle) {
			return true
		}
	}
	return false
}
