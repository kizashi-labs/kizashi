package tick_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// **`metrics.BackgroundFailed` を、どこで呼んでよいか。**
//
// 失敗を報告する綴りは3つあります。実測 (2026-08-12):
//
//	fail(ctx, err, msg)                  147 箇所（internal/scheduler の中だけ）
//	metrics.BackgroundFailed(comp, …)     58 箇所（18 package）
//	tick.Fail / tick.FailComponent        …   （internal/tick）
//
// **どれも「失敗を報告する」ですが、答える問いが違います:**
//
//	BackgroundFailed  この部品が失敗した（edr_background_failures_total）
//	Fail              この回が仕事を終えられなかった（last_success を押さない）
//	FailComponent     その両方
//
// 「回」があるのは、**周期的に回る仕事の中だけ**です。`tick.Run` /
// `trackRun` で回している仕事の中で `BackgroundFailed` を直に呼ぶのは
// 違反で、それは `TestTrackedWorkersDoNotReportPastTheRun` が 0 件に
// 留めています。
//
// **ここは、その外の 58 か所を分類して留めます。** 読んでみて、1つは
// 分類できませんでした —— `detection/correlation.go:upsertCase` は
// `tick.Run` で回している `runOnce` から呼ばれています。直に渡している
// 関数しか見ていなかったので、上の検査からも漏れていました。
// `tick.FailComponent` に移し、残り 56 を分類しました。
// 前に「そのままで
// 正しいはず」と書いたまま確かめていなかったので、1つずつ読みました。
// 分類は5つで、**どれも「回」の単位を持ちません**:
//
//	起動時        プロセス起動時に一度だけ。次の回はありません。
//	要求ごと      利用者が待っていて、応答でも分かります。
//	イベントごと  1件ごと。呼び出し側は次のイベントです。
//	errorを返す   呼び出し側が受け取ります。件数はここが足します。
//	仕組み        `internal/tick` 自身。
//
// **新しく増えた箇所は、ここに分類を書くまで通りません。** 書けない
// （＝「回」の単位が要る）なら、それは `tick.Run` で包む合図です。
//
// **6つ目を足しました (2026-08-12)。**
//
//	未追跡        周期的に回っているのに、`tick.Run` を通っていない。
//
// これは分類ではなく**欠陥の記録**です。`ExpireOldSessions` を
// `BackgroundFailed` に通そうとして、呼び出し側を見たら
// `cmd/api/main.go` の5分の ticker でした ——「回」が無いのではなく、
// **誰も作っていない**だけです。
//
// 実測 (2026-08-12): `cmd/` の ticker ループは **8つ**（`cmd/api/main.go`
// に6、`cmd/detection/main.go` に2）で、**`tick.Run` を通っているものは
// 0 です。** この campaign の走査は `server/internal` しか見ておらず、
// `cmd/` は最初から範囲の外でした。
//
// `catUntracked` の件数は上限です。**包んだら減らしてください** ——
// 増える方向は、新しい未追跡のワーカーが生えたということです。

const (
	catStartup   = "起動時"
	catPerReq    = "要求ごと"
	catPerEvent  = "イベントごと"
	catReturns   = "errorを返す"
	catMechanism = "仕組み"
	catUntracked = "未追跡"
)

// **`metrics.BackgroundFailed` を呼んでいる場所と、その分類。**
// 鍵は `パス:関数名` です。
var backgroundFailedSites = map[string]string{
	// ── 起動時（プロセス起動時に一度だけ。次の回はありません） ───────
	"detection/alert_pipeline.go:Start": catStartup,
	// 状態付き検知器の待機系の購読（台帳 P5-25、#2185）。作れなければ待機系は動かない。
	"detection/alert_pipeline.go:ReloadSigmaRules": catStartup,
	"notification/dispatcher.go:LoadChannels":      catStartup,
	"notification/email_notifier.go:Start":         catStartup,

	// ── 要求ごと（利用者が待っていて、応答でも分かります） ───────────
	// #865 の監査ヘルパ 3 本: 要求処理の中から fire-and-forget で監査行を書く。
	// 書けなくても要求は成立し、次の要求がまた書く。
	"api/handlers/auth_handler.go:auditLoginFailed": catPerReq,
	// 役割を変える 3 経路が共有する（#2144 で auditRoleChange から移した）
	"api/handlers/users_handler.go:recordRoleChange": catPerReq,

	// ── イベントごと（呼び出し側は次のイベントです） ─────────────────
	"detection/alert_pipeline.go:handleEvent":               catPerEvent,
	"detection/alert_pipeline.go:createAlertFromCustomRule": catPerEvent,
	"correlation/engine.go:dropFalsePositives":              catPerEvent,
	"correlation/engine.go:findOpenIncident":                catPerEvent,
	"detection/engine.go:runAIAnalysis":                     catPerEvent,
	"detection/engine.go:monitorConsumerLag":                catPerEvent,
	"detection/playbook_runner.go:Run":                      catPerEvent,
	"ingestion/handler.go:publishEventBatch":                catPerEvent,
	// 処理した通の ID の記録（#2548）。端末 1 台のストリームの途中（数秒ごと）と
	// 終わりに書く。途中の合図は EventStream の接続ごとの ticker で、プロセスの
	// 周期の仕事ではない。通は処理済みなので、欠けるのは再接続先での重複の照合だけ。
	// 戻り値は bool で誤りを運ばず、途中の書き足しは答える相手のいない goroutine。
	"ingestion/batch_dedup.go:insertBatchIDs": catPerEvent,
	"notification/webhook.go:dispatch":        catPerEvent,

	// ── error を返す（呼び出し側が受け取ります） ─────────────────────
	"detection/anomaly_detector.go:saveBaselineRows": catReturns,
	// 端末のテナントを引けない（#2552）。handleEvent が誤りを受け取り、一時失敗として
	// 再配信させる。件数は「ルールを当てられなかった」を外から見えるようにするため。
	"detection/alert_pipeline.go:customTenant":           catReturns,
	"detection/custom_rules.go:compileRegexConditions":   catReturns,
	"detection/rules/rule_engine.go:EvaluateForTenantAt": catReturns,
	"store/alerts.go:SaveAlert":                          catReturns,
	"store/alerts.go:autoInvestigateThreshold":           catReturns,

	// ── 仕組み ───────────────────────────────────────────────────────
	"tick/tick.go:FailComponent": catMechanism,

	// ── 要求ごと（応答はもう返っています） ───────────────────────────
	//
	// どれも goroutine で、呼び出し側は待っていません。**応答では
	// 分からない**ので、部品ごとの件数が残る唯一の跡です。
	"store/users.go:Authenticate": catPerReq,
	// **要求に答えた「あと」の記録**です (2026-08-12)。操作そのものは
	// 済んでいて、応答もそれを答えています —— 残るのは記録で、
	// それが書けたかどうかは別の話です。
	"api/handlers/agents_handler.go:noteResponseAction": catPerReq,
	// 届いたスキャン結果で元の指示の行を閉じる（#2621）。結果は記録済みなので端末には
	// 200 を返す（断ると再送されて結果とアラートが重複する）。閉じられなかった指示の
	// 行は期限切れで終わる。
	"api/handlers/agents_handler.go:linkScanResult": catPerReq,
	"api/handlers/agents_handler.go:Heartbeat":      catPerReq,
	"api/handlers/auth_handler.go:Login":            catPerReq,
	// refresh で古いトークンの失効を保存できなかった。このプロセスでは効いて
	// いて新しいトークンも出すので 500 にはしない（応答に warning を書く。P1-29）
	"api/handlers/auth_handler.go:Refresh":         catPerReq,
	"api/handlers/users_handler.go:UpdatePassword": catPerReq,
	// メールでの再設定の後、変更の要求（期限切れ・管理者の要求）を解く。
	// 再設定そのものは済んでいるので 500 にはしない（UpdatePassword と同じ）。
	"api/handlers/password_reset_handler.go:ConfirmReset": catPerReq,

	// **要求は別のことを答えています。** 取り込みの応答はアラートの
	// ことなので、端末の last_seen が書けなかったのは件数にだけ出ます。
	"api/handlers/ingest_handler.go:upsertAgent": catPerReq,

	// **他人の二要素を外したことの記録**です (2026-09-08)。解除そのものは
	// 済んでいて、応答もそれを答えています。**記録だけが欠けても解除は
	// 戻せません** —— 誰がいつ外したかを後から問えなくなるので、
	// 件数には必ず出します。`noteResponseAction` と同じ形。
	// 2026-12-16 から、ロック・解除とパスワード変更の強制（P3-1、#2470）も
	// 同じ関数で残す（以前は auditMFAClear と別の関数で、分類が無いまま入った）。
	"api/handlers/users_handler.go:auditAdminUserAction": catPerReq,

	// ── イベントごと ─────────────────────────────────────────────────
	"detection/engine.go:noteSuppressionHit": catPerEvent,
	// **通知1回ごと**です。ここは送信そのものではなく、ファンアウト
	// 1 回分の結末（全滅 / 一部失敗）を数えています。呼び出し元は
	// 検知エンジンと定期スキャンの両方で、どちらも答える相手が
	// いません ---アラートは通知が届かなくても画面に残り、定期実行は
	// 人が見ていない。件数に出す以外に伝える手段がありません。
	"notification/dispatcher.go:Notify": catPerEvent,
	// **遮断そのもの**です (2026-09-03、#991)。連続失敗が続いたチャンネルへの
	// 送信を止めた、という 1 回きりの事実で、送信 1 件ごとの失敗とは別ものです
	// （送信側の失敗は Notify が数えています）。呼び出し元は Notify の
	// ファンアウトの中で、ここも答える相手がいません —— **止めたことを
	// 件数に出さないと、「通知が来ない」と「止めた」が外から区別できません。**
	"notification/circuit.go:recordFailure": catPerEvent,
	// **アラートのルーティング**です (2026-12-07、#2293)。どちらも通知 1 回の
	// 中で起き、答える相手がいません（呼び手は Notify のファンアウト）。
	// NewStoreRouter は読めないルール 1 本を外したこと、Decide は一致件数を
	// 書けなかったこと。**既定へ落とした回は Notify 側（上）が数えます。**
	"notification/routing.go:NewStoreRouter": catPerEvent,
	"notification/routing.go:Decide":         catPerEvent,
}

// 実測 (2026-08-12): 58 か所 / 47 の宛先 → `correlation.upsertCase` で
// 56 / 46 → **`tick.Run` から3段たどって見つかった 8 か所**（shipper /
// wazuh / compliance / heartbeat_monitor / virustotal）を
// `tick.FailComponent` に移して 48 / 40 → 走査を package ごとに直したら
// もう2つ（`threatintel` の `FetchURLhaus` と `syncPublicFeeds`）出て
// 46 / 38 → **捨てていた書き込みのうち「報告する相手がいない」6つ**を
// 通して 54 / 44 (2026-08-12) → **抑制ルールのヒット数の報告を
// `noteSuppressionHit` に切り出して 71 → 70**。同じ報告が
// `processEventData` の中に2回書いてあり、1つの関数になりました
// （切り出した理由は `suppression_hit_report_test.go`）。
// → **通知の配信結果を数え始めて 76 / 61** (2026-08-17)。
// → **抑制 UI の撤去で 75 / 60** (2026-08-18)。`internal/suppression` を
// 畳んだので `incrementHit` の報告が1つ減りました。**この表は消した分も
// 消さないと落ちます** —— 残しておくと「まだそこにある」と読めます。
// `notification.Dispatcher.Notify` に 2 か所（全滅 / 一部失敗）。
// センダーを作れなかった側 (`LoadChannels` = `notification_channels`) と
// 分けてあるので、宛先は 1 つ増えて 2 か所になっています。
// → **Webhook 設定の読み出しを報告し始めて 86 / 64** (2026-09-01、#884)。
// 起動時に `webhook_configs` を読む経路が、Scan の失敗を握り潰し `rows.Err()` も
// 見ていませんでした。`LoadConfigs` は配信先の集合を丸ごと差し替えるので、短い
// 読み出しはその起動の間ずっと続く恒久的な欠落になります。**3 か所とも
// `WireNoncore` の中**（Scan 失敗 / `rows.Err()` / クエリ失敗）なので、
// 宛先は 64 のままです。
// → **通知チャンネルの遮断を報告し始めて 87 / 65** (2026-09-03、#991)。
// 資格情報を誤ったチャンネルが約 2 分おきに再試行を続け、相手のメール
// サーバから送信元 IP をブロックされました。`recordFailure` は遮断した
// ことそのものを 1 回だけ報告します。**送信の失敗（`Notify`）とは別の
// 宛先**にしてあるのは、「届かない」と「こちらが止めた」で運用者のすべき
// ことが違うからです。
// → **管理者による MFA 解除の監査と、保存済み検索の実行回数を報告し始めて
// 89 / 67** (2026-09-08)。どちらも**操作そのものは成功していて応答も
// それを答えている**ので、欠けるのは記録だけです。前者は「誰が他人の
// 二要素を外したか」、後者は「その検索が使われているか」で、**どちらも
// 黙って落とすと後から問えなくなります。**
// → **BAS の `simulateRun` を撤去して 87 / 65** (2026-10-16)。
// 攻撃シミュレーションは一度も実装されておらず、この goroutine は
// 何も実行せずに「完了・検知率 0%」と書いていました。**報告先が
// いない失敗ではなく、報告すべき仕事が無かった**ということです。
// → **パスワードの有効期限とメールでの再設定を報告し始めて 90 / 67**
// (2026-11-04、migration 544)。期限切れで「変更を求める」を記録できなかった
// とき（`Authenticate`、既に分類済み）と、メールで再設定した後に要求を解けな
// かったとき（`ConfirmReset`）。どちらも要求そのものは成功しているので、
// 欠けるのは記録だけです。
// → **状態付き検知器の待機系の購読を報告し始めて 93 / 68**（2026-12-02、#2185）。
// 起動時に api 側の ordered consumer を作れない・始められないとき（2 か所）。
// 待機系は動かないので、server-detect が止まったときの穴が埋まらないことを外へ出す。
// → **待機系のルールの読み直しを報告し始めて 94 / 69**（2026-12-03、P5-25 の残り）。
// 起動時と rules.invalidate（ReloadSigmaRules）の読み直しで rules 表を読めないとき。
// 5 分ごとの読み直しは tick.Run の中なので tick.FailComponent で数える（ここには来ない）。
// → **起動時の版の記録で、記録済みかの確認が読めなかったことを報告し始めて 95 / 69**
// （2026-12-04、P4-23）。宛先は既存の `RecordStartup`（要求ごと）。以前は読み捨てて
// count=0 と読み、UNIQUE に断られた INSERT を「記録失敗」として報告していた。
// → **相関エンジンが開いた事案を DB から読めないことを報告し始めて 100 / 72**
// （2026-12-11、#2446）。アラート 1 件ごとに聞くので「イベントごと」。読めない間は
// メモリで決めるので、続くと入れ替えのたびに事案を立て直す元の壊れ方に戻る。
// → **ユーザー定義ルールのテナントを引けないこと（#2552）と、処理した通の ID を
// 記録できないこと（#2548）を分類して 102 / 74**（2026-12-23）。どちらも分類の
// 無いまま main に入っていた。どちらにも「回」は無い（理由は表の中）。
// → **スキャン結果で指示の行を閉じられないこと（#2621）を分類して 103 / 75**
// （2026-12-24）。これも分類の無いまま main に入っていた。
// → **相関の窓にあるアラートの判定（誤検知か）を読めないことを分類して 102 / 76**
// （2026-12-31）。アラート 1 件ごとに聞くので「イベントごと」。読めない間は
// 誤検知を除かずに束ねる。
const (
	backgroundFailedCount = 48
	backgroundFailedFuncs = 38
)

func TestEveryBackgroundFailedSiteIsClassified(t *testing.T) {
	sites := backgroundFailedCallSites(t)

	if n := len(sites); n != backgroundFailedCount {
		// 減った側は**定数名と新しい値を文言に入れる**。`recalibrate_ratchets.py`
		// はこの形（`<定数名> を <数> に下げてください`）しか自動で下げられず、
		// 名前が無いと「手で下げてください」に落ちる。公開版スナップショットは
		// 有償機能のファイルを落とすぶん必ず減る側に振れるので、名前が無いだけで
		// **生成のたびに人手が要る**（実測: 75 → 68）。
		if n < backgroundFailedCount {
			t.Errorf("`metrics.BackgroundFailed` が %d か所です（留めているのは %d）。"+
				"減った分は留め直してください: backgroundFailedCount を %d に下げてください",
				n, backgroundFailedCount, n)
		} else {
			t.Errorf("`metrics.BackgroundFailed` が %d か所です（留めているのは %d）。"+
				"**増えたなら分類してください**", n, backgroundFailedCount)
		}
	}

	seen := map[string]bool{}
	for _, s := range sites {
		key := s.file + ":" + s.fn
		seen[key] = true
		if siteNeedsClassifying(key, backgroundFailedSites) {
			t.Errorf("%s:%d %s が `metrics.BackgroundFailed` を呼んでいますが、"+
				"分類がありません。**「この部品が失敗した」だけでよいのか、"+
				"「この回は終えられなかった」も要るのかが分かりません** —— "+
				"5つの分類のどれかを書くか、書けないなら `tick.Run` で"+
				"包んでください", s.file, s.line, s.fn)
		}
	}
	if n := len(seen); n != backgroundFailedFuncs {
		if n < backgroundFailedFuncs {
			t.Errorf("宛先が %d 個です（留めているのは %d）。"+
				"backgroundFailedFuncs を %d に下げてください",
				n, backgroundFailedFuncs, n)
		} else {
			t.Errorf("宛先が %d 個です（留めているのは %d）", n, backgroundFailedFuncs)
		}
	}

	for _, key := range staleClassificationKeys(backgroundFailedSites, seen) {
		t.Errorf("%s の分類が残っていますが、その箇所はもうありません。"+
			"**消した分は分類からも消してください**", key)
	}
	t.Logf("`metrics.BackgroundFailed`: %d か所 / %d 宛先 / 分類 %d 件",
		len(sites), len(seen), len(backgroundFailedSites))
}

// siteNeedsClassifying — その箇所が違反か。
//
// **切り出してあるのは、判定を潰す変異を殺せるようにするためです。**
func siteNeedsClassifying(key string, m map[string]string) bool {
	return m[key] == ""
}

// isKnownCategory — 6つのどれかか。**自由文だと分類になりません** ——
// 「あとで見る」でも通ってしまいます。
func isKnownCategory(cat string) bool {
	switch cat {
	case catStartup, catPerReq, catPerEvent, catReturns, catMechanism, catUntracked:
		return true
	}
	return false
}

// **分類ごとの数。** 「分かれているか」だけだと、1件を別の分類へ
// 移す動きが止められません —— `未追跡`（欠陥の記録）を `イベントごと`
// に書き換える変異が、これを足すまで生き残りました。
var backgroundFailedCounts = map[string]int{
	// **0 が規則です。** `catUntracked` は分類ではなく欠陥の記録なので、
	// 中身が在ること自体が「まだ包んでいない周期処理がある」という
	// 意味になります。実測 (2026-08-12): 1 → `cmd/api/main.go` の
	// ticker を `tick.Run` で包んで 0。
	catUntracked: 0,
	catMechanism: 1,
}

// enoughSpread — 分類がちゃんと分かれているか。
//
// **1種類に全部寄せたら、それは分類ではありません。** いま5種類使って
// いるので、閾値を下げても挙がる件数は変わりません —— 見本で確かめます。
func enoughSpread(counts map[string]int) bool {
	return len(counts) >= 4
}

// **数の少ない分類は、そのまま留めます。** 多い方（起動時・要求ごと・
// イベントごと・errorを返す）は増減するので上の総数で見ます。
func TestTheSmallCategoriesKeepTheirCount(t *testing.T) {
	counts := map[string]int{}
	for _, cat := range backgroundFailedSites {
		counts[cat]++
	}
	for cat, want := range backgroundFailedCounts {
		if counts[cat] != want {
			t.Errorf("`%s` が %d 件です（実測は %d）。**別の分類へ移した"+
				"なら、こちらも直してください** —— `未追跡` は分類ではなく"+
				"欠陥の記録なので、黙って消えると直したことになりません",
				cat, counts[cat], want)
		}
	}
}

func TestTheClassificationJudgementsRecogniseTheRealThing(t *testing.T) {
	m := map[string]string{"a/x.go:Known": catStartup}
	if !siteNeedsClassifying("a/x.go:New", m) {
		t.Error("**分類の無い箇所を違反と見ていません。** " +
			"これを潰すと、この検査は何も留めません")
	}
	if siteNeedsClassifying("a/x.go:Known", m) {
		t.Error("分類が書いてあるものを違反にしています")
	}
	if !isKnownCategory(catPerEvent) {
		t.Error("**5つのうちの1つを「知らない」と言っています。**")
	}
	if isKnownCategory("あとで見る") {
		t.Error("**自由文を分類として通しています。** " +
			"それは分類ではなく、先送りの札です")
	}
	if isKnownCategory("") {
		t.Error("空文字を分類として通しています")
	}
	if enoughSpread(map[string]int{catPerEvent: 56}) {
		t.Error("**全部を1つの分類に寄せたものを通しています。** " +
			"分類が1種類なら、それは分類ではありません")
	}
	if !enoughSpread(map[string]int{
		catStartup: 8, catPerReq: 5, catPerEvent: 21, catReturns: 11,
	}) {
		t.Error("4種類を「寄せすぎ」と言っています")
	}
}

// staleClassificationKeys — 宛先の消えた分類。
//
// **切り出してあるのは、判定を潰す変異を殺せるようにするためです。**
func staleClassificationKeys(m map[string]string, seen map[string]bool) []string {
	var stale []string
	for key := range m {
		if !seen[key] {
			stale = append(stale, key)
		}
	}
	sort.Strings(stale)
	return stale
}

// 分類の名前が、どれか5つであること。**自由文だと分類になりません。**
func TestEveryClassificationIsOneOfTheFive(t *testing.T) {
	counts := map[string]int{}
	for key, cat := range backgroundFailedSites {
		if !isKnownCategory(cat) {
			t.Errorf("%s の分類 %q は5つのどれでもありません", key, cat)
		}
		counts[cat]++
	}
	// **どれか1つに全部寄せていないこと。** 分類が1種類なら、それは
	// 分類ではありません。
	if !enoughSpread(counts) {
		t.Errorf("分類が %d 種類しか使われていません: %v", len(counts), counts)
	}
	t.Logf("分類の内訳: %v", counts)
}

func TestTheClassificationStalenessScanRecognisesTheRealThing(t *testing.T) {
	got := staleClassificationKeys(map[string]string{
		"a/x.go:Live": catStartup,
		"a/x.go:Gone": catStartup,
	}, map[string]bool{"a/x.go:Live": true})
	if strings.Join(got, ",") != "a/x.go:Gone" {
		t.Errorf("古い分類 = %v, want a/x.go:Gone", got)
	}
	if len(staleClassificationKeys(map[string]string{"a/x.go:Live": catStartup},
		map[string]bool{"a/x.go:Live": true})) != 0 {
		t.Error("**在る宛先の分類を「古い」と言っています。**")
	}
}

type bgSite struct {
	file string
	fn   string
	line int
}

func backgroundFailedCallSites(t *testing.T) []bgSite {
	t.Helper()
	fset := token.NewFileSet()
	var out []bgSite
	err := filepath.WalkDir(workerRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel := strings.TrimPrefix(filepath.ToSlash(path), filepath.ToSlash(workerRoot)+"/")
		if !strings.HasSuffix(rel, ".go") || strings.HasSuffix(rel, "_test.go") {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		f, parseErr := parser.ParseFile(fset, path, src, 0)
		if parseErr != nil {
			// **黙って飛ばすと、その file は走査から消えます。**
			return parseErr
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if callsBackgroundFailed(n) {
					out = append(out, bgSite{rel, fn.Name.Name, fset.Position(n.Pos()).Line})
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査できません: %v", err)
	}
	return out
}
