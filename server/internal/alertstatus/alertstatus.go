// Package alertstatus は `alerts.status` の語彙を1か所に置く。
//
// **同じ「もう終わっている」を、19 か所がそれぞれ手書きしていました。**
// 実測 (2026-09-04): `'resolved'` と `'false_positive'` を並べた綴りが
// server 配下の Go の文字列リテラルに 19 か所あり、**19 か所すべてが
// `auto_resolved` を落としていました。** `auto_resolved` は
// `stale_alert_closer` と `agent_health_alerter` が付ける「人ではなく
// 仕組みが閉じた」印で、検証EC2 に当時 161,393 件ありました。
//
// **最初に grep で数えたときは 7 でした。** 綴りが箇所ごとに違い
// （`('resolved','false_positive')` だけの形が大半）、決め打ちの並びしか
// 拾えていませんでした。**数は走査で出すこと。**
//
// 落とすと、向きによって壊れ方が変わります:
//
//	IN     に落とす  →  保持期間を過ぎても消えない（溜まり続ける）
//	NOT IN に落とす  →  未対応として数え続ける（KPI が膨らむ）
//
// 実測では後者が `open_alerts` を **45,838 件 → 207,231 件**に見せて
// いました。**閉じる仕組みを足すたびに、閉じたことを知らない読み出し側が
// 増える**ので、語彙は1か所に置いて配ります。
package alertstatus

// Closed は「もう対応が終わっている」status の一覧。
//
// **`auto_resolved` はここに入ります。** 人が閉じたか仕組みが閉じたかは
// 画面の見分けのための区別で、「終わっているか」の答えは同じです。
var Closed = []string{"resolved", "auto_resolved", "false_positive", "closed"}

// ClosedSQL は SQL の `IN (...)` に埋める形。
//
// **定数にしてあります。** 関数の戻り値を SQL に足すと gosec の G202
// （文字列連結によるクエリ組み立て）に当たり、`golangci-lint` は
// `--new-from-merge-base` で新しい行だけを見るので、**足した側だけが
// 落ちます**。定数なら外から来た値が混ざる余地もありません。
//
// `Closed` と食い違わないことは `TestClosedSQLMatchesClosed` が留めます。
const ClosedSQL = `'resolved','auto_resolved','false_positive','closed'`

// HumanResolved は人が解決したときの status。**`auto_resolved` を入れない。**
// 人が解決するまでの時間（MTTR）や、対応の評価（コンプライアンスの「対応」・
// シフト中に解決した数）を数えるときに使う。仕組みが閉じたもの（端末の復帰で
// 閉じたオフライン、放置で閉じたもの）を入れると、対応していないものが
// 対応したことになる。
//
// **解決率もこれで数える。** 仕組みが閉じたもの（`status = 'auto_resolved'`）は
// 「解決」に混ぜず、別の件数・割合として並べて返す（ダッシュボード・報告書・
// 指標 API・予測分析）。混ぜると、放置で閉じたものでも解決率が上がる。
//
// **status だけでは人の解決と言い切れない。** 重複排除の統合も
// `status='resolved'` を書く（作られてすぐ閉じる）。使う側は必ず
// `AND merged_into IS NULL` を添えること（TestHumanResolvedExcludesMerged が留める）。
var HumanResolved = []string{"resolved", "closed"}

// HumanResolvedSQL は HumanResolved の SQL 形（TestHumanResolvedSQLMatchesHumanResolved）。
const HumanResolvedSQL = `'resolved','closed'`

// FalsePositiveSQL は「誤検知」の SQL 形。人が「起きていない」と判定したもので、
// 攻撃の証拠として数えてはいけない（相関がインシデントを作り直す。
// `detection.CorrelationEngine.runOnce`・`correlation.Engine`）。
const FalsePositiveSQL = `'false_positive'`

// AwaitingHuman は「人がまだ片付けていない」alerts.status の一覧。
//
// **`Active` に `auto_resolved` を足したものです。** 仕組みが閉じたものは
// 終わってはいるが、人は見ていない。「新しい事案として人に見せる必要が
// あるか」を問うときに `Active` を使うと、自動で閉じた後の攻撃の連鎖を
// 見落とします。
var AwaitingHuman = []string{"open", "investigating", "auto_resolved"}

// AwaitingHumanSQL は AwaitingHuman の SQL 形
// （TestAwaitingHumanIsWhatPeopleHaveNotJudged が食い違いを留める）。
const AwaitingHumanSQL = `'open','investigating','auto_resolved'`

// Active は「まだ対応が終わっていない」alerts.status の一覧。`Closed` の裏側。
//
// **周期実行の通知が、これを見ずに時間窓だけで重複を判定していました。**
// 実測 (2026-11-19、検証 EC2): 3 つの書き手が「同じ題名の警報が直近
// <窓> 以内に無ければ作る」とだけ測っていたので、**前の警報がまだ
// 開いているかを問わずに新しい行を作っていました。**
//
//	agent_health        窓 1 時間   → 1 端末 1 題で open 632 件（約 28 日ぶん）
//	compliance_posture  窓 24 時間  → open 647 件
//	mdm-compliance      窓 24 時間  → 1 端末 1 題で open 90 件（90 日ぶん）
//
// 時間窓は**通知の頻度**としては正しい。しかし**行の生成**にそのまま使うと、
// 直らない状態が続いた日数ぶん open が積み上がる。「まだ開いているか」は
// 時間ではなく status で測る。
//
// ★`contained` は入れない。インシデント側の語彙（`IncidentClosed` の注記）に
// あるもので、`alerts.status` には出てこない。
var Active = []string{"open", "investigating"}

// ActiveSQL は SQL の `IN (...)` に埋める形。定数にしてある理由は
// `ClosedSQL` と同じ（gosec G202）。`TestActiveSQLMatchesActive` が食い違いを留める。
const ActiveSQL = `'open','investigating'`

// IsActive は status が「まだ終わっていない」側かを返す。
func IsActive(status string) bool {
	for _, s := range Active {
		if s == status {
			return true
		}
	}
	return false
}

// IsClosed は status が「終わっている」側かを返す。
func IsClosed(status string) bool {
	for _, s := range Closed {
		if s == status {
			return true
		}
	}
	return false
}
