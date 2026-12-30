// Package agentstatus は `agents.status` の語彙を1か所に置く。
//
// **`alertstatus` と同じことが、端末側でも起きていました。**
//
// 実測 (2026-09-29, 検証EC2): `detection/heartbeat_monitor.go` の除外は
//
//	WHERE a.status NOT IN ('isolated', 'offline', 'inactive')
//
// で、**`'deleted'` が入っていませんでした。** 削除済みの端末 2 台が
// 10 分ごとにオフラインアラートを生み続け、30 日で **1,354 件**に
// なっていました（同じ `description` の行が 878 件）。
//
//	8c8eee27  WIN-ENDPOINT-01  deleted  last_seen 2026-09-16  → 878 件
//	82aa2b23  ip-10-0-0-10    deleted  last_seen 2026-09-27  → 221 件
//
// 監視は 2 分ごと、重複の抑止は 10 分窓なので、**除外から漏れると
// 10〜12 分に 1 件を永久に作ります。**
//
// ## 他の箇所も同じ形でした
//
// 走査 (2026-09-29) では `agents.status` を絞る本番の箇所が 17 あり、
// **`'deleted'` を考慮しているのは `license/manager.go` の 1 つだけ**でした。
// 落とす向きで壊れ方が変わります:
//
//	NOT IN に落とす  →  削除済みの端末を生きているものとして扱う
//	                    （自動更新の配布対象・UEBA の分析対象に入る）
//	IN     に落とす  →  集計から消える（オフライン数に数えられない）
//
// **数は走査で出すこと。** 最初に grep したときは条件の綴りが箇所ごとに
// 違い、決め打ちの並びしか拾えませんでした。
package agentstatus

// Retired は「もうこの端末を相手にしない」status の一覧。
//
// **`deleted` はここに入ります。** 画面から消したか、30 日応答が無くて
// 退役扱いにしたかは運用上の区別で、「相手にするか」の答えは同じです。
//
// `isolated` も入れてあります —— 隔離は「こちらが意図的に切った」状態で、
// 応答が無いことを異常として鳴らす相手ではありません。
var Retired = []string{"offline", "inactive", "deleted", "isolated"}

// RetiredSQL は SQL の `IN (...)` / `NOT IN (...)` に埋める形。
//
// **定数にしてあります。** 関数の戻り値を SQL に足すと gosec の G202
// （文字列連結によるクエリ組み立て）に当たり、`golangci-lint` は
// `--new-from-merge-base` で新しい行だけを見るので、**足した側だけが
// 落ちます**。定数なら外から来た値が混ざる余地もありません。
//
// `Retired` と食い違わないことは `TestRetiredSQLMatchesRetired` が留めます。
const RetiredSQL = `'offline','inactive','deleted','isolated'`

// Gone は「もう存在しない」status の一覧。
//
// `Retired` との違いは **隔離とオフラインを含まないこと**です。
// 「一時的に届かない」と「もう居ない」を分けたい読み出し側が使います
// （台数の分母など）。
var Gone = []string{"deleted", "inactive"}

// GoneSQL は `Gone` の SQL 形。
const GoneSQL = `'deleted','inactive'`

// IsRetired は status が「もう相手にしない」側かを返す。
func IsRetired(status string) bool {
	for _, s := range Retired {
		if s == status {
			return true
		}
	}
	return false
}

// Deleted は退役印。行は履歴のために残し、一覧・プラン台数・警報から外す。
// 退役印を綴りで書かず、ここから取るためにあります（gone_vocabulary_test.go）。
const Deleted = "deleted"

// Inactive は「30 日以上沈黙した」印。`scheduler/dead_agent_cleanup.go` が
// `offline` かつ `last_seen` が 30 日より古い行に**自動で**付けます
// （人の操作ではありません）。`Deleted` と違い、心拍が 1 回届けば
// `online` に戻ります（`store/agents.go` の UpdateLastSeen）。
//
// `Gone` に含まれるので、台数の分母からは外します。**綴りで書かないこと** ——
// ここから取れば、語が増えたときに置き忘れが起きません。
const Inactive = "inactive"

// NotGoneSQL は「もういない端末を除く」述語。集計に足す形。
//
// ★**集計は status を見ていないので、走査では挙がりませんでした。**
//
//	SELECT COUNT(*) FROM agents
//
// には除外の綴りが 1 つも無い。`TestNoAgentsQueryOmitsGone` は「status で
// 絞っているのに 'deleted' を落としている」箇所を挙げる走査なので、
// **絞っていない箇所はそもそも視界に入りません。** 実測 (2026-09-24):
// 一覧とプラン台数は退役端末を外すのに、総数・資産数・レポートの内訳は
// 数え続けていた（21 箇所）。外形は「一覧には 9 台しかいないのに、
// 総数が 11 台」で、どちらが壊れているのか画面からは分かりません。
//
// **`NOT IN (...)` の形にしてある。** `Gone` は複数の値を持つ
// （`deleted` と `inactive`）ので、`status <> ` + GoneSQL では構文エラーになる。
const NotGoneSQL = `status NOT IN (` + GoneSQL + `)`

// AlertNotOfGoneAgentSQL は **alerts 側から**「退役端末のものを除く」述語。
// `alerts` を `al` と名付けたクエリに `AND` で足す形。
//
// ★**`NotGoneSQL` は使えない。** あちらは `FROM agents` 用で裸の `status` を
// 書くので、`alerts` を読むクエリでは別のテーブルの列を指してしまう。
//
// ★**`JOIN` に依存しない形にしてある。** `ListAlerts` は一覧だけが
// `LEFT JOIN agents` し、**件数は `FROM alerts al` だけ**で数える。
// `ag.status` を参照する述語にすると件数側が壊れる（実測で気づいた）。
//
// ★**端末に紐づかないアラートは残る。** `agent_id` が NULL のもの
// （MDM デバイスの長期未報告など）は副問い合わせが空になるので
// `NOT EXISTS` が真。端末の行が消えている場合も同じく残る。
//
// ★**読めなかったときは「除かない」側に倒れる。** `agents` は RLS が効く
// 表で、テナントが名乗れていなければ副問い合わせは 0 行になり、この述語は
// 常に真＝**絞らない**。数字が減らないだけで、アラートが消えることはない
// （台帳 `feedback_rls_subquery_counts_as_reading` の向き）。**効いている
// ことは実 DB で測る**こと —— 黙って絞らない形なので、通っただけでは
// 分からない。
//
// 実測 (2026-11-20、検証 EC2): 退役端末（`deleted` 6 台）に紐づく open が
// **11,463 件**あり、`AlertStats` も `ListAlerts` も `agents.status` を
// 見ていなかったので、**全部が画面の「未対応」に数えられていた**。
// 内訳は検知 10,353 件・状態通知 1,110 件。**検知は事実の記録なので閉じない**
// （閉じると履歴が「対応済み」に変わる）。読む側で除くと、行は 1 件も
// 変えずに画面だけが実態に合う。
const AlertNotOfGoneAgentSQL = `NOT EXISTS (
	SELECT 1 FROM agents ag WHERE ag.id = al.agent_id AND ag.status IN (` + GoneSQL + `))`
