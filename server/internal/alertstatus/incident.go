package alertstatus

// **`incidents.status` の語彙。`alerts.status` とは別物です。**
//
// 同じ package に置いてあるのは、「終わっている／終わっていない」を
// 綴る場所を1つにまとめるためです。**中身は共有しません** —— 取り違えが
// この一連の不具合の元なので、名前で区別できるようにしてあります:
//
//	alerts     resolved / auto_resolved / false_positive / closed
//	incidents  resolved / closed                （`auto_resolved` は無い）
//
// `incidents` には `contained`（封じ込め済みだが未解決）があり、これは
// **終わっていない側**です。CHECK 制約は 5 値を許します:
//
//	open / investigating / contained / resolved / closed
//
// ## 実測 (2026-09-04、検証EC2)
//
// 綴りは 15 か所にあり、5 通りに割れていました。空白と並び順の違いは
// 無害でしたが、**1 か所だけが論理的に違いました**:
//
//	status='open'                                193 件  ← 日次ダイジェストだけ
//	IN ('open','investigating','contained')      196 件  ← 画面・レポート
//	NOT IN ('resolved','closed')                 196 件  ← KPI・健全性
//
// 日次ダイジェストは「未解決インシデント」として **3 件少ない値**を毎日
// 報告していました。`investigating` の 3 件を落としていたためです。
//
// **`NOT IN` と `IN` の 2 形は、いまは一致しますが等価ではありません。**
// CHECK に 6 つ目の状態が足されると、`NOT IN ('resolved','closed')` は
// それを含み、`IN ('open','investigating','contained')` は含みません ——
// 同じ問いが静かに 2 つの答えを返し始めます。だから片側に寄せます。

// IncidentClosed は「もう終わっている」incidents.status の一覧。
//
// **`alerts` と違い `auto_resolved` はありません。** インシデントを
// 自動で閉じる仕組みは存在せず、実測でも 196 件中 0 件が resolved/closed
// でした（最古の open は 2026-07-06）。`alerts` 側の
// `StaleAlertCloser` に当たるものが incidents には無いためです。
var IncidentClosed = []string{"resolved", "closed"}

// IncidentClosedSQL は SQL の `IN (...)` に埋める形。
//
// **定数にしてあります**（理由は ClosedSQL と同じ —— 関数の戻り値を
// SQL に連結すると gosec の G202 に当たる）。`IncidentClosed` と
// 食い違わないことは `TestIncidentSQLMatchesIncidentClosed` が留めます。
const IncidentClosedSQL = `'resolved','closed'`

// IncidentIsClosed は status が「終わっている」側かを返す。
func IncidentIsClosed(status string) bool {
	for _, s := range IncidentClosed {
		if s == status {
			return true
		}
	}
	return false
}

// IncidentUntriagedSQL は「まだ誰も手を付けていない」incidents.status。
// `IN (...)` に埋める形で、**`IncidentClosedSQL` の補集合ではありません。**
//
// 自動で閉じてよいかを決める問いに使います（相関ケースを後継へ引き継いで
// 閉じるとき。`detection.CorrelationEngine.supersedePreviousCases`）。
// `investigating`／`contained` は人の判断の途中なので、**わざと含めません**
// —— 「開いている」と取り違えると、調査中の事案を機械が閉じます。
//
// 「まだ開いているか」を問うときは、これではなく
// `NOT IN (IncidentClosedSQL)` を使うこと（上の注記の通り、`open` だけを
// 名指しした問いが `investigating` を落として毎日少なく報告していました）。
const IncidentUntriagedSQL = `'open'`
