package rules

// ProcessTerminationType は、プロセスの**終了**を Sigma のカテゴリで見るときの種別名。
// SigmaHQ の `category: process_termination`（Sysmon の EventID 5）と同じ綴り。
//
// ★**なぜ要るのか（台帳 P4-14、2026-12-11 実測）。** 取り込みは起動も終了も同じ
// `type: "process"` で運び、違いは `action`（create / terminate）だけである。
// Sigma の評価はどちらの経路も `type` しか見ていなかったので、**`process_creation`
// のルールが終了イベントにも当たっていた。** Linux の終了イベントは名前・パス・
// コマンドライン・利用者名を持つので、起動で 1 回、終了でもう 1 回鳴る。検証 EC2 の
// 30 日で、`Linux systemd Service Persistence` 50 件のうち 13 件が終了イベント由来
// だった（同じプロセスの 2 回目）。Windows の終了イベントは pid しか持たないので
// 今は当たらないが、名前を載せた途端に同じことが起きる。
//
// 起動と終了をカテゴリで分けるのはこの関数だけ。**時間窓の規則（SequenceEngine）には
// 使わない** —— あちらは `event_type: process` で数え、起動だけを数えたい規則は
// 規則の側で `field: action` / `value: create` と書く（rulepacks/core.json）。
const ProcessTerminationType = "process_termination"

// SigmaEventType は、Sigma のカテゴリに照らすときのイベント種別を返す。
// process の終了だけを ProcessTerminationType に替え、ほかは `type` のまま返す。
func SigmaEventType(flat map[string]interface{}) string {
	t, _ := flat["type"].(string)
	if t == "process" {
		if a, _ := flat["action"].(string); a == "terminate" {
			return ProcessTerminationType
		}
	}
	return t
}
