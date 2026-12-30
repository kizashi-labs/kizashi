// Package detection — sigma_category.go: maps this platform's ingestion event
// types (the "type" field on a flattened event, set by
// server/internal/ingestion/handler.go's promoteEventType) to the Sigma
// logsource.category vocabulary used by sigma_builtins.go and SigmaHQ-synced
// rules. Used only for the SHADOW-MODE mismatch check in sigma_evaluator.go
// (P4-9, docs/技術的負債と改善計画.md) -- it never filters a match, only flags
// one that looks miscategorized so the mapping can be validated against the
// live rule corpus before anything is ever enforced.
package detection

import detectionrules "github.com/edr-platform/server/internal/detection/rules"

// eventTypeCategories maps an event "type" value to the set of Sigma
// logsource.category values a rule may declare and still legitimately match
// that event. Built from the exhaustive lists on both sides:
//   - event types: server/internal/ingestion/handler.go promoteEventType /
//     eventTypeString (the v1.EventType enum plus the "<type>:" id-prefix
//     log-style findings)
//   - categories: every distinct `category:` value across the 174 builtin
//     rules (sigma_builtins.go), 2026-07-20
//
// Deliberately permissive where one event type can plausibly satisfy more
// than one category (e.g. "file" covers both file_event/write and
// file_access/read -- the proto does not split these into separate types)
// rather than risk a false mismatch in shadow mode.
//
// This map has a SECOND consumer: alert_pipeline.go derives the pipeline's NATS
// subscription from its keys, so a type absent here is not merely unchecked in
// shadow mode -- it is never evaluated at all. Adding an event type therefore
// means "the pipeline should see this", and the value means "and these are the
// categories a rule may legitimately declare for it".
//
// An empty value list is meaningful: the type IS evaluated, but no Sigma
// category corresponds to it, so any rule that declares a category and still
// matches is a genuine mismatch. Uncategorized rules (the majority) match
// normally, since categoryCompatible short-circuits on an empty rule category.
//
// process_stats / process_block / resource_usage stay absent: they are
// high-rate pure telemetry or already-decided findings handled by the
// typedFindings() path (engine.go), and feeding them to the pipeline would cost
// throughput for no detection.
var eventTypeCategories = map[string][]string{
	"process": {"process_creation"},
	// file_rename は SigmaHQ の別カテゴリだが、この製品の file イベントは
	// 作成・書き込み・改名を 1 種別で運ぶ。落とすと "Ransomware File Extension
	// Modification" が消える。
	"file": {"file_event", "file_access", "file_rename"},
	// firewall は接続の許可/拒否を表す SigmaHQ カテゴリ。この製品では network
	// イベントが同じ場（dst_port / action / blocked）を運ぶ。
	"network": {"network_connection", "firewall"},
	// "dns" は SigmaHQ の dns_query の別綴り。DB ルール 8 件がこちらで宣言して
	// いる（Cobalt Strike DNS Beaconing / Wannacry Killswitch Domain など）。
	"dns": {"dns_query", "dns"},
	// registry_event / registry_set の両方。SigmaHQ は「キーが作られた」と
	// 「値が書かれた」を別カテゴリに分けるが、この製品の registry イベントは
	// 1 種別で両方を運ぶ（operation フィールドで区別する）。片方だけを載せると
	// もう片方を宣言したルールは **どの種別とも両立せず、ゲート有効化で消える**。
	// この漏れは実際に起きていた（P4-9 の全件監査で発見）。
	"registry":             {"registry_event", "registry_set", "registry_add", "registry_delete"},
	"auth":                 {"authentication"},
	"image_load":           {"image_load"},
	"script":               {"ps_script"},
	"credential_access":    {"process_access"},
	"create_remote_thread": {"create_remote_thread"},
	// Both spellings intentionally. Ingestion promotes the `pipe_created:` id
	// prefix to the type "pipe_created"; "named_pipe" is the name the rule corpus
	// and the kill-chain migrations use. Mapping only one of them made the other
	// look like it had no entry at all — which categoryCompatible treats as
	// INCOMPATIBLE-with-everything, i.e. a shadow-mode mismatch warning on every
	// legitimate pipe event.
	"pipe_created": {"pipe_created"},
	"named_pipe":   {"pipe_created"},
	"wmi_activity": {"wmi_event"},
	"ps_classic":   {"ps_script"},
	"device_event": {"device_event"},
	// PowerShell module logging (EventID 4103). SigmaHQ has a dedicated
	// ps_module category; the agent's collector/ps_module.go emits it and
	// ingestion promotes the "ps_module:" id prefix.
	"ps_module": {"ps_module"},
	// Agent self-protection findings (the agent was killed, its binary or config
	// was modified, its watchdog vanished, something tried to terminate it).
	//
	// There is no SigmaHQ category for these — they are this product's own
	// telemetry about itself — so the category is simply "tamper", matching what
	// migration 378 and the builtins declare.
	//
	// Deliberately NOT routed through typedFindings() the way process_block and
	// device_event are, even though these are likewise already-decided findings.
	// typedFindings runs in engine.go, i.e. server-detect, which is the consumer
	// that chronically lags (P4-6). "Someone is switching the sensor off" is the
	// last signal that should land only on the slow path, so it goes through the
	// rule layer, where server-api's caught-up AlertPipeline evaluates the
	// builtins. Subscribing here is what makes that happen — alert_pipeline.go
	// derives its subject filter from this map.
	"tamper": {"tamper"},
	// In-memory scan findings. No Sigma category corresponds to them — the typed
	// memory findings come from typedFindings() — but the pipeline still runs IOC
	// matching and UEBA over the event, which is why it is subscribed rather than
	// omitted. Empty list = evaluated, but a rule declaring any category and
	// matching a memory event is a genuine mismatch.
	"memory": {},
	// サービス登録。**UEBA がこの種別の分岐を持っているのに購読していなかった。**
	//
	// uebaEventMetrics (alert_pipeline.go) の case "service_installed" は
	// process_exec_count に寄与するが、AlertPipeline はこの表のキーから購読を
	// 導出するので、イベントが届かず**一度も実行されていなかった**。
	// 直前のコメントが「元は imagePath を見ていてこの分岐は一度も成立して
	// いなかった」と別の理由での是正を記録しており、フィールド名は直った後も
	// 届いていなかった。ueba_features_test.go はこの関数を直接呼ぶので緑のまま。
	//
	// 速い経路に載せる理由は tamper と同じ。typedFindings (engine.go) は
	// server-detect 側で、そこは慢性的に遅れる (P4-6)。サービス登録は PsExec /
	// Cobalt Strike の横展開・永続化 (T1543.003) の基本手口で、遅い経路だけに
	// 置く信号ではない。検証環境で 7 日 6,147 件。
	//
	// 空リストなのは、対応する Sigma カテゴリが存在しないから（DB ルール
	// 2,297 件を調べて service 系の logsource は 0 件）。memory と同じ扱いで、
	// 「評価はするが、カテゴリを宣言したルールが当たったら本物の不一致」。
	"service_installed": {},
	// エージェントのホスト完全性検知（namespace 操作 / capability 付与 /
	// カーネルモジュール読み込み）。ingestion が "host_integrity:" 接頭辞から
	// 昇格する実在の種別で、中身は {action, pid, process_name, command_line}。
	//
	// **この表に無かったため、パイプラインは購読すらしていなかった。**
	// 現在このセンサーは prevention ビルドタグ配下で出荷されておらず実イベント
	// は 0 件なので、追加しても今は流量が増えない。出荷された時に評価される。
	"host_integrity": {"host_integrity"},
}

// categoryCompatible reports whether ruleCategory is a plausible match for an
// event of the given type. An empty ruleCategory (a rule with no
// logsource.category, or one this repo's YAML parser did not populate) is
// always treated as compatible -- there is nothing to check. An event type
// with no entry in eventTypeCategories is treated as INCOMPATIBLE with any
// declared category, since no builtin rule's category is meant to receive it
// (see eventTypeCategories doc comment).
func categoryCompatible(eventType, ruleCategory string) bool {
	if ruleCategory == "" {
		return true
	}
	// プロセスの終了（detectionrules.SigmaEventType）。購読を導く表には載せない
	// （取り込みの種別ではない。届くのは type=process のイベント）。
	if eventType == detectionrules.ProcessTerminationType {
		return ruleCategory == detectionrules.ProcessTerminationType
	}
	cats, ok := eventTypeCategories[eventType]
	if !ok {
		return false
	}
	for _, c := range cats {
		if c == ruleCategory {
			return true
		}
	}
	return false
}

// CategoryHasInput reports whether any of the observed event types can satisfy
// ruleCategory. **「ルールが有効である」と「ルールに入力がある」は別の性質で、
// この repo はこれまで前者だけを見ていた。**
//
// 実測 (2026-11-16、台帳 P1-22): 有効ルール 2,333 本のうち、severity 9 で
// 自動隔離つきの 2 本が、入力のイベント種別が届かないため発火しえない状態に
// あった。`pipe_created` はロールアップの全範囲（8 か月）でゼロ、
// `create_remote_thread` は 8,775 件を出したあと 2026-08-02 に黙っていた。
// **端末の ETW セッションはどちらも Running で、画面にも警報にも何も出ない。**
//
// ★既存の `RuleFieldSupport` では捕まらない。あれは**項目（field）の対応**を
// 見るもので、その種別がそもそも届いているかは見ていない。
//
// ★**カテゴリは 1 対 1 ではない。** 届かない種別を 1 つ見つけても、同じ
// カテゴリを満たす別の種別が届いていればルールは生きている。実例:
//
//	ps_classic   → ps_script   ← script（90 日で 14,771 件）が同じカテゴリを満たす
//	named_pipe   → pipe_created
//	pipe_created → pipe_created ← この 2 つのどちらかが届けば生きている
//
// 最初の調査は種別名を本文で grep して「死んでいるルール 17 本」と出したが、
// それは誤りで、`ps_classic` 系は生きていた。**判定はこの関数を通すこと。**
//
// 空のカテゴリは常に true（`categoryCompatible` と同じ扱い。見るものが無い）。
func CategoryHasInput(observedEventTypes []string, ruleCategory string) bool {
	if ruleCategory == "" {
		return true
	}
	for _, et := range observedEventTypes {
		if categoryCompatible(et, ruleCategory) {
			return true
		}
	}
	return false
}
