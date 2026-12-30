package detection

// アラートの出自（alerts.source に入る値）。
//
// 検証環境の実測 (2026-09-03): alerts 797,729 行のうち **796,869 行が
// 'custom'**。これは列の既定値で、保存側が一度も出自を書いていなかったため
// である。結果として「どの検知経路が鳴らしたのか」を DB から数えられず、
// 経路ごとの死活はアラート題名の接頭辞（`[Sigma]` / `[BEHAVIORAL]` / `[MEMORY]`）
// から推測するしかなかった。接頭辞は表示のための文字列で、変えても誰も
// 落ちない——出自の判定に使ってよいものではない。
//
// ルール一致経路（Sigma/YARA/behavioral）は `sourceLabel(match.RuleType)` を
// そのまま使う。metrics 側が既にその語彙で数えているので、**行と指標で
// 語彙を分けない**。ここに定数を置くのは、ルールを持たない検知器
// （IOC・異常・ベースライン・UEBA 等）だけである。
const (
	// AlertSourceIOC は IOC マッチャ（脅威インテリジェンスの突合）。
	AlertSourceIOC = "ioc"
	// AlertSourceProcessChain は不審なプロセス系統の検知。
	AlertSourceProcessChain = "process_chain"
	// AlertSourceBaseline は行動ベースライン（未知プロセスの実行場所）。
	AlertSourceBaseline = "baseline"
	// AlertSourceCloud はクラウド監査ログ由来の不審操作。
	AlertSourceCloud = "cloud"
	// AlertSourceUEBA は UEBA の累積リスクスコア超過。
	AlertSourceUEBA = "ueba"
	// AlertSourceHeartbeat はエージェント死活監視。
	AlertSourceHeartbeat = "heartbeat"
	// AlertSourceFrequencyAnomaly はプロセス実行頻度の統計的異常。
	AlertSourceFrequencyAnomaly = "frequency_anomaly"
	// AlertSourceRiskAction はリスクスコアしきい値による自動隔離とその失敗。
	AlertSourceRiskAction = "risk_action"
)

// api 経路（AlertPipeline）の出自。server-detect の Engine とは別の
// プロセス・別のコードで同じ alerts 表に書くので、どちらが鳴らしたかを
// 区別できる語彙にしてある（[[docs/検知ルールの二重管理とデプロイ.md]]）。
const (
	// AlertSourceSigma は api 経路の Sigma 評価（Go ビルトイン + rules テーブル）。
	AlertSourceSigma = "sigma"
	// AlertSourceCustomRule は custom_alert_rules（利用者が画面で作る構造化ルール）。
	AlertSourceCustomRule = "custom_rule"
	// AlertSourceStatefulStandby は api の待機系が書いた状態付き検知器のアラート
	// （stateful_standby.go。台帳 P5-25）。server-detect が止まっている間だけ書く。
	// **server-detect はこの値で待機系の行を探し、同じ事象を 2 本目として書かない**
	// （Engine.coveredByStandby）ので、値を変えるなら両方を一緒に変えること。
	AlertSourceStatefulStandby = "stateful_standby"
)

// anomaly_score の由来（alerts.anomaly_source に入る値）。
//
// alerts.anomaly_score は 0–1 の 1 列だが、書き手が 2 人いて別の意味を入れる。
// migration 331 で値域だけは揃えたものの、**どちらの意味かは記録していなかった**
// ため、UEBA ボードは apt-config の実行頻度異常（z の上限 1.0）を
// 「行動リスク 100%」として描いていた。
//
// alerts.source（アラートを鳴らした経路）とは別物である点に注意。Sigma が
// 鳴らしたアラートに UEBA 由来のスコアが乗ることがあり、1 列では表せない。
const (
	// AnomalySourceUEBA はエンティティの累積行動リスク (0–100) を /100 した値。
	// enrichAnomalyScore が、検知エンジンを通ったアラートに内容と無関係に押す。
	AnomalySourceUEBA = "ueba"
	// AnomalySourceZScore はプロセス実行頻度の z スコアを normalizeZScore で
	// 0–1 に写像した値。上限に張り付いて 1.0 になりやすい。
	AnomalySourceZScore = "zscore"
)
