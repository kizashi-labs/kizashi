// Package metrics provides Prometheus metrics and lightweight atomic counters
// for the EDR platform backend.
package metrics

import (
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/common/expfmt"
)

// Atomic counters (legacy — kept for backward compat with existing callers).
var (
	HTTPErrors     atomic.Int64 // HTTP 4xx/5xx responses
	AlertsCreated  atomic.Int64 // alerts persisted
	EventsIngested atomic.Int64 // raw events received
	AgentsOnline   atomic.Int64 // last-known online agent count
	RulesLoaded    atomic.Int64 // number of compiled rules
	NotifsSent     atomic.Int64 // notification dispatches
	NotifsError    atomic.Int64 // notification dispatch failures
	// NotifsSkipped は遮断中（連続失敗で一時停止）のため送らなかった数。
	// **Failed と混ぜると運用の判断が付きません** —— 相手が落ちているのか、
	// こちらが止めているのかで、次にやることが正反対になります。
	NotifsSkipped atomic.Int64
	// NotifsFolded は重複排除と同じ群の 2 件目以降として、その場では送らず
	// 続報に畳んだアラートの数（detection.notifyGate）。送信数ではなく
	// アラート数です。**送った数と並べると「間引いた割合」が出ます。**
	NotifsFolded atomic.Int64

	startTime = time.Now()
)

// Prometheus metrics.
var (
	HTTPRequestsTotal = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_http_requests_total",
			Help: "Total number of HTTP requests",
		},
		[]string{"method", "path", "status"},
	)

	HTTPRequestDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "edr_http_request_duration_seconds",
			Help:    "HTTP request duration in seconds",
			Buckets: prometheus.DefBuckets,
		},
		[]string{"method", "path"},
	)

	ActiveAgents = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_active_agents",
		Help: "Number of online agents",
	})

	// IOCHashAbsent counts events that reached hash IOC matching carrying no
	// hash at all.
	//
	// **「既知マルウェアに当たらなかった」と「当てるものが無かった」を
	// 分けるための数です。** どちらも一致0件になるので、この数が伸びて
	// いるあいだ、ハッシュ照合は実質動いていません。
	//
	// 0 でないこと自体は異常ではありません（読めないファイル、権限不足）。
	// **総イベント数に対する比率を見てください。**
	IOCHashAbsent = promauto.NewCounter(
		prometheus.CounterOpts{
			Name: "edr_ioc_hash_absent_total",
			Help: "Process/file events that reached hash IOC matching with no hash",
		},
	)

	// CertRenewals counts agent certificate renewals at the CA signer by what
	// the agent proved (store.RenewalProof): verified / absent (legacy agent,
	// accepted) / refused.
	//
	// absent は所持証明を送らない古いエージェントの更新で、required にすると
	// 断られる。**absent が 0 でも required にしてよい証拠にはならない** —— 証明書は
	// 5 年有効で、更新は期限の 30 日前に 1 回しか起きない。切り替えの基準は
	// 全端末の版（docs/design/証明書更新の所持証明.md §3.2）。切り替えた後に
	// refused が出ていないかを見るのに使う。
	CertRenewals = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_cert_renewals_total",
			Help: "Agent certificate renewals at the CA signer by proof of possession: verified, absent, refused",
		},
		[]string{"proof"},
	)

	// AlertsCreatedRecent は、直近の窓に入ったアラートの件数。
	//
	// **もとは edr_alerts_total という CounterVec だった。** Grafana の
	// edr-security-ops.json が sum(rate(...)) で引いていたのに誰も値を
	// 入れておらず、入れようとして 3 つの壁に当たった:
	//
	//   作る経路が 29 ファイル   一部だけ数えると「total」を名乗る過少カウント
	//   api は複数台で動く       helm・k8s は api を 2 台以上にできる。
	//                            台ごとに独立したカウンタを持つと sum() が台数倍
	//   行は時刻順に見えない     トランザクション内の INSERT は、created_at が
	//                            小さくてもコミットは後。時刻のカーソルを進めると
	//                            その行を永久に落とす
	//
	// カウンタで正しく数えるには commit 順の outbox が要る。観測のための
	// 数字にそこまでは要らないので、**窓の中の件数を毎回数え直すゲージ**に
	// した。どの台が答えても同じ値になるので、画面は max by (severity) で読む。
	AlertsCreatedRecent = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "edr_alerts_created_recent",
			Help: "Alerts inserted during the last AlertsRecentWindow, by severity word",
		},
		[]string{"severity"},
	)

	// OpenAlerts / OpenAlertsCritical / AgentsOffline back the alerting rules in
	// deploy/prometheus_alerts.yml. All three used to be either absent or declared
	// and never written, so the rules that referenced them could not fire:
	//
	//	CriticalAlertsUnacknowledged → edr_alerts_open_total  (never existed)
	//	AgentOffline                 → edr_agents_offline_total (never existed)
	//
	// and the nearest real gauge (edr_open_alerts) had no writer, so it reported 0
	// forever. An alert rule pointing at a metric nobody emits is indistinguishable
	// from a healthy system: it stays silent either way. TestAlertRulesReferenceRealMetrics
	// now pins the alert-rule → metric-name contract so this cannot recur.
	//
	// Populated by the 60s poller in cmd/api/main.go alongside AgentsOnline.
	OpenAlerts = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_open_alerts",
		Help: "Number of currently open alerts",
	})

	// OpenAlertsCritical is the open-alert count restricted to critical severity
	// (>= 10; see sigmaLevelToInt). Kept as its own gauge rather than a severity
	// label on OpenAlerts: only this one cut drives an alert rule, and a plain
	// gauge needs no cardinality budget.
	OpenAlertsCritical = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_open_alerts_critical",
		Help: "Number of currently open alerts at critical severity",
	})

	// AgentsOffline is the count of agents whose status is 'offline'. Note this is
	// NOT (total - online): agents.status also carries 'inactive' for retired
	// hosts, which must not be alerted on (see P5-10).
	AgentsOffline = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_agents_offline",
		Help: "Number of agents currently reporting status='offline'",
	})

	// ─── 契約台数（請求の露出） ─────────────────────────────────────────
	//
	// 2026-11-16 から、台数の上限は**拒否ではなく事後精算**になった
	// （利用規約 §7.2、台帳 P3-3）。つまり**上限を超えても誰も止めないので、
	// 増え方そのものを見張る必要がある** —— 止まらない代わりに請求に出る。
	//
	// ★**edr_active_agents では代わりにならない。** あちらは status='online'
	// だけを数える。請求の対象は agentstatus.NotGone（deleted と inactive を
	// 除いた全部）で、offline の端末も席を占める。別の数である。
	//
	// 書き手は scheduler.SeatUsageSampler（1 時間ごと）。api 以外のプロセスも
	// このパッケージを読み込むので、**警報は job="edr-api" で絞ること** ——
	// detection / ingestion の /metrics にも 0 が並ぶ（edr_active_agents で
	// 実際に起きている）。

	// LicensedSeatsUsed は席に数えている端末の数（請求の対象）。
	LicensedSeatsUsed = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_licensed_seats_used",
		Help: "Endpoints counted against the licensed seat limit (agentstatus.NotGone)",
	})

	// LicensedSeatLimit は契約の上限（0 は無制限）。
	LicensedSeatLimit = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_licensed_seat_limit",
		Help: "Licensed seat limit from license_info (0 = unlimited)",
	})

	// SeatOverage は上限を超えている分（超過していなければ 0）。
	SeatOverage = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_seat_overage",
		Help: "Endpoints over the licensed seat limit (billed next month per ToS 7.2)",
	})

	// ─── 端末ごとの健全性（リリース後の後退の検知） ─────────────────────
	//
	// AgentsOffline は fleet 全体の台数で、**どの端末かを持たない。** 1 台が
	// offline のまま残ると、以後に別の端末が落ちても値が変わるだけで新しい
	// 通知にならない（実測 2026-09-29: 1.4.20 で agent_id が変わった端末の
	// 旧 ID が offline で残り、AgentOffline は RHEL 機の 3 時間の停止の後も
	// 鳴りっぱなしだった）。ここからは端末（ホスト名）ごとに出す。
	//
	// 書き手は scheduler.EndpointHealthExporter だけ。api 以外のプロセスも
	// このパッケージを読み込むが、Vec は値を入れるまで 1 行も出さないので、
	// detection / ingestion の /metrics に 0 の偽物は並ばない
	// （スカラーの edr_active_agents はそちらで 0 を出している）。

	// EndpointLastSeen はホストごとの最終受信時刻（UNIX 秒）。
	// watchdog は "true"/"false"（ウォッチドッグの状態報告があるか）。
	// **"false" の端末は、更新の準備後に正常終了して誰にも起こされない**
	// （issue_agent_without_watchdog_dies_on_update）。
	EndpointLastSeen = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "edr_endpoint_last_seen_timestamp_seconds",
		Help: "Last heartbeat per endpoint hostname (unix seconds)",
	}, []string{"hostname", "os_type", "version", "watchdog"})

	// EndpointEventsRecent はホスト×種別の直近 3 時間の件数
	// （events_hourly の実体化済みの最新時間帯まで）。
	EndpointEventsRecent = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "edr_endpoint_events_recent",
		Help: "Events per endpoint and event type in the latest materialized 3h window",
	}, []string{"hostname", "event_type"})

	// EndpointEventsBaselineMin は過去 7 日の同じ 3 時間の件数の最小値。
	// 基準日が 3 日に満たない組は出さない（store.EndpointHealthMinBaselineDays）。
	EndpointEventsBaselineMin = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "edr_endpoint_events_baseline_min",
		Help: "Lowest count for the same 3h window over the previous 7 days, per endpoint and event type",
	}, []string{"hostname", "event_type"})

	// BehavioralBaselineAgents は、行動ベースラインをメモリに持っている端末の数。
	// **0 の間、未知プロセスの検知（行動ベースライン）は 1 件も判定していない。**
	// ベースラインは各プロセスのメモリにだけあり、再起動で空になる。作り直しは
	// 端末ごとに 30 日分のイベントを集計するので時間がかかる（2026-11-05、
	// 検証 EC2 の 4 台で 13 分 40 秒）。それまでのあいだ、ログにも画面にも何も出ずに
	// 検知が止まっていた。
	BehavioralBaselineAgents = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_behavioral_baseline_agents",
		Help: "Agents with an in-memory behavioral baseline (0 = unknown-process detection is not evaluating)",
	})

	// BehavioralChecksWithoutBaseline は、ベースラインが無いために判定せずに通した
	// プロセス開始イベントの数。上の端末数が 0 でなくても、新しく入った端末や
	// 作り直しに失敗した端末ではここが増える。
	BehavioralChecksWithoutBaseline = promauto.NewCounter(prometheus.CounterOpts{
		Name: "edr_behavioral_process_checks_without_baseline_total",
		Help: "Process events not evaluated for unknown-process detection because the agent had no baseline",
	})

	// EndpointHealthWindowEnd は上の件数が指す窓の終わり（UNIX 秒）。
	// **材料が古い・無いことを鳴らすためにある。** 連続集計の refresh が
	// 止まると、件数は過去の窓のまま「正常」に見え続ける。
	EndpointHealthWindowEnd = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "edr_endpoint_health_window_end_timestamp_seconds",
		Help: "End of the events_hourly window the endpoint event counts describe (unix seconds)",
	}, []string{"source"})

	// CurateInertRules counts curate-enabled Sigma rules that have not fired within
	// the canary window despite being enabled past the grace period. A rising value
	// means "enabled but silently inert" rules — the class of silent failure that
	// let broken field references go unnoticed. Alert when > 0.
	//
	// **This is the total, not the length of the logged sample.** The canary query
	// caps its row list at 500 so the log stays readable; feeding `len(rows)` here
	// made the gauge read exactly 500 while the truth was 1,914 (実測 2026-09-14),
	// which is a ceiling rather than a measurement — neither growth nor improvement
	// could move it. `CurateService.InertRules` returns the count separately for
	// this reason; do not go back to counting the sample.
	CurateInertRules = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_curate_inert_rules",
		Help: "Curate-enabled Sigma rules with zero fires in the canary window (silently inert)",
	})

	// CurateFieldGap ranks the telemetry fields that, if the agent emitted them,
	// would resurrect the most currently-inert enabled Sigma rules. Labelled by
	// field so a dashboard shows the highest-leverage field to add next (e.g.
	// OriginalFileName=74). A live recall roadmap derived from the field-support gate.
	CurateFieldGap = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "edr_curate_field_gap_rules",
		Help: "Enabled-but-inert Sigma rules that a missing telemetry field would unlock, by field",
	}, []string{"field"})

	// CurateFalseGreenRules counts ENABLED Sigma rules that are field-unsupported —
	// enabled yet unable to fire because their detection selects a field live
	// telemetry never populates. Unlike CurateInertRules (inferred from zero alert
	// history), this is the static field-contract check and flags a false green the
	// instant it appears. It was driven to 0 on 2026-07-03; any rise means a rule was
	// enabled outside the field-support gate or telemetry coverage regressed. Alert
	// when > 0.
	CurateFalseGreenRules = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_curate_false_green_rules",
		Help: "Enabled Sigma rules that are field-unsupported (enabled but cannot fire)",
	})

	// DetectionRulesWithoutInput は、有効な Sigma ルールのうち、入力になる
	// イベント種別が直近の窓（7 日）に 1 件も届いていないものの本数（カテゴリ別）。
	//
	// ★**P1-22 の型を捕まえるのはこれだけ。** 端末側の ETW の見張りは
	// 「何も届かない」しか見ない。Kernel-File は届いていたが NPFS を出さず、
	// pipe_created は 8 か月ゼロ、sev 9・自動隔離のルールが一度も発火しえな
	// かった。判定は以前から curate-analyze -inputs にあったが、誰も回して
	// いなかった。設計どおり入力が来ないカテゴリ（防御 PoC の tamper）は数えない。
	DetectionRulesWithoutInput = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "edr_detection_rules_without_input",
		Help: "Enabled Sigma rules whose input event type has not arrived in the window, by logsource category",
	}, []string{"category"})

	// DetectionRulesWithoutInputGrave は、そのうち severity 8 以上か自動隔離つきの本数。
	// 警報はこれで鳴らす。
	DetectionRulesWithoutInputGrave = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_detection_rules_without_input_grave",
		Help: "Enabled Sigma rules with severity >= 8 or auto-isolate whose input event type has not arrived in the window",
	})

	// DetectionRulesInputCheckTimestamp は、その測定が最後に成功した時刻。
	// **読めなかったときに古い 0 が残り続けない**ための鮮度。
	DetectionRulesInputCheckTimestamp = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_detection_rules_input_check_timestamp_seconds",
		Help: "Unix time of the last successful rules-without-input measurement",
	})

	// BackupLastSuccessTimestamp is the Unix time of the last *verified* successful
	// automatic DB backup. The key backup SLO signal: alert when
	// time() - edr_backup_last_success_timestamp_seconds exceeds the backup interval
	// (e.g. > 48h) to catch silently-failing backups before they're needed in a
	// disaster. 0 until the first successful backup.
	BackupLastSuccessTimestamp = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_backup_last_success_timestamp_seconds",
		Help: "Unix timestamp of the last verified successful automatic DB backup",
	})

	// BackupFailures counts automatic backups that failed to produce a valid dump —
	// pg_dump errored OR the integrity check (non-empty + pg_dump completion marker)
	// rejected the output. A non-zero rate means backups are broken; alert on it.
	//
	// ★**走行中にプロセスが落ちた回も数えます（2026-11-09 追加）。**
	// その回は completed も failed も書かれないまま `pending` で残り、
	// `scheduler.reapInterrupted` が後から failed に落とします。**そこで
	// この counter を押さないと、中断は `slog` の 1 行だけになります** ——
	// Warn は運用の設定で最初に切られる段なので、外から見えなくなります
	// （`tick` の `TestTrackedWorkersDoNotDowngradeToWarn` が留めている形）。
	// 「有効なダンプを作れなかった回」という意味は変わりません。
	BackupFailures = promauto.NewCounter(prometheus.CounterOpts{
		Name: "edr_backup_failures_total",
		Help: "Automatic DB backups that failed (pg_dump error, failed integrity check, or interrupted by a process restart)",
	})

	// DetectionLastEventTimestamp is the Unix time the detection engine last
	// processed an event — a dead-man's-switch for the ingestion→NATS→detection
	// pipeline. Alert when time() - edr_detection_last_event_timestamp_seconds
	// exceeds a few minutes: the pipeline has silently stalled and NO detection is
	// happening even though the process still looks alive (health probe passes).
	DetectionLastEventTimestamp = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_detection_last_event_timestamp_seconds",
		Help: "Unix timestamp the detection engine last processed an event (pipeline dead-man's-switch)",
	})

	// DetectionConsumerPending is the JetStream detection consumer's pending
	// (undelivered) message count. A sustained rise means detection is falling
	// behind ingestion — backpressure that precedes an outright stall. Alert on a
	// high or steadily growing value.
	DetectionConsumerPending = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_detection_consumer_pending",
		Help: "JetStream detection consumer pending (undelivered) message count",
	})

	// ─── 状態付き検知器の待機系（台帳 P5-25） ─────────────────────────
	//
	// api は server-detect の状態付き検知器（ブルートフォース・ポートスキャン等）を
	// 待機系として常に動かし、server-detect の consumer が止まった（大きく遅れた）
	// と判定した間だけアラートを書く（internal/detection/stateful_standby.go）。

	// StatefulStandbyActive は api の待機系がいま書いているか（1 = server-detect の
	// 代わりに書いている）。1 が続くなら server-detect が止まっている。
	StatefulStandbyActive = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_stateful_standby_active",
		Help: "1 while the api's stateful-detector standby is writing alerts because server-detect is down or far behind",
	})

	// StatefulStandbyAlerts は待機系が書いたアラートの数。
	StatefulStandbyAlerts = promauto.NewCounter(prometheus.CounterOpts{
		Name: "edr_stateful_standby_alerts_total",
		Help: "Alerts written by the api's stateful-detector standby while server-detect was down",
	})

	// StatefulStandbyDeduped は、相手の経路が既に書いていたので書かなかった数。
	// path は書かなかった側（api = 待機系 / detection = server-detect）。
	StatefulStandbyDeduped = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "edr_stateful_standby_deduped_total",
		Help: "Stateful-detector alerts not written because the other path (api standby / server-detect) already wrote the same event",
	}, []string{"path"})

	// ─── エージェント更新の段階配布（migration 505） ───────────────────────
	//
	// 書き手は UpdateHandler（update-check のたび）と AgentRolloutHandler
	// （段を動かしたとき）。どちらも「いま配っている版」1 行分だけを出す。

	// ─── 端末で起きたテレメトリの欠落（2026-12-11） ─────────────────────────
	//
	// 書き手は ingestion の Heartbeat（x-events-dropped を読む）。端末は
	// 「起動してからの累計」を送り、ingestion が端末ごとの差分を足す。
	// reason は許可リスト（ingestion/events_dropped_md.go）を通った名前だけ:
	// spool_evicted_batches（退避バッファの追い出し。単位はバッチ）、
	// spool_unreadable_batches（退避バッファの中で読めなくなった分。単位はバッチ）、
	// send_failed_events、file_queue_full、etw_events_lost、
	// etw_rt_buffers_lost（単位は ETW のバッファ）、ebpf_ringbuf_full（Linux の
	// eBPF がリングバッファの満杯で捨てたイベント）、ebpf_record_malformed（読めたが
	// 短すぎるか解析できずに捨てた eBPF の記録）。
	//
	// ★ingestion を再起動した直後の 1 回目は数えない（基準にする）。
	// 再起動のたびに過去の欠落を数え直して鳴らさないため。
	AgentEventsDropped = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "edr_agent_events_dropped_total",
		Help: "Telemetry lost on endpoints, from the agents' cumulative heartbeat counters, by reason (units: events, except spool_evicted_batches/spool_unreadable_batches=batches and etw_rt_buffers_lost=ETW buffers)",
	}, []string{"reason"})

	// AgentEventsBufferedMax は、直近 10 分に届いたハートビートのうち、端末が
	// 退避バッファに抱えているイベント（バッチ）の数の最大。以前は heartbeat の
	// events_buffered を誰も読んでいなかった。
	AgentEventsBufferedMax = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_agent_events_buffered_max",
		Help: "Largest offline-buffer backlog reported by any agent heartbeat in the last 10 minutes",
	})

	// AgentRolloutCanaryHosts はカナリアに指定されている端末の数。
	// **stage="canary" で 0 なら、新しい版は誰にも配られていない。**
	AgentRolloutCanaryHosts = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "edr_agent_rollout_canary_hosts",
		Help: "Number of canary hosts for the agent version currently offered, labelled by rollout stage",
	}, []string{"version", "stage"})

	// AgentVersionBehindMax は、稼働中の端末が「いま配っている版」から
	// 最大何版遅れているか。
	//
	// ★**1 版遅れは正常**（カナリアを浸している間はそうなる）。**2 版以上は
	// 「飛ばされた」ことを意味する** —— 浸す時間（既定 6 時間）より短い間隔で
	// 配ると、前の版が全台へ昇格する前に次の版がカナリアを始めるので、
	// 非カナリアはその版を一度も受け取らない。
	//
	// 実測 (2026-11-16): 1.4.44 を 04:20Z に、1.4.45 を 09:36Z に配った
	// （間隔 5 時間 16 分 < 浸す 6 時間）。1.4.44 の全台昇格は 10:20Z で、
	// すでに「いま配っている版」ではなかった。**端末 3 台が 1.4.44 を
	// 一度も受け取らずに 2 版遅れ**になり、それを鳴らすものが無かった。
	AgentVersionBehindMax = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_agent_version_behind_max",
		Help: "Maximum number of releases any online agent is behind the version currently offered",
	})

	// AgentVersionBehindSecondsMax は、遅れている端末のうち、その版が
	// 「いま配っている版」でなくなってから最も長い時間（秒）。
	AgentVersionBehindSecondsMax = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_agent_version_behind_seconds_max",
		Help: "Seconds since the oldest still-installed agent version stopped being the version offered",
	})

	// AgentVersionUnknownHosts は、稼働中の端末のうち、その版が配布の履歴に
	// 無いもの。**0 版遅れとして数えません** —— 手で入れた版や履歴より古い版が
	// 「最新」に見えるのを避けるため（判定できないことを別に数える）。
	AgentVersionUnknownHosts = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_agent_version_unknown_hosts",
		Help: "Online agents whose installed version is absent from the rollout history (cannot be judged)",
	})

	// AgentVersionNewerThanOfferedHosts は、案内している版より新しい版が
	// 入っている端末の数。**巻き戻したときに出る**（捨てた版のまま残っている
	// 端末）。遅れには数えない。
	//
	// ★**いまこれを見る警報はありません。** 巻き戻しは人が決めてやることで、
	// 「まだ下がっていない端末がある」のが異常かは運用の判断に依る
	// （`allow_downgrade=f` なら下がらないのが設計どおり）。系列だけ出す。
	AgentVersionNewerThanOfferedHosts = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_agent_version_newer_than_offered_hosts",
		Help: "Online agents running a version newer than the one currently offered (seen during rollbacks)",
	})

	// AgentRolloutPromotionHeld は、自動昇格の soak が明けたのに、**届いている
	// カナリアが 1 台もその版を動かしていない**ので広げずに待っている版の数。
	// 書き手は AgentRolloutPromoter（auto のときだけ。manual では 0）。
	//
	// 以前は健全性アラート 0 件だけで広げていたので、カナリアの更新が失敗して
	// 前の版のまま・1.4.99 で固定・オフラインのどれでも「健全」として全台へ
	// 出ていた（2026-12-11 の見直し）。0 でない間、新しい版は誰にも浸されて
	// いない。
	AgentRolloutPromotionHeld = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_agent_rollout_promotion_held",
		Help: "Canary-stage agent versions past their soak that auto-promotion is holding because no recently-seen canary host runs them",
	})

	// AgentRolloutStageSince はその段に入った時刻（UNIX 秒）。カナリアのまま
	// 昇格が押されずに止まっているのを見つけるため。
	AgentRolloutStageSince = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "edr_agent_rollout_stage_since_timestamp_seconds",
		Help: "When the currently offered agent version entered its rollout stage (unix seconds)",
	}, []string{"version", "stage"})

	// AgentUpdateOffers は update-check の答え。decision は
	// offered（更新を提示）/ held（段階配布で差し止め）/ unknown（段階配布を
	// 読めず 503）。**held が増え続けて offered が 0 なら、門が閉じたまま。**
	AgentUpdateOffers = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "edr_agent_update_offers_total",
		Help: "Agent update-check decisions when a newer build exists: offered, held by rollout stage, or unknown",
	}, []string{"decision"})

	// AgentManifestDeliverable は「いまエージェントが更新を受け取れるか」を
	// 1/0 で出します。0 のあいだ、**全端末の自動更新が止まります。**
	//
	// 判定そのもの (agentdist.CheckManifest) は以前からあり、api の起動時に
	// WARN も出ていました。**出ていただけで、誰も見ていませんでした** ——
	// docker logs にしか出ないためです。
	//
	// 実測 (2026-09-11): 配布物 13 件すべてがマニフェストと不一致で、
	// **全端末の自動更新が止まっていました。** 気づいたのは、たまたま別件で
	// /srv/downloads を見たときです。外形は完全に正常で、manifest も .sig も
	// 200 を返し、版も一致していました。`/srv/downloads` に
	// `release.json.bak-*` が **6 本**あり、**同じことが繰り返されています。**
	//
	// **起動時に 1 回測るだけでは足りません。** 配布物は main への push で CI が
	// 自動配信するので、**api を再起動しなくても入れ替わります**
	// (reference_agent_binary_distribution)。定期的に測り直します。
	AgentManifestDeliverable = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_agent_manifest_deliverable",
		Help: "1 if agents can receive updates (signed manifest present and matching), 0 otherwise",
	})

	// AgentVersionClaimUnverified は「申告された版が、こちらが持っている版と
	// 違う」端末の数です。**0 でない間、画面の版は実体と違います。**
	//
	// #1430 で、未認証のハートビートが申告した身元を捨てるようにしました
	// （なりすましで端末の行を書き換えられないようにするため）。その判断は
	// 変えませんが、**捨てた結果として版が食い違ったことを誰も測って
	// いませんでした。**
	//
	// 2026-10-06 の実測: WIN-ENDPOINT-01 は 1.4.25 を稼働していたのに
	// agents.agent_version は 1.4.21 のままで、api は 90 分で 182 回
	// 「未認証の要求が申告した身元の値を無視しました」を WARN に出していました。
	// **WARN は docker logs にしか出ないので、気づく手段がありませんでした。**
	//
	// 端末が認証済みの経路（mTLS の gRPC ハートビート）に繋げていれば 0 に
	// なります。0 でないことは「版が古い」だけでなく、**端末が認証されて
	// いない**ことの指標でもあります（移行が進んでいない／gRPC に繋げない）。
	AgentVersionClaimUnverified = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_agent_version_claim_unverified",
		Help: "Agents whose claimed (unauthenticated) version differs from the stored one; >0 means the console shows a stale version",
	})

	// CanaryCoverageUncoveredOS は、**稼働中の端末が形づくる OS 系統のうち、
	// カナリアに 1 台も入っていないもの**の数です。
	//
	// 昇格の材料は「カナリアに健全性アラートが無いこと」だけで、**カナリアが
	// どの OS を覆っているかは誰も見ていませんでした。** 2026-11-02〜12-02 の
	// あいだカナリアは Windows 1 台で、Linux 端末 2 台は soak を通らずに
	// 新しい版を受け取っていた（promoter は「カナリアは健全」と言って全台へ
	// 広げていた）。**1 か月、誰も気づかなかった。**
	//
	// 0 でない間、`EDRAgentRolloutAwaitingPromotion` の「カナリアで様子を
	// 見た」は、ここに出ている OS については何も言っていない。
	//
	// ★**変種（`-ebpf` と通常）は区別しません。** 変種は認証なしの更新確認の
	// クエリでしか届かないので、門の材料にしない（#1430 と同じ理由）。
	// 詳細は `store.UncoveredCanaryOSFamilies` の注記。
	CanaryCoverageUncoveredOS = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_canary_coverage_uncovered_os",
		Help: "OS families among online agents that no canary host belongs to; >0 means promotion soaks on a fleet it does not represent",
	})

	// AgentManifestBadArtifacts は、マニフェストと食い違う／欠けている配布物の
	// 件数です。**0/1 だけだと「どれくらい壊れているか」が分かりません。**
	AgentManifestBadArtifacts = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_agent_manifest_bad_artifacts",
		Help: "Number of distributed artifacts that mismatch or are missing from the signed manifest",
	})

	// AgentManifestContentChanged は**版が同じまま配布物の中身が入れ替わった**
	// 回数です。
	//
	// ★2026-09-24 に実際に起きました。`/srv/downloads/edr-agent-windows-amd64.exe`
	// が置き換わり、release.json も作り直されたのに、**版は 1.4.14 のまま据え置き**。
	// マニフェストと実体は一致し、署名も有効で、`deliverable` は 1 のまま。
	// **既存の検査はすべて健全と答えました。** 21 分後にそのバイナリは端末へ配られ、
	// SYSTEM 権限で動き始めています。置いたのは #1229 の実機確認でしたが、
	// 特定に 2 日かかりました（issue_unknown_binary_reached_endpoint_20260924）。
	//
	// 気づけた唯一の経路は、ファイル単位の mtime と sha256 を**手で**突き合わせた
	// ことでした。**同じことがもう一度起きても、同じ偶然が要ります。**
	//
	// ★**何を見ないか。** これは「api のプロセスが動き続けている間に中身が
	// 変わった」だけを数えます。再起動を挟むと前回の観測は失われます。
	// **それは欠落ではなく意図です** —— 配備は中身が変わって当たり前で、
	// 再起動をまたいで比べると配備のたびに鳴ります。**配備を伴わない差し替え**が
	// 見たいものです。
	AgentManifestContentChanged = promauto.NewCounter(prometheus.CounterOpts{
		Name: "edr_agent_manifest_content_changed_total",
		Help: "Times the distributed artifacts changed while the advertised version stayed the same",
	})

	// AgentManifestFault は配れない**原因**を出します。
	//
	// ★**件数だけでは原因が言えません。** 配れない理由は 8 通りあるのに、
	// 出ていたのは `deliverable`（0/1）と `bad_artifacts`（件数）だけでした。
	// 署名が無効なとき bad_artifacts は正しく 0 で、アラートの説明文は
	// 「食い違う配布物が 0 件あります」と出ます —— **何も壊れていないように
	// 読めます**（2026-09-23、実際にそう読みかけた）。
	//
	// 原因の文字列は `agentdist.ManifestState.Reason()` が最初から持って
	// いました。**ログには出ていたのに指標に無いので、アラートが使えません
	// でした。** 出す先を増やすのではなく、既にある判定をここに繋ぎます。
	//
	// ラベルに載せるのは短い語だけです（`agentdist.AllFaultCauses`）。
	// 理由の文はファイル名や版を含むので、ラベルにすると系列が際限なく
	// 増えます。**該当する 1 つを 1、残りを 0** で毎回すべて書き出します ——
	// 書かないと、原因が変わったときに前の系列が 1 のまま残ります。
	AgentManifestFault = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "edr_agent_manifest_fault",
		Help: "1 for the reason agents cannot receive updates (see label cause), 0 for the others",
	}, []string{"cause"})

	// AgentDistStaged は、作り直した api の配布物が**署名を待っている**ことを出します。
	//
	// 配れている署名済みの一式があるとき、api を作り直してもそれには触れず、
	// イメージの配布物は配布ディレクトリの `.staged/<版>/` に置かれます
	// （agentdist.Place）。そのあいだ端末は署名済みの版を受け取り続けるので
	// `deliverable` は 1 のまま —— **壊れていないので、どの警報も鳴りません。**
	// それはこの仕組みの目的ですが、裏返すと「作り直した中身がいつまでも
	// 端末に届かない」状態も静かになります。それを運ぶのがこの指標です。
	//
	// state は awaiting_signature（署名する番）か awaiting_restart（署名済み。
	// api を再起動すると入れ替わる）か version_not_raised（版を上げずに作り
	// 直した。署名する番ではなく、配るには版を上げる）。該当する 1 つを 1、
	// 残りを 0 で毎回書きます。
	AgentDistStaged = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "edr_agent_dist_staged",
		Help: "1 while rebuilt agent binaries wait in the staging area (see label state), 0 otherwise",
	}, []string{"state"})

	// AgentVariantContent は、**変種を名乗る配布物が本当にその変種の中身を
	// 持っているか**を出します（agentdist.CheckVariants）。
	//
	// ★2026-10-28 の実測: 検証 EC2 は `edr-agent-linux-amd64-ebpf` を
	// **2 か月**配り続けていましたが、中身は `-tags=ebpf`（観測のみ）で、
	// 同じディレクトリの `edr-agent-linux-amd64` と**バイト単位で同一**でした。
	// LSM 強制版（`-tags "ebpf prevention"`）は一度も載っていません。
	//
	// **既存の指標はすべて健全と答えました** —— `deliverable` は 1、
	// `fault{*}` は全 0、署名も有効。CheckManifest は「実体・サイドカー・一覧・
	// 署名が互いに整合しているか」を見ますが、**中身がどのタグで建てられたかは
	// 見ていませんでした**。整合している嘘は、整合の検査では見つかりません。
	//
	// 気づけたのは、配布物の buildinfo を手で読んだときだけでした。
	// 同じことがもう一度起きても、同じ偶然が要ります。
	//
	// state は ok / weak / unreadable / absent（agentdist.AllVariantStates）。
	// **警報は `weak` に張ります** —— `absent` は「その変種を配っていない」
	// だけで異常ではありません（一覧に無いものは端末も要求できません）。
	// 該当する 1 つを 1、残りを 0 で毎周期すべて書きます。
	AgentVariantContent = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "edr_agent_variant_content",
		Help: "1 for the observed state of each variant-named artifact (see labels variant/state); state=weak means the name claims a variant the binary was not built with",
	}, []string{"variant", "state"})

	// CurateQuarantineReconciled counts rules the reconciler re-disabled because they
	// were curate_state='quarantined' yet still enabled=true (FP rules that kept
	// firing). Increments are a hygiene signal; a steady rise means an enable path is
	// re-enabling quarantined rules without clearing their state.
	CurateQuarantineReconciled = promauto.NewCounter(prometheus.CounterOpts{
		Name: "edr_curate_quarantine_reconciled_total",
		Help: "Rules re-disabled by the reconciler (quarantined but still enabled)",
	})

	DBQueryDuration = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "edr_db_query_duration_seconds",
			Help:    "Database query duration in seconds",
			Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0},
		},
		[]string{"query"},
	)

	NATSMessagesProcessed = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_nats_messages_processed_total",
			Help: "Total NATS messages processed",
		},
		[]string{"subject"},
	)

	AuthAttempts = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_auth_attempts_total",
			Help: "Total authentication attempts",
		},
		[]string{"result"}, // success, failure, mfa_required
	)

	// SigmaCategoryMismatch counts Sigma rule matches whose logsource.category
	// does not correspond to the triggering event's actual type -- e.g. a
	// network_connection-scoped rule matching an image_load event purely because
	// a field name (like Image) happens to be shared across categories. Found
	// live 2026-07-20 ("Network Connection Initiated Via Notepad.EXE" firing on
	// a benign image_load event, see docs/技術的負債と改善計画.md P4-9): the Sigma
	// evaluator never checked logsource.category at all.
	//
	// **This counter is still shadow — it counts every mismatch, filtered or
	// not.** The gate itself is no longer shadow: it ships enabled (#996), and
	// what it actually dropped is SigmaCategoryGated. Read them together —
	// mismatch minus gated minus negative-only is what still gets through.
	// A sustained non-zero rate here across many distinct rules indicates real
	// false-positive exposure; a handful of one-off rules may just need the
	// mapping refined.
	SigmaCategoryMismatch = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_sigma_category_mismatch_total",
			Help: "Sigma rule matches whose logsource.category did not match the triggering event's type (counted whether or not the gate dropped them; see edr_sigma_category_gated_total)",
		},
		[]string{"rule"},
	)

	// SigmaNegativeOnlyGated counts matches actually SUPPRESSED because the rule
	// has no positive selection at all and the event is outside its category.
	//
	// **SigmaCategoryMismatch との違いは「弾いたかどうか」です。** あちらは
	// shadow で数えるだけ、こちらは実際に落とした数です。両方を見れば
	// 「不一致のうち、どれだけを狭い規則で処理できたか」が分かります。
	//
	// 弾いてよい根拠: 肯定条件が 1 つも無いルールは、その場を持たないイベント
	// では除外が空振りして全件に当たります。本来のカテゴリのイベントに対する
	// 評価は変わらないので、検知は落ちません。実測 (2026-09-02): 24h の
	// アラート 3,687 件のうち 1,070 件（約 29%）がこの形でした。
	// **event_type ラベルは診断に要る。** 弾いた一致は Debug でしか記録されない
	// ので、どの種別に当たっていたのかがログから追えない（本番では Debug を
	// 出さない）。種別は十数種でカーディナリティも問題にならない。
	SigmaNegativeOnlyGated = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_sigma_negative_only_gated_total",
			Help: "Sigma matches suppressed: rule has no positive selection and the event is outside its logsource.category",
		},
		[]string{"rule", "event_type"},
	)

	// SigmaCategoryGated counts matches SUPPRESSED by the full category gate
	// (P4-9, EDR_SIGMA_CATEGORY_GATE=1).
	//
	// **SigmaNegativeOnlyGated との違いは「対象の広さ」です。** あちらは
	// 肯定条件が 1 つも無いルールだけ、こちらはカテゴリが合わない一致すべて。
	// ゲートが OFF の間は 0 のままなので、SigmaCategoryMismatch と並べると
	// 「有効化したら何件消えるか」を事前に見積もれます。
	// event_type ラベルの理由は SigmaNegativeOnlyGated と同じ。
	//
	// 実際に効いた場面 (2026-09-02): 有効化から 3 時間で、監査した 4 件に無い
	// "Unsigned DLL Loaded by Windows Utility" が弾かれ始めた。これが正しい
	// 判断か（＝カテゴリ外で除外条件が空振りしただけか）を確かめるのに、
	// **イベント側から逆算する必要があった。** ラベルがあれば指標だけで済む。
	SigmaCategoryGated = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_sigma_category_gated_total",
			Help: "Sigma matches suppressed by the logsource.category gate (EDR_SIGMA_CATEGORY_GATE=1)",
		},
		[]string{"rule", "event_type"},
	)

	// SigmaCategoryGateEnabled はカテゴリゲート (P4-9) が有効かどうか。1 = 有効。
	//
	// **カウンタではなく状態を出す。** 弾いた件数 (SigmaCategoryGated) は
	// 「不一致が起きていない」ときも 0 で、設定が OFF なのか不一致が無いのかを
	// 区別できない。設定そのものを出せば、デプロイで黙って shadow に戻った
	// ことを監視側から検出できる。
	SigmaCategoryGateEnabled = promauto.NewGauge(
		prometheus.GaugeOpts{
			Name: "edr_sigma_category_gate_enabled",
			Help: "1 if the Sigma logsource.category gate is enforcing (EDR_SIGMA_CATEGORY_GATE), 0 if shadow-only",
		},
	)

	// RulesPlatformGated counts rule evaluations an OS gate
	// skipped, labelled by the event's platform. The gate shipped in #356 but was
	// inert in production until 2026-08-04: agents never set EventBatch.Platform, so
	// every event arrived as "unknown" and the gate's fail-open branch ran every
	// rule regardless of OS.
	//
	// Now that agents stamp their OS, this counter is how the gate's activation is
	// observed. A rule whose platform label is WRONG stops matching without any
	// error — this counter is the only externally visible sign. A jump after an
	// agent rollout, especially paired with a drop in detections for one OS, means a
	// mislabelled rule went dark; check rules.platform for it.
	RulesPlatformGated = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_rules_platform_gated_total",
			Help: "Rule evaluations skipped because the rule's platform excludes the event's OS",
		},
		[]string{"platform"},
	)

	// DetectionsByEngine counts confirmed detections (matches that became alerts)
	// broken down by the engine that produced them and the MITRE technique, so
	// dashboards can show which detection layers are actually firing in the field.
	DetectionsByEngine = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_detections_total",
			Help: "Total detections by engine and MITRE technique",
		},
		[]string{"engine", "mitre"}, // engine: sigma/behavioral/heuristic/yara/ioc/chain; mitre: T#### or none
	)

	// SchedulerRuns counts completed ticks of each background worker.
	//
	// Forty workers run on tickers in internal/scheduler and, before this,
	// three of them emitted any metric at all. There was no run-record table
	// either, so from outside a running process "ran and had nothing to do" and
	// "never ran once" looked identical. hunt_scheduler is what that costs: it
	// wakes every fifteen minutes, finds saved_hunt_queries has no `scheduled`
	// column, returns, and has executed zero hunts on every deployment that has
	// ever existed. Nothing but reading the code would tell you.
	//
	// A worker whose counter is not climbing is not running. Alert on that.
	SchedulerRuns = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_scheduler_runs_total",
			Help: "Completed ticks per background scheduler",
		},
		[]string{"scheduler"},
	)

	// SchedulerLastRunTimestamp is when each worker last finished a tick.
	//
	// The counter above says whether it is running; this says how long ago,
	// which is what a stalled worker looks like — a counter that stopped
	// climbing is only visible against a rate window, a timestamp that stopped
	// moving is visible at a glance.
	SchedulerLastRunTimestamp = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "edr_scheduler_last_run_timestamp_seconds",
			Help: "Unix time of the last completed tick, per background scheduler",
		},
		[]string{"scheduler"},
	)

	// BackgroundFailures counts passes that a background component gave up on.
	//
	// The scheduler package has trackRun, which knows when a tick starts and
	// ends and can therefore record the outcome. The other background workers
	// in this codebase — the NATS subscribers, the enrichment pollers, the
	// Elasticsearch shipper, the webhook and email notifiers — have no such
	// frame. They are loops or callbacks, and their failure paths all ended
	// the same way: log, return.
	//
	// これらにも報告する相手はいません。届かなかった Webhook、送られな
	// かった通知、Elasticsearch に流れなかったドキュメント、エンリッチ
	// されなかったアラート — 運用者から見えるのは、どれも「無い」です。
	// 送るものが無かったのか、送れなかったのかは区別が付きません。
	//
	// component ごとに数えるので、止まっている経路がどれかまで分かります。
	BackgroundFailures = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_background_failures_total",
			Help: "Passes a background component gave up on, by component",
		},
		[]string{"component"},
	)

	// BackgroundLastFailureTimestamp is when each component last gave up.
	//
	// A counter alone cannot distinguish "failed a hundred times last March"
	// from "failing right now"; against a rate window it can, but the
	// timestamp says it without one.
	BackgroundLastFailureTimestamp = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "edr_background_last_failure_timestamp_seconds",
			Help: "Unix time a background component last gave up, by component",
		},
		[]string{"component"},
	)

	// SchedulerFailures counts ticks that gave up before finishing their work.
	//
	// SchedulerRuns above answers "is it running". It does not answer "is it
	// doing anything", and those are different questions: trackRun increments
	// whether the tick renewed forty certificates or returned on its first
	// query error. A worker erroring out on every tick has a counter climbing
	// as steadily as a healthy one.
	//
	// 背景ワーカーには報告する相手がいません。失敗したことは slog に出ます
	// が、ログは見に行った人にしか届きません。証明書の更新が3日前から毎回
	// 失敗していても、画面に出るのは「更新された証明書が無い」だけです。
	// 更新が要らなかったのと区別がつきません。
	SchedulerFailures = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_scheduler_failures_total",
			Help: "Ticks that ended early with an error, per background scheduler",
		},
		[]string{"scheduler"},
	)

	// SchedulerPanics counts ticks that died on a panic instead of returning.
	//
	// **これが数えられるようになったこと自体が修正です。** Go は回復されない
	// panic でプロセス全体を落とすので、以前はこの数値を書く前に
	// `server-api` が死んでいました。証明書の期限検査の nil 参照で、
	// アラート API も取り込みも止まる、という形です。
	//
	// **`edr_scheduler_failures_total` とは別に数えます。** 両方とも
	// 「この回は仕事を終えられなかった」を意味しますが、`Fail` は
	// **書いた人が予期した失敗**で、panic はそうではありません。
	// 混ぜると、毎回 DB に振られているワーカーと、コードに不具合の
	// あるワーカーが同じ顔で並びます。
	SchedulerPanics = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_scheduler_panics_total",
			Help: "Ticks that panicked and were recovered, per background scheduler",
		},
		[]string{"scheduler"},
	)

	// UpdaterCredentialExpiry is when each GitHub PAT the updater holds expires
	// (unix seconds), read from GitHub's `github-authentication-token-expiration`
	// response header on every update check (internal/updater/credential_expiry.go).
	//
	// **実測 (2026-12-01)**: 90 日で発行した PAT 2 本が同日に切れ、更新確認が
	// 401 で止まった。期限は発行時に分かっていたのに知らせる経路が無かった。
	// 認証が通った応答でだけ更新し、401 では最後の値を残す（切れた後も
	// 「残りが負」として鳴り続けるように）。無期限のトークンには系列が無い。
	UpdaterCredentialExpiry = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "edr_updater_credential_expires_timestamp_seconds",
			Help: "Expiry of each GitHub PAT held by the updater (unix seconds), from GitHub's token-expiration header",
		},
		[]string{"credential"},
	)

	// UpdaterImageVerification counts the updater's checks of the images it is
	// about to run against the signed images.json (internal/updater/image_manifest.go).
	//
	// result は ok か、照合できなかった理由（ImageVerify* の定数）。**ok 以外が
	// 1 つでも増えたら、その更新は入れ替えずに止まっている**（行は failed）。
	// updater は docker.sock を持つので、ここで止めないと差し替えられたタグが
	// ホストの root と同じ権限で動く（2026-12-18 見直し B17）。
	UpdaterImageVerification = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_updater_image_verification_total",
			Help: "Updater checks of pulled images against the signed images.json, by result (ok or the reason it refused)",
		},
		[]string{"result"},
	)

	// GoroutinePanics counts panics recovered at a background goroutine's
	// entry point (internal/safego, 台帳 P4-19).
	//
	// kind は回復のあとに何をしたか:
	//
	//	once         一度きりの仕事。その 1 件を失って終わった
	//	loop         長寿命のワーカー。バックオフのあと回し直した
	//	loop_giveup  短時間に続いたので回し直しをやめ、プロセスを落とした
	//	callback     NATS 等のコールバック。その 1 件を失い、購読は続く
	//
	// **`edr_scheduler_panics_total` とは別です。** あちらは `tick.Run` の周回、
	// こちらは `go` 文の入口。どちらも 0 でないことが不具合の印です。
	GoroutinePanics = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_goroutine_panics_total",
			Help: "Panics recovered at background goroutine entry points, per goroutine and outcome",
		},
		[]string{"goroutine", "kind"},
	)

	// SchedulerLastSuccessTimestamp is when each worker last finished its work.
	//
	// Paired with SchedulerLastRunTimestamp: the two moving together is health,
	// the run timestamp moving while this one stays put is a worker that wakes
	// up and fails. That gap is the alertable condition.
	SchedulerLastSuccessTimestamp = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "edr_scheduler_last_success_timestamp_seconds",
			Help: "Unix time of the last tick that completed without error",
		},
		[]string{"scheduler"},
	)

	// SchedulerDeferred counts work a tick deliberately left for the next one.
	//
	// **絞られたことは、失敗ではありません。** `cpe_sync` と
	// `cve_catalog_sync` は NVD のレート枠を共有していて、API キーが無い
	// 構成では毎周回 429 が返ることが設計どおりです。引けなかったぶんは
	// 次の周回に持ち越され、ワーカーは 1 周ごとに確実に前へ進みます。
	//
	// これを SchedulerFailures に混ぜると2つ壊れます。**`tick.Run` は 1 件でも
	// 失敗した回を成功として刻まないので、`last_success` が原理的に二度と
	// 進みません**（実測 2026-09-11 検証EC2: 12 件中 3 件を実際に取り込んだ
	// 回でも last_success は api 起動時のまま 8 時間止まり、
	// `EDRSchedulerRunningWithoutSucceeding` が両ワーカーで鳴り続けていた）。
	// そして本物の NVD 障害が、その常時赤に埋もれます。
	//
	// **この counter が増え続けること自体は正常です。**異常なのは
	// SchedulerFailures の方で、そちらは「1 件も通らなかった回」にだけ動きます。
	SchedulerDeferred = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_scheduler_deferred_total",
			Help: "Work items a tick left for the next run on purpose (rate limits), per background scheduler",
		},
		[]string{"scheduler"},
	)

	// SchedulerYields counts windows this instance left to another instance.
	//
	// ★**譲ったことがどこにも出ていませんでした。** `tick.Exclusive` は
	// 「同じ窓を二度走らない」ために、取れなかったインスタンスでは何もしません
	// （migration 487 / `scheduler_leases`）。これは正しい。**ただし、譲った側の
	// 記録が 1 つも動きません** —— `runs_total` も `last_run` も据え置きです。
	//
	// 3 インスタンス構成では、毎周期 2 つが譲ります。api は detection より
	// 5 秒あとに tick するので、**同じ仕事で毎回譲る側に固定されます**。
	// その結果:
	//
	//	edr_scheduler_last_run_timestamp_seconds  最後に「勝った」時刻で凍る
	//	→ 8 日後に EDRSchedulerSilentTooLong が鳴り、以後永久に消えない
	//	→ EDRSchedulerStalled も同じ形で鳴る（平均周期の 3 倍を超える）
	//
	// 凍った指標は「止まったワーカー」と見分けが付きません。**鳴り続ける
	// 警報は無視される習慣を作るので、沈黙より悪い**（2026-09-20 に健全な
	// 2 本が 94 時間鳴った件と同じ形）。
	//
	// 譲ったことを `runs_total` に混ぜるわけにはいきません —— 走っていないのに
	// 健全に見えるからです。**別の名前で数えます。**
	SchedulerYields = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_scheduler_yields_total",
			Help: "Windows this instance left to another instance (cluster-wide lease), per background scheduler",
		},
		[]string{"scheduler"},
	)

	// SchedulerLastTickTimestamp is when this worker last took part in a window
	// — either it ran, or it deliberately left the window to another instance.
	//
	// **警報が見るのはこちらです。** `SchedulerLastRunTimestamp` は「走った」
	// だけを指すので、毎周期譲るインスタンスでは凍ります（上の
	// `SchedulerYields` の注記）。「走った」も「譲った」も無いことだけが
	// 沈黙であり、それが警報に値する唯一の形です。
	//
	// ★**PromQL で 2 本の新しい方を取る形は避けました。** 素直に見える
	//
	//	max without (__name__) (last_run or last_yield)
	//
	// は**動きません**。集合演算 `or` の突き合わせは metric 名を除いたラベルで
	// 行われるので、同じラベルを持つ右辺は落ち、`last_run` の値だけが残ります
	// （Prometheus v0.54.1 の promql エンジンで実測: 期待 2000 に対し 1000）。
	// 正しく書くには `((a > b) or (b >= a)) or a or b` のような形が必要で、
	// **ルールの中で間違えても静かに間違う**（片方の値だけで判定し続ける）。
	// Go 側で 1 本にまとめる方が、間違えたときに気づけます。
	//
	// `Run` と譲った側の両方で押します。排他を使わないワーカーでは
	// `last_run` と同じ値になるので、そちらの警報の挙動は変わりません。
	SchedulerLastTickTimestamp = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "edr_scheduler_last_tick_timestamp_seconds",
			Help: "Unix time this worker last ran or yielded its window, per background scheduler",
		},
		[]string{"scheduler"},
	)

	// SchedulerRegistered is 1 for each worker whose goroutine actually started.
	//
	// **「設定で止めた」と「結線が外れた」を外から区別するためのものです。**
	//
	// これまでは `edr_scheduler_runs_total` の系列が無いことしか分からず、
	// その 1 つの観測に 2 つの意味が重なっていました:
	//
	//	設定で止めた         → 回らないのが正しい
	//	結線が外れた／未実行 → 欠陥
	//
	// 実測 (2026-09-15, 検証EC2): 74 本のうち **14 本に系列がありません**
	// でした。1 本ずつ実装を読んで切り分けた結果、その回はすべて前者
	// （`ANTHROPIC_API_KEY` 未設定・`WAZUH_MANAGER_URL` 未設定・最初の
	// tick 待ちなど）でしたが、**外から見て同じ姿である以上、次に後者が
	// 起きても気づけません。**
	//
	// この gauge は**実際に goroutine が起きた場所**でだけ立てます
	// （`tick.Register`）。設定で止めたワーカーは Run に入らないか、
	// ゲートで戻るので登録されません。したがって:
	//
	//	registered=1 かつ runs_total が無い  → 登録したのに回っていない（欠陥）
	//	registered の系列が無い              → 起動していない（設定どおり）
	//
	// ただし `tick.Exclusive` で毎窓ほかのインスタンスに譲っている側も
	// runs_total を持ちません（`SchedulerYields` の注記）。こちらは
	// yields_total が立つので、警報はそれも無いときだけを欠陥とします。
	//
	// **一覧表にはしません。** 表に書くと、設定で止めたワーカーも
	// registered=1 になり、区別するという目的そのものが消えます。
	SchedulerRegistered = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "edr_scheduler_registered",
			Help: "1 for each background worker whose goroutine actually started",
		},
		[]string{"scheduler"},
	)

	// SchedulerInterval はそのワーカーの周期（秒）です。
	//
	// **「まだ 1 回目が来ていない」と「二度と来ない」を分けるためのものです。**
	//
	// `EDRSchedulerRegisteredButNeverRan` は当初 `for: 6h` で、
	// registered=1 なのに runs_total が無い状態が 6 時間続くと鳴りました。
	// これは 6 時間より長い周期のワーカーを全部誤検知します ——
	// 実測 (2026-09-24, 検証EC2):
	//
	//	api の稼働        19.5h
	//	api_key_rotator   周期 24h  → 1 回目は未到来。なのに warning
	//	backup_scheduler  周期 24h  → 同上
	//
	// **配備のたびに、健全なワーカーが鳴ります。** かといって窓を最長周期
	// (7 日) より広げると、週に一度でも再配備がある環境では二度と鳴らず、
	// 「鳴らないので健全」に見える死んだルールになります。
	//
	// 窓を当てるのをやめ、**周期そのものを外に出します。** 判定は
	// 「稼働時間がそのワーカーの周期を超えたか」になり、定数の保守が
	// 要りません —— #1195 で踏んだ「ソースを走査して閾値を決めたら、
	// 変数で渡される 7 日周期を見落としていた」の再発経路を閉じます。
	SchedulerInterval = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "edr_scheduler_interval_seconds",
			Help: "tick interval in seconds for each registered background worker",
		},
		[]string{"scheduler"},
	)

	// SchedulerRunSeconds is how long each tick took.
	//
	// Included because a worker that has started overrunning its own interval
	// is the other way a scheduler stops doing its job, and it does not show up
	// in a run count.
	SchedulerRunSeconds = promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "edr_scheduler_run_duration_seconds",
			Help:    "Duration of each scheduler tick",
			Buckets: prometheus.ExponentialBuckets(0.01, 4, 8), // 10ms … ~11min
		},
		[]string{"scheduler"},
	)

	// FileBurstObservations counts every file event offered to the ransomware
	// mass-modification detector (T1486), labelled by the action it carried and by
	// what the detector did with it.
	//
	// This exists because a controlled experiment could not be explained: 200
	// destructive operations on 200 distinct paths, delivered within 5 seconds
	// (verified present in `events` and in the JetStream sequence), did not trip a
	// detector whose threshold is 60 distinct paths in 5 seconds. Nine hypotheses
	// were eliminated from the outside — msgID collision, publish loss, dedup
	// cooldown, path exclusion, action-matching, and more — without reaching an
	// answer, because nothing between the database and the detector is observable.
	//
	// platform answers the question these counters were added for, which is
	// per-OS and not per-agent: "does the Linux sensor ever emit a delete?" The
	// first live read could not answer it — the counter aggregated every agent, so
	// 31 deletes looked like Linux emitting deletes when all 31 came from the one
	// Windows host. agent_id would be the obvious label and is the wrong one: it is
	// unbounded, and worse, it is attacker-influenceable input. Platform is folded
	// to a fixed set for the same reason (see metrics.PlatformLabel).
	//
	// outcome:
	//   counted        — accepted into a bucket
	//   ignored_action — not a destructive action (create/access/attrib)
	//   ignored_path   — empty path, so the event cannot be counted as distinct
	//   ignored_churn  — OS/service-owned tree (systemChurnPrefixes)
	//   ignored_fresh  — the path (or the rename source) was created by this agent
	//                    moments ago: writing a NEW file, not destroying data
	//
	// A flat counter means the events never arrive; a rising "counted" with no
	// alert means they arrive and the window never fills. Those are different bugs
	// in different components, and they were indistinguishable until now.
	// See docs/死蔵経路の全数棚卸し_20260810.md §10 / §13.
	FileBurstObservations = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_fileburst_observations_total",
			Help: "File events offered to the T1486 burst detector, by action and outcome",
		},
		[]string{"platform", "action", "outcome"},
	)

	// FileBurstBucketPaths reports the distinct-path count of the bucket that was
	// just touched, so a scrape shows how close the window actually gets to the
	// firing threshold. scope is "host" when the telemetry carries no process
	// identity (every Linux/macOS file collector today) and "process" otherwise.
	FileBurstBucketPaths = promauto.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "edr_fileburst_bucket_paths",
			Help: "Distinct destructively-touched paths currently in the last-touched burst bucket",
		},
		[]string{"platform", "scope"},
	)

	// RemediationTriggers counts every alert offered to the auto-remediation engine
	// and what the engine decided, so "it never ran" can be told apart from "it ran
	// and matched nothing".
	//
	// remediation_logs has been empty for four months across 400k+ alerts, yet every
	// part of the path checks out: the engine is wired into AlertPipeline, four
	// builtin rules are loaded and enabled, the always-on rule fires on ANY alert at
	// severity >= 9, "critical" maps to 10 so that is reachable, and execution
	// persists through persistLog. No defect was found and it still produced nothing.
	//
	// ★The defect was in persistLog itself (found 2026-12-03, ledger P5-48): the
	// rule_id column was UUID with a foreign key to remediation_rules, while the
	// builtin rule IDs are strings such as "rem-001-critical-isolate" that have no
	// row there. Every INSERT failed with SQLSTATE 22P02 and was dropped with a
	// single Warn. Migration 575 made the column TEXT and removed the key.
	//
	// outcome:
	//   offered         — TriggerOnAlert was entered at all (the one fact nothing else records)
	//   excluded_host   — the agent is on the exclusion list
	//   no_rules        — the engine holds no rules
	//   no_match        — rules exist, none matched this alert
	//   cooldown        — matched but throttled
	//   executed        — actions ran
	//   observed        — matched a rule in observe mode (REMEDIATION_OBSERVE_RULES); nothing was sent
	//   isolation_elsewhere — a rule with isolation ran on a server-detect alert with its
	//                     isolation actions removed (the alert's producer decides isolation;
	//                     ledger P5-48). Counted instead of executed, after the cooldown check
	//
	// A flat "offered" means the engine is never reached — which would point at the
	// two-pipeline split, since TriggerOnAlert is called only from AlertPipeline
	// (server-api) and never from server-detect's Engine, where most severity-9
	// alerts come from. See docs/死蔵経路の全数棚卸し_20260810.md §16.
	RemediationTriggers = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_remediation_triggers_total",
			Help: "Alerts offered to the auto-remediation engine, by outcome",
		},
		[]string{"outcome"},
	)

	// AlertInsertFailures counts detection matches that were generated but FAILED
	// to persist to the alerts table — the silent-break class where a source
	// detects but produces zero alerts (e.g. a non-UUID rule_id into the uuid
	// column, SQLSTATE 22P02, which broke six sources in 2026-06). A non-zero rate
	// on any source label means that source's detections are being lost — alert on
	// it. Labelled by source so the broken source is identifiable at a glance.
	AlertInsertFailures = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_alert_insert_failures_total",
			Help: "Detection matches that failed to persist as alerts, by source",
		},
		[]string{"source"}, // heuristic/yara/ioc/memory/credential_access/sigma/…
	)

	// AlertPipelineMessages は api の AlertPipeline が受けたイベントを、JetStream へ
	// どう返したかで数える（internal/detection/alert_pipeline_ack.go）。
	//
	//	ack            処理できた
	//	nak            一時失敗（DB 障害・停止）。遅らせて再配信させた
	//	term           恒久失敗（JSON が読めない・22/23/42 系）。送り直させない
	//	exhausted      一時失敗のまま再配信の上限に達した。**この一致は失われた**
	//	settle_failed  Ack / Nak / Term が JetStream に届かなかった（AckWait 後に再配信）
	//	core_ok / core_dropped / core_lost
	//	               core NATS の退避経路。再配信が無いので core_lost は失われた分
	//
	// ★以前は処理の結果にかかわらず必ず Ack しており、DB 障害中のアラートは
	// 再配信されずに消えていた（2026-12-18 見直し A5）。exhausted と core_lost が
	// 0 より大きければ、作るはずだったアラートを失っている。
	AlertPipelineMessages = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_alert_pipeline_messages_total",
			Help: "AlertPipeline events by how they were settled with JetStream (ack/nak/term/exhausted/settle_failed/core_*)",
		},
		[]string{"outcome"},
	)

	// AlertsDeduped counts detection matches suppressed by the engine's time-window
	// dedup (same agent+title re-asserting within alertDedupWindow). A high rate on a
	// source label is expected for state-condition rules (e.g. exposed-RDP matching
	// every flow); it quantifies how much alert-flood the dedup is absorbing.
	AlertsDeduped = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_alerts_deduped_total",
			Help: "Detection matches suppressed as duplicates within the dedup window, by source",
		},
		[]string{"source"},
	)

	// DB connection pool
	DBPoolAcquired = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_db_pool_acquired_connections",
		Help: "Number of currently acquired (in-use) database connections",
	})

	DBPoolIdle = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "edr_db_pool_idle_connections",
		Help: "Number of idle database connections in the pool",
	})

	DBPoolWaitDuration = promauto.NewHistogram(prometheus.HistogramOpts{
		Name:    "edr_db_pool_wait_duration_seconds",
		Help:    "Time spent waiting to acquire a database connection from the pool",
		Buckets: []float64{0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1.0, 5.0},
	})

	IncidentsCreated = promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "edr_incidents_total",
			Help: "Total incidents created",
		},
		[]string{"severity"},
	)

	// AIExternalWithheld は「外部の AI API へ送る直前に、管理者の同意
	// （/admin/license の「AI 外部送信」）が無かったので送らなかった」回数。
	//
	// path は送ろうとした経路（investigation / ai_triage / detection_ai /
	// ai_assist / ai_chat）。値は固定の 5 つで、テナントや ID は入れない。
	//
	// **増えていること自体は異常ではない**（同意しない運用は正当）。読むのは
	// 「同意したはずなのに増え続ける」とき —— 同意が読めていない（DB を読めず
	// 送らない側に倒れている）か、別の配備の値を見ている。逆に API キーを
	// 置いた配備で 0 のまま AI の結果も出ないなら、経路そのものが動いていない。
	AIExternalWithheld = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "edr_ai_external_withheld_total",
		Help: "External AI API calls withheld because the administrator has not consented to AI external data transfer, by path",
	}, []string{"path"})
)

// Handler writes the /metrics response in Prometheus text exposition format
// using the legacy atomic counters. The promhttp.Handler() in router.go
// serves the full Prometheus registry including the vars above.
func Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		uptimeSeconds := time.Since(startTime).Seconds()

		fmt.Fprintf(w, "# HELP edr_uptime_seconds Seconds since the service started\n")
		fmt.Fprintf(w, "# TYPE edr_uptime_seconds gauge\n")
		fmt.Fprintf(w, "edr_uptime_seconds %.1f\n\n", uptimeSeconds)

		fmt.Fprintf(w, "# HELP edr_http_errors_total Total HTTP 4xx/5xx responses\n")
		fmt.Fprintf(w, "# TYPE edr_http_errors_total counter\n")
		fmt.Fprintf(w, "edr_http_errors_total %d\n\n", HTTPErrors.Load())

		fmt.Fprintf(w, "# HELP edr_alerts_created_total Total alerts created\n")
		fmt.Fprintf(w, "# TYPE edr_alerts_created_total counter\n")
		fmt.Fprintf(w, "edr_alerts_created_total %d\n\n", AlertsCreated.Load())

		fmt.Fprintf(w, "# HELP edr_events_ingested_total Total raw events received\n")
		fmt.Fprintf(w, "# TYPE edr_events_ingested_total counter\n")
		fmt.Fprintf(w, "edr_events_ingested_total %d\n\n", EventsIngested.Load())

		fmt.Fprintf(w, "# HELP edr_agents_online Current number of online agents\n")
		fmt.Fprintf(w, "# TYPE edr_agents_online gauge\n")
		fmt.Fprintf(w, "edr_agents_online %d\n\n", AgentsOnline.Load())

		fmt.Fprintf(w, "# HELP edr_rules_loaded Number of compiled detection rules\n")
		fmt.Fprintf(w, "# TYPE edr_rules_loaded gauge\n")
		fmt.Fprintf(w, "edr_rules_loaded %d\n\n", RulesLoaded.Load())

		fmt.Fprintf(w, "# HELP edr_notifications_sent_total Total notification dispatches\n")
		fmt.Fprintf(w, "# TYPE edr_notifications_sent_total counter\n")
		fmt.Fprintf(w, "edr_notifications_sent_total %d\n\n", NotifsSent.Load())

		fmt.Fprintf(w, "# HELP edr_notifications_errors_total Notification dispatch failures\n")
		fmt.Fprintf(w, "# TYPE edr_notifications_errors_total counter\n")
		fmt.Fprintf(w, "edr_notifications_errors_total %d\n\n", NotifsError.Load())

		_, _ = fmt.Fprintf(w, "# HELP edr_notifications_skipped_total Notifications not sent because the channel was open (circuit breaker)\n")
		_, _ = fmt.Fprintf(w, "# TYPE edr_notifications_skipped_total counter\n")
		_, _ = fmt.Fprintf(w, "edr_notifications_skipped_total %d\n\n", NotifsSkipped.Load())

		_, _ = fmt.Fprintf(w, "# HELP edr_notifications_folded_total Alerts not notified on their own because an earlier alert of the same dedup group was (sent later as one summary)\n")
		_, _ = fmt.Fprintf(w, "# TYPE edr_notifications_folded_total counter\n")
		_, _ = fmt.Fprintf(w, "edr_notifications_folded_total %d\n\n", NotifsFolded.Load())

		// Also serve the promauto/default-registry metrics (IOC matches, rule
		// evaluations, per-engine detections, etc.). Previously these were
		// registered but never exposed on this endpoint — only the API server's
		// promhttp mount showed them, so the detection/ingestion services hid them.
		if mfs, err := prometheus.DefaultGatherer.Gather(); err == nil {
			enc := expfmt.NewEncoder(w, expfmt.NewFormat(expfmt.TypeTextPlain))
			for _, mf := range mfs {
				_ = enc.Encode(mf)
			}
		}
	}
}

// BackgroundFailed records that a background component could not finish a pass,
// and logs why.
//
// 制御は変えません。呼び出し側はこれまで通り、そこで戻るなり空を返すなり
// します。変わるのは、それが外から見えるかどうかだけです。
//
// component は経路の名前です（"notify"、"es_shipper"、"event_forwarder" …）。
// ラベルなので、リクエストごとに変わる値を入れてはいけません。
func BackgroundFailed(component string, err error, msg string, args ...any) {
	slog.Error(msg, append(args, "component", component, "error", err)...)
	BackgroundFailures.WithLabelValues(component).Inc()
	BackgroundLastFailureTimestamp.WithLabelValues(component).Set(float64(time.Now().Unix()))
}

// AlertDropped records an alert that was decided on and could not be written.
//
// BackgroundFailed とは別に数えます。背景処理の失敗は「今回の分が遅れる」
// ことが多いのに対し、これは「出すと決めた警報が、出ないまま終わった」
// です。混ぜると、後者が前者の件数に埋もれます。
//
// 行き先は AlertInsertFailures です。同じ事実のための counter を新しく
// 作りかけて、既にあることに気づきました。二つあると、片方に警報を
// 貼った人は「見ている」と思ったまま、もう片方の source を見落とします。
// 検知エンジン側 (sigma/ioc/chain/…) と、こちら側 (mobile_mtd/anomaly/
// vuln_scan/…) は互いに素なので、1本にまとめて初めて全部が見えます。
func AlertDropped(source string, err error, title string) {
	slog.Error("出すと決めたアラートを記録できませんでした",
		"source", source, "title", title, "error", err)
	AlertInsertFailures.WithLabelValues(source).Inc()
}

// PlatformLabel folds an agent-reported platform string into the fixed set used
// as a metric label.
//
// The value arrives from the endpoint, so it is untrusted: using it verbatim
// lets anything that can register an agent mint unbounded label values and blow
// up the metrics cardinality. Anything unrecognised becomes "other" — a label
// whose growth is capped at one.
func PlatformLabel(platform string) string {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case "linux":
		return "linux"
	case "windows":
		return "windows"
	case "darwin", "macos":
		return "darwin"
	case "":
		return "unknown"
	default:
		return "other"
	}
}

// SeverityLabel は深刻度の数値を、**取りうる値が閉じた**ラベルへ畳む。
//
// Prometheus のクライアントは系列を手放さないので、ラベルの値域が開いていると
// そのままメモリを食い潰す経路になる（label_cardinality_scan_test.go 参照）。
// 深刻度は実運用では 1〜10 だが、DB の列には制約が無いので、
// 範囲外は "other" にまとめて値域を 11 個に閉じる。
func SeverityLabel(sev int) string {
	if sev < 1 || sev > 10 {
		return "other"
	}
	return severityLabels[sev]
}

// severityLabels は 1〜10 の固定文字列。毎回 strconv.Itoa すると
// 確保が増えるうえ、値域が閉じていることが読んで分からない。
var severityLabels = [11]string{
	"", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10",
}

// AlertsRecentWindow は AlertsCreatedRecent が数える窓。
//
// ポーラの間隔（60 秒）より長くしておく。短いと、2 回の計測の間に入った
// アラートがどちらの窓にも入らない瞬間ができる。
const AlertsRecentWindow = 5 * time.Minute

// SeverityWords は、画面とアラート規則が使う深刻度の語。
//
// **この順と綴りは frontend/lib/detection-rules.ts の levelFromSeverity に
// 合わせてある。** 片方だけ変えると、ダッシュボードの式が拾えなくなって
// パネルが空になる（空のグラフは「問題なし」と見分けがつかない）。
var SeverityWords = [...]string{"critical", "high", "medium", "low", "informational"}

// SeverityWord は深刻度の数値を、画面が使う語へ畳む。
// 境目は frontend/lib/detection-rules.ts:levelFromSeverity と同じ。
func SeverityWord(sev int) string {
	switch {
	case sev >= 9:
		return "critical"
	case sev >= 7:
		return "high"
	case sev >= 5:
		return "medium"
	case sev >= 3:
		return "low"
	default:
		return "informational"
	}
}

// IngestionMTLSEnabled は、取り込み口がクライアント証明書を要求しているか。
// 1 = mTLS、0 = 平文。
//
// **平文で動いていることが、どこにも出ていなかった**（実測 2026-10-19）。
// 以前は compose が `${INGESTION_TLS_ENABLED:-false}` を渡し、素のスタックは
// 平文で上がった。いまは新しい配備（.env.example）が mTLS で、平文になるのは
// false を明示したときと、`.env` に値の無い既存の配備（legacy-unset。切らない
// ための互換）だけ（台帳 P1-13）。どちらもここは 0。
// そのとき Enroll 以外のクライアント証明書の検査は丸ごと止まり、端末は
// 本文の x-agent-id で名乗る —— 9091 に届く者は誰でも、どの端末にもなれる。
//
// 外形は正常に見える（端末は繋がり、イベントは流れる）。**起動ログの
// 1 行だけが証拠**で、それは 1 回しか出ない。鳴らせる形にする。
//
// 起動時に必ず 0 か 1 を入れる。入れないと「平文」と「まだ起動していない」が
// 区別できない（系列が無い≠健全）。
var IngestionMTLSEnabled = promauto.NewGauge(prometheus.GaugeOpts{
	Name: "edr_ingestion_mtls_enabled",
	Help: "1 when the ingestion listener requires verified client certificates, 0 when it serves plaintext gRPC",
})

// IngestionEventInsertFailures は、取り込み口が受け取ったイベントのうち
// **DB に書けずに捨てた件数**。
//
// 取り込みは 1 チャンクを複数行の INSERT 1 文で書き、落ちたら 1 件ずつ書き直す
// （毒の 1 件だけを切り離すため。`ingestion.Server.insertEvents`）。数えるのは
// **書き直しでも落ちた 1 件ずつ**で、チャンクの失敗そのものは数えない
// —— そちらは書き直しで救えることがあり、救えた分は失っていない。
//
// **ここで数えた分は戻らない。** 形が悪くて落ちた分（送り直しても同じ答えに
// なる）だけを数える。DB に届かない失敗は、受領通知を求めた agent に対しては
// 数えずにストリームを閉じ、端末に送り直させる（B13）。古い agent は Send が
// 成功した時点でイベントを手放すので、その分はやはり戻らない。以前は `slog.Warn` の 1 行だけで、メトリクスも警報も
// 無かった（2026-12-11 の見直し）。DB が止まっている間・events の CHECK に
// 無い型が来た間、イベントは黙って消えていた。
var IngestionEventInsertFailures = promauto.NewCounter(prometheus.CounterOpts{
	Name: "edr_ingestion_event_insert_failures_total",
	Help: "Events received by ingestion that could not be written to the events table and were dropped",
})

// IngestionDuplicateBatches は、送り直された通（受領数が届く前にストリームが
// 切れた）のうち、**既に保存済みだったので保存せずに数えるだけにした通**の数（B13）。
//
// 0 が続くのが普通。増えるのは再接続・ingestion の再起動の直後だけ。ここが
// 増えずに events の重複が増えるなら、照合（メモリ・ingest_batch_ids）が
// 効いていない。
var IngestionDuplicateBatches = promauto.NewCounter(prometheus.CounterOpts{
	Name: "edr_ingestion_duplicate_batches_total",
	Help: "Resent event batches that ingestion had already stored and therefore acknowledged without storing again",
})

// IngestionResentBatchLookupFailures は、送り直された通を照合しようとして
// **DB（ingest_batch_ids）に聞けなかった回数**（B13）。聞けなかった通は
// 保存する（失うより重なる方を選ぶ）ので、増えた分だけ events が二重に入り得る。
var IngestionResentBatchLookupFailures = promauto.NewCounter(prometheus.CounterOpts{
	Name: "edr_ingestion_resent_batch_lookup_failures_total",
	Help: "Resent event batches that ingestion could not check against ingest_batch_ids and stored anyway (may duplicate events)",
})

// IngestionTenantLookupFailures は、取り込みが端末のテナントを agents 表から引いて
// **テナントを決められなかった回数**（B16）。引き直しは 5 分に 1 回なので、
// 1 回が 1 端末の 1 回の引き直しに当たる。
//
// reason は値がコードの定数だけ（ingestion.resolveTenant）:
//
//	db_unavailable  DB に聞けなかった（接続・時間切れ・08/53/57/58/40）。
//	                その通は書かずに断り、送り直す agent は送り直す
//	db_error        DB が別の理由で答えなかった（権限など）。同じく断る
//	no_agent_row    agents 行が無い。既定テナントへ書く
//	no_tenant       agents 行にテナントが無い。既定テナントへ書く
//
// 以前は前 2 つも「テナントが無い」として 5 分キャッシュし、その端末の
// イベントを黙って既定テナントへ書いていた（2026-12-18 の見直し B16）。
//
// ★**4 つの reason の系列は起動時に 0 で作っておく。** CounterVec のラベル付き
// 系列は最初の Inc() で初めて現れるので、そのままだと最初に取られる値が既に 1 で、
// `increase()` は 0→1 を見られない。警報 EDRIngestionAgentTenantUnknown は
// 「1 回でも増えたら鳴らす」なので、ingestion を起動して最初の 1 回（いちばん
// 知りたい 1 回）を取りこぼしていた（Codex の指摘、#2558）。
var IngestionTenantLookupFailures = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "edr_ingestion_tenant_lookup_failures_total",
	Help: "Times ingestion could not determine an agent's tenant, by reason (db_unavailable/db_error refuse the batch; no_agent_row/no_tenant write to the default tenant)",
}, []string{"reason"})

// 系列を 0 で作るのは GetMetricWithLabelValues で行う（値は書かない）。
// WithLabelValues で作ると、alert_rules_contract_test の書き手の検査が
// これを「書き手」と数え、ingestion の本物の書き手が消えても気づけなくなる。
func init() {
	for _, r := range IngestionTenantLookupFailureReasons {
		_, _ = IngestionTenantLookupFailures.GetMetricWithLabelValues(r)
	}
}

// IngestionTenantLookupFailureReasons は IngestionTenantLookupFailures の
// reason の全部。ここに無い値で数えると、その系列は 0 から始まらない。
var IngestionTenantLookupFailureReasons = []string{"db_unavailable", "db_error", "no_agent_row", "no_tenant"}

// IngestionCommandAcksUnmatched は、端末が返したコマンドの ACK のうち
// **記録の行（response_actions）を閉じられなかった件数**。
//
// reason は already_final（期限切れで畳まれた後に届いた）・no_record（その
// 端末の行が無い）・not_record_id（ID が uuid ですらない）・unknown（理由を
// 引けなかった）の 4 つ。値はコードの定数だけ（ingestion.applyCommandAcks）。
//
// 2026-12-18 の見直し A4 まで、中継が ID を `nats-<件名>` に置き換えていたので、
// **手で行ったプロセス終了・検疫・復元・ロールバックの ACK はどれも結び付かず**、
// 記録は必ず期限切れ、ロールバックは永久に未復元に見えていた。そのとき残って
// いたのは Info の 1 行（実際には uuid の型で落ちて Warn の 1 行）だけだった。
var IngestionCommandAcksUnmatched = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "edr_ingestion_command_acks_unmatched_total",
	Help: "Command acks from endpoints that could not close a response_actions row, by reason",
}, []string{"reason"})

// IngestionCommandQueue は、端末へのコマンドの送り箱（agent_command_queue、
// 見直し B11）で起きたことを数える。event はコードの定数だけ
// （internal/ingestion/command_queue.go の cmdQueue*）:
//
//	queued            中継が送り箱に書いた（この後で JetStream に Ack する）
//	duplicate         同じ ID の行が既にあった（JetStream の送り直し）
//	relay_retry       書けなかった。JetStream に Nak して送り直させる
//	relay_dropped     中継できない（種別の case が無い・payload が壊れている）
//	sent              stream.Send が成功した
//	resent            2 回目以降の借り出しで送れた（前の Send の失敗・台の落ち）
//	send_failed       stream.Send が失敗し、送り箱へ戻した（次の接続で送る）
//	mark_sent_failed  送れたが sent_at を書けなかった（借りの期限の後に二重に送り得る）
//	discarded         送る前に捨てた（変換できない・待っていないフォレンジック）
//	expired_unsent    期限までに送れず、捨てた
//	acked             端末の ACK で閉じた
//	ack_mark_failed   端末の ACK を送り箱に書けなかった
//	claim_failed      送り箱を読めなかった（ストリームは続け、次の tick で読み直す）
//	lease_lost        送る直前に借りが切れていた（別の者が送るので、ここでは送らない）
//
// ★消えた数は relay_dropped + expired_unsent、送り直した数は resent。
// それまではメモリのキューだけで、再起動や Send の失敗で消えても、どこにも
// 何も出なかった。
var IngestionCommandQueue = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "edr_ingestion_command_queue_total",
	Help: "Events of the endpoint command outbox (agent_command_queue), by event",
}, []string{"event"})

// ─── 旧経路（署名の無い YARA ルール配布）がまだ呼ばれているか ─────────
//
// `GET /api/v1/agents/:id/yara-rules` は署名も版も無く、全ルールを連結した
// 1 本の文字列を返していました。署名付きの配布（台帳 P4-21、
// docs/design/ルール配布設計.md）に移り、**2026-12-07 に畳みました**
// —— いまは中身を返さず 410 と移り先だけを返します。
//
// 畳む判断はこのカウンタでしました（30 日で 1 回、それも端末ではない
// 匿名の調査。手動スキャンを走らせても 0 のまま）。**畳んだ後も数えます。**
// 古い版の端末や手で作った呼び出しがまだ来ていれば、ここが伸びます。
// 呼ばれていないことはログを読んでも分からないので、カウンタで見ます。
//
// **agent_id はラベルにしません。** 端末数は運用者次第で、基数が無限に
// なります（label_cardinality_scan_test が見ています）。代わりに、この
// プロセスが見た**異なる端末の数**を別のゲージで出します。
var LegacyYARARuleFetches = promauto.NewCounter(prometheus.CounterOpts{
	Name: "edr_legacy_yara_rule_fetches_total",
	Help: "Calls to the retired unsigned GET /agents/:id/yara-rules (answered 410 since 2026-12-07)",
})

// LegacyYARARuleFetchAgents is how many distinct endpoints used the unsigned
// path since this process started.
//
// **再起動で 0 に戻ります。** 「いま何台が旧経路に残っているか」ではなく
// 「この起動中に何台が使ったか」です。畳む判断は、十分な時間 0 のままで
// あることで行いました（2026-12-07 に畳んだ後は、410 を受けた端末の数）。
var LegacyYARARuleFetchAgents = promauto.NewGauge(prometheus.GaugeOpts{
	Name: "edr_legacy_yara_rule_fetch_agents",
	Help: "Distinct endpoints that used the unsigned YARA rule path since this process started",
})

// LegacyIngestTokenLocation は、取り込み口の共有秘密が `Authorization: Bearer`
// 以外の場所で届いた回数（台帳 P1-31）。via は `url`（`?token=`。Wazuh・モバイル
// の 4 口）か `x-ingest-token`（汎用のログ取り込み口の独自ヘッダ）。
//
// ★2026-12-04 に旧い受け方を畳んだので、**いまは「断った」数**である。伸びたら、
// 送り手（Wazuh の ossec.conf など）が古い設定のまま取り込みが止まっている。
//
// どちらも逆プロキシのアクセスログに残る —— URL はクエリまで書かれ、Caddy が
// 既定で伏せるのは Authorization と Cookie だけなので独自のヘッダもそのまま書かれる。
// 送り手を `Authorization: Bearer` へ移し終えて、これが十分な時間伸びなくなったら、
// 旧い受け方を畳んでよい。
var LegacyIngestTokenLocation = promauto.NewCounterVec(prometheus.CounterOpts{
	Name: "edr_legacy_ingest_token_location_total",
	Help: "Ingest calls refused because the shared secret came outside the Authorization header (via=url|x-ingest-token)",
}, []string{"via"})

// ContainerHealthcheckLastRunAge・ContainerHealthcheckInterval は、コンテナの
// ヘルスチェックが「走っているか」を見るための対（updater が docker inspect で
// 1 分ごとに読む。internal/updater/container_health.go）。
//
// Docker のヘルスチェックは**走ること自体が黙って止まりうる**。止まっても状態は
// 最後の結果のまま残り、`docker ps` は healthy と出し続ける。実測 (2026-11-12、
// 検証 EC2): postgres の pg_isready が約 47 時間 1 回も走っておらず、何も鳴らな
// かった。age が interval の 3 倍を超え続けたら EDRContainerHealthcheckNotRunning。
var (
	ContainerHealthcheckLastRunAge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "edr_container_healthcheck_last_run_age_seconds",
		Help: "Seconds since the container's most recent healthcheck finished (or since start if none yet)",
	}, []string{"container"})
	ContainerHealthcheckInterval = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "edr_container_healthcheck_interval_seconds",
		Help: "Configured healthcheck interval of the container",
	}, []string{"container"})
)
