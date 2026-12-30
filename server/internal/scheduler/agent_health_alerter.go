package scheduler

// AgentHealthAlerter monitors agent health metrics and generates alerts
// when agents exceed configured thresholds.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nats-io/nats.go"

	"github.com/edr-platform/server/internal/alertstatus"
	"github.com/edr-platform/server/internal/store"
)

const (
	healthCheckInterval = 5 * time.Minute

	// cpuThreshold is the percentage above which a CPU alert is raised.
	cpuThreshold = 90.0
	// memThreshold is the percentage above which a memory alert is raised.
	memThreshold = 85.0
	// staleThreshold is how long an agent can be silent while still marked online
	// before being considered stale.
	staleThreshold = 10 * time.Minute
	// dedupWindow is the look-back window used to suppress duplicate alerts.
	dedupWindow = 1 * time.Hour
	// degradedSensorDedupWindow is longer because a blind sensor is a standing
	// condition, not a spike: it stays true until someone redeploys the agent.
	// Re-raising it hourly would teach operators to filter the alert away, which
	// is the outcome this alarm exists to prevent.
	degradedSensorDedupWindow = 24 * time.Hour

	// degradedSensorPersistFor は、劣化アラートを鳴らすまでに劣化が続いている
	// べき長さ。判定は 5 分ごとなので、6 回ぶん続いていることになる。
	degradedSensorPersistFor = 30 * time.Minute

	// degradedSensorTitleSuffix identifies the degraded-sensor alert without
	// depending on the hostname its title embeds. Used both to build the title and
	// to find the alert again when the sensor comes back.
	degradedSensorTitleSuffix = " センサー降格（検知能力低下）"
	// selfMemoryTitleSuffix は「エージェント自身がメモリ上限を超え続けている」の
	// 題の末尾（P5-45。自動クローズの照合に使う）。
	//
	// ★リソース圧迫（store.AgentHealthResourceTitleSuffix）とは別の題にする。
	// あちらは**端末の** CPU/メモリで、カナリアのゲートから除かれる。こちらは
	// **エージェントの版の**性質なので、ゲートに数えられる側に置く ——
	// 上限を超え続ける版が自動で全台へ出ないように。
	selfMemoryTitleSuffix = " 自身のメモリ上限超過（継続）"
	// metricsSilentTitleSuffix は「メトリクス未着」の題の末尾（自動クローズの照合に使う）。
	metricsSilentTitleSuffix = " メトリクス未着"
	// staleTitleSuffix は「ハートビートが止まった端末」の題の末尾。
	//
	// ★**この末尾は 2026-11-02 まで CPU/メモリと共用だった。** 題は dedup の
	// 同一性なので（healthIssue.title 参照）、CPU が張り付いている 1 時間は
	// 同じ端末の「止まった」が出せなかった。定数にして、
	// `TestHealthAlertTitleSuffixesAreDistinct` が重なりを見ている。
	staleTitleSuffix = " ヘルス警告"
)

// AgentHealthAlerter monitors online agents and creates alerts for health issues.
type AgentHealthAlerter struct {
	pool *pgxpool.Pool
	nc   *nats.Conn
}

// NewAgentHealthAlerter creates an AgentHealthAlerter.
func NewAgentHealthAlerter(pool *pgxpool.Pool, nc *nats.Conn) *AgentHealthAlerter {
	return &AgentHealthAlerter{pool: pool, nc: nc}
}

// Run starts the 5-minute health-check ticker. Designed to be called as a goroutine.
func (a *AgentHealthAlerter) Run(ctx context.Context) {
	ticker := time.NewTicker(healthCheckInterval)
	defer ticker.Stop()
	slog.Info("エージェントヘルスアラーター起動")
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			trackRun(ctx, "agent_health_alerter", a.checkHealth)
		}
	}
}

// healthIssue holds a detected health problem for one agent.
type healthIssue struct {
	agentID     string
	hostname    string
	description string
	// title is the alert title. It doubles as the dedup identity, so a CPU spike
	// and a blind sensor no longer suppress each other — they did while every
	// issue shared one title, which would have hidden the sensor alarm behind
	// routine load noise.
	//
	// ★**題を分けたのはセンサーとメトリクス未着だけで、CPU/メモリと
	// ハートビート未着は 2026-11-02 まで同じ題のままだった**（どちらも
	// 「エージェント <host> ヘルス警告」）。dedup は (agent_id, title) なので、
	// **CPU が張り付いている 1 時間は、同じ端末の「ハートビート未着」が出なかった**
	// —— 上のコメントが直したと書いている取り違えが、この組でだけ残っていた。
	// いまは CPU/メモリが store.AgentHealthResourceTitleSuffix を名乗るので、
	// 4 種類すべて別の題になっている。
	title string
	// dedupFor is how long an identical title stays suppressed for this agent.
	dedupFor time.Duration
}

// checkHealth queries for agent health problems and creates alerts where needed.
func (a *AgentHealthAlerter) checkHealth(ctx context.Context) {
	var issues []healthIssue

	// ── 1. High CPU / memory from settings JSONB ─────────────────────────
	// The agents table may carry a settings JSONB column that agents populate
	// with runtime metrics. We query it only when the column is present; the
	// query is wrapped in a DO block so it fails silently on missing column.
	cpuMemIssues := a.checkCPUMemory(ctx)
	issues = append(issues, cpuMemIssues...)

	// ── 2. Stale agents (online but last_seen older than staleThreshold) ──
	staleIssues := a.checkStaleAgents(ctx)
	issues = append(issues, staleIssues...)

	// ── 3. Sensors degraded to polling ───────────────────────────────────
	issues = append(issues, a.checkDegradedSensors(ctx)...)

	// ── 3b. Heartbeats arrive but metrics do not ─────────────────────────
	issues = append(issues, a.checkMetricsNotArriving(ctx)...)

	// ── 3c. The agent itself staying over its memory ceiling (P5-45) ─────
	issues = append(issues, a.checkSelfMemorySustained(ctx)...)

	// ── 4. Create alerts (with dedup) ─────────────────────────────────────
	for _, issue := range issues {
		a.maybeCreateAlert(ctx, issue)
	}

	// ── 5. Close sensor alerts whose condition has gone away ─────────────
	a.resolveRecoveredSensorAlerts(ctx)
	a.resolveRecoveredMetricsAlerts(ctx)
	a.resolveRecoveredSelfMemoryAlerts(ctx)
	a.resolveRecoveredResourceAlerts(ctx)
	a.resolveRecoveredStaleAlerts(ctx)
}

// resolveRecoveredResourceAlerts は、CPU/メモリが閾値を下回った端末の
// 「リソース警告」を自動で閉じる。
//
// **判定は「下回っている」を直接確かめる側に置く。** 「issues に出て
// こなくなった」で閉じると、**メトリクスが止まった端末まで「直った」に
// なる**（止まった端末は `checkCPUMemory` の `metrics_updated_at` の条件で
// 一覧から落ちるので、見分けがつかない）。なので新しいメトリクスが届いて
// いること自体を条件に入れる。
//
// 範囲は `resolveRecoveredMetricsAlerts` と同じく狭く: **この題の末尾だけ・
// 開いているものだけ・`auto_resolved`。**
func (a *AgentHealthAlerter) resolveRecoveredResourceAlerts(ctx context.Context) {
	a.resolveRecovered(ctx, store.AgentHealthResourceTitleSuffix,
		`EXISTS (SELECT 1 FROM agents ag
		  WHERE ag.id = a.agent_id
		    AND ag.metrics_updated_at IS NOT NULL
		    AND ag.metrics_updated_at > NOW() - make_interval(secs => $2)
		    AND COALESCE(ag.cpu_usage, 0) <= $3
		    AND NOT (COALESCE(ag.total_memory_mb, 0) > 0
		             AND COALESCE(ag.memory_usage_mb, 0) / ag.total_memory_mb * 100 > $4))`,
		metricsFreshFor.Seconds(), cpuThreshold, memThreshold)
}

// resolveRecoveredStaleAlerts は、ハートビートが戻った端末の
// 「ハートビート未着」を自動で閉じる。
func (a *AgentHealthAlerter) resolveRecoveredStaleAlerts(ctx context.Context) {
	a.resolveRecovered(ctx, staleTitleSuffix,
		`EXISTS (SELECT 1 FROM agents ag
		  WHERE ag.id = a.agent_id
		    AND ag.last_seen IS NOT NULL
		    AND ag.last_seen > NOW() - make_interval(secs => $2))`,
		staleThreshold.Seconds())
}

// resolveRecovered は、題名が suffix で終わる開いた警告のうち、
// `recoveredCond`（`EXISTS` の中身）を満たすものを閉じる。
//
// ★`recoveredCond` は**このファイル内のリテラルだけ**を渡すこと。外から
// 来た値を混ぜると gosec G202（文字列連結によるクエリ組み立て）そのもの。
// 可変の値は `args` で渡す（`$2` 以降）。
func (a *AgentHealthAlerter) resolveRecovered(ctx context.Context, suffix, recoveredCond string, args ...any) {
	params := append([]any{suffix}, args...)
	// 件数だけ取る（`RETURNING` を 1 行ずつ Scan すると、失敗を `continue` で
	// 片付ける箇所が増える）。
	tag, err := a.pool.Exec(ctx,
		`UPDATE alerts a SET status = 'auto_resolved', resolved_at = NOW()
		  WHERE a.status IN (`+alertstatus.ActiveSQL+`)
		    AND a.title LIKE '%' || $1
		    AND a.source = 'agent_health'
		    AND `+recoveredCond, params...)
	if err != nil {
		fail(ctx, err, "復旧した端末のヘルス警告を閉じられません。開いたまま残ります", "suffix", suffix)
		return
	}
	if n := tag.RowsAffected(); n > 0 {
		slog.Info("復旧を確認したのでヘルス警告を閉じました", "count", n, "suffix", suffix)
	}
}

// resolveRecoveredMetricsAlerts は、メトリクスがまた届くようになった端末の
// 「メトリクス未着」を自動で閉じる。
//
// センサー降格と同じく**続いている状態を主張する**警告なので、直ったあとに
// 開いたまま残ると「まだ届いていない」と嘘をつく（1.4.31 で Windows 2 台の
// メトリクスが戻った 2026-10-23 に、10/22 の 2 件が開いたまま残った）。
// 範囲はセンサー降格と同じく狭くする: この題の末尾だけ、open/investigating だけ、
// 'auto_resolved'（人が閉じたものと区別する）。
func (a *AgentHealthAlerter) resolveRecoveredMetricsAlerts(ctx context.Context) {
	rows, err := a.pool.Query(ctx,
		`UPDATE alerts a
		    SET status = 'auto_resolved', resolved_at = NOW()
		  WHERE a.status IN ('open', 'investigating')
		    AND a.title LIKE '%' || $1
		    AND EXISTS (
		          SELECT 1 FROM agents ag
		           WHERE ag.id = a.agent_id
		             AND ag.metrics_updated_at > NOW() - make_interval(secs => $2)
		        )
		RETURNING a.id::text, a.title`,
		metricsSilentTitleSuffix, metricsFreshFor.Seconds())
	if err != nil {
		fail(ctx, err, "メトリクス未着の復旧チェック失敗。直った端末の警告が開いたまま残ります")
		return
	}
	defer rows.Close()

	var closed int
	for rows.Next() {
		var id, title string
		if scanErr := rows.Scan(&id, &title); scanErr != nil {
			fail(ctx, scanErr, "自動クローズしたメトリクス未着の 1 件を読めませんでした（閉じてはいます）")
			continue
		}
		closed++
		slog.Info("メトリクスが戻ったのでアラートを自動クローズしました", "alert_id", id, "title", title)
	}
	if err := rows.Err(); err != nil {
		fail(ctx, err, "メトリクス未着の復旧の走査が途中で終わりました。閉じ切れていないアラートが残ります")
	}
}

// resolveRecoveredSensorAlerts closes degraded-sensor alerts for agents that are no
// longer degraded.
//
// Every other issue this alerter raises is transient and self-describing: a CPU
// spike stops being re-raised once load drops, and the stale alert is answered by
// the agent checking in. The sensor alert is different — it is a standing condition
// with a 24h dedup, so the alert it leaves behind is a claim about the present
// ("this endpoint is blind"), not a record of a moment. Redeploying the agent fixes
// the endpoint but nothing touched the alert, so the queue kept asserting a
// degradation that no longer existed. An alarm that stays lit after the fix is how
// operators learn to ignore it — the same failure mode the 24h dedup exists to
// avoid.
//
// Scope is deliberately narrow:
//   - only this alert's own title suffix, matched independently of the hostname
//     embedded in the title (a renamed host must still resolve);
//   - only open/investigating; an analyst who already marked it resolved or
//     false_positive keeps their verdict;
//   - status 'auto_resolved' rather than 'resolved', so the console can tell a
//     machine-closed alert from a human-closed one.
//
// Agents that went offline while degraded keep telemetry_mode = 'poll' / 'failed'
// and are therefore left alone: the condition was never observed to change.
// Windows agents could not clear 'failed' at all before 1.4.45 (they sent ""
// when healthy, which the server skips); they now send 'ok'.
func (a *AgentHealthAlerter) resolveRecoveredSensorAlerts(ctx context.Context) {
	// ★**作成と同じ判定（degradedFromDetail）で閉じる。** SQL で
	// telemetry_mode だけを見ると、旧版 Windows が ETW の失敗と旧版
	// memscan の失敗を同時に持っていて ETW だけ直ったとき、集約値は
	// failed のまま残り、**作成側は「劣化なし」と読むのに閉じる側は
	// 「まだ劣化」と読んで、アラートが開いたまま残る**（Codex の指摘）。
	rows, err := a.pool.Query(ctx,
		`SELECT a.id::text, a.title, COALESCE(ag.telemetry_mode, ''),
		        COALESCE(ag.telemetry_detail, '')
		   FROM alerts a
		   JOIN agents ag ON ag.id = a.agent_id
		  WHERE a.status IN ('open', 'investigating')
		    AND a.title LIKE '%' || $1`,
		degradedSensorTitleSuffix)
	if err != nil {
		// telemetry_mode missing (migration 357/365 not yet applied) — the alert
		// cannot have been raised either, so there is nothing to close.
		slog.Debug("センサー復旧チェックをスキップ", "error", err)
		return
	}
	type candidate struct{ id, title string }
	var recovered []candidate
	for rows.Next() {
		var c candidate
		var mode, detail string
		if scanErr := rows.Scan(&c.id, &c.title, &mode, &detail); scanErr != nil {
			continue
		}
		if _, still := degradedFromDetail(mode, detail); !still {
			recovered = append(recovered, c)
		}
	}
	readErr := rows.Err()
	rows.Close()
	if readErr != nil {
		fail(ctx, readErr, "センサー復旧の走査が途中で終わりました。閉じ切れていないアラートが残ります")
	}

	var closed int
	for _, c := range recovered {
		tag, uerr := a.pool.Exec(ctx,
			`UPDATE alerts SET status = 'auto_resolved', resolved_at = NOW()
			  WHERE id = $1::uuid AND status IN ('open', 'investigating')`, c.id)
		if uerr != nil {
			fail(ctx, uerr, "センサー復旧のアラートを閉じられませんでした。次の周期で再試行します")
			continue
		}
		if tag.RowsAffected() == 0 {
			continue // 走査と更新の間に担当者が処理した
		}
		closed++
		slog.Info("センサー復旧によりアラートを自動クローズしました", "alert_id", c.id, "title", c.title)
	}
	if closed > 0 {
		slog.Info("センサー降格アラートを自動クローズしました", "件数", closed)
	}
}

// metricsFreshFor は、CPU/メモリの判定に使うメトリクスの鮮度の上限。
//
// ★**古い値で鳴らさない。** 端末が online でもメトリクスが届いていないこと
// がある —— Windows の gRPC ハートビートが（メタデータの日本語で）毎回失敗し、
// メトリクスを運ばない REST に落ちていたあいだ、`cpu_usage` は 1 日前の
// 100% のまま残り、**このアラータが毎時ヘルス警告を出し続けた**
// （2026-10-21、Windows 2 台で各 23 件/日）。ハートビートは 30 秒ごとなので、
// 10 分あれば取りこぼしで外れることはない。
const metricsFreshFor = 10 * time.Minute

// checkCPUMemory queries online agents whose last heartbeat reported high CPU
// or memory usage. cpu_usage is a percentage; memory arrives as absolute MB and
// is converted to a percentage of total_memory_mb. Agents that have not yet
// reported metrics (metrics_updated_at IS NULL) are excluded.
//
// 題は `store.AgentHealthResourceTitleSuffix` を名乗る。**これは「箱が忙しい」で
// あって「エージェントが壊れた」ではない**ので、他の 3 種類と 2 つの意味で分ける:
//
//   - カナリアのゲート（`store.CountCanaryHealthAlerts`）はこれを数えない。
//     数えていたあいだ、ビルド用の箱をカナリアにした版はどれも soak 中に
//     1 件拾って止まっていた（1.4.36 が 15 時間、実測 2026-11-02）
//   - dedup の同一性が分かれる。同じ題だったあいだ、CPU が張り付いた 1 時間は
//     同じ端末の「ハートビート未着」が出せなかった（healthIssue.title 参照）
func (a *AgentHealthAlerter) checkCPUMemory(ctx context.Context) []healthIssue {
	rows, err := a.pool.Query(ctx,
		`SELECT id::text, hostname,
		        COALESCE(cpu_usage, 0) AS cpu,
		        CASE WHEN COALESCE(total_memory_mb, 0) > 0
		             THEN COALESCE(memory_usage_mb, 0) / total_memory_mb * 100
		             ELSE 0 END AS mem
		 FROM agents
		 WHERE status = 'online'
		   AND metrics_updated_at IS NOT NULL
		   AND metrics_updated_at > NOW() - make_interval(secs => $3)
		   AND (
		       COALESCE(cpu_usage, 0) > $1
		    OR (COALESCE(total_memory_mb, 0) > 0
		        AND COALESCE(memory_usage_mb, 0) / total_memory_mb * 100 > $2)
		   )
		 LIMIT 50`,
		cpuThreshold, memThreshold, metricsFreshFor.Seconds(),
	)
	if err != nil {
		// The column likely doesn't exist yet — degrade gracefully.
		fail(ctx, err, "CPU/メモリヘルスチェックをスキップ")
		return nil
	}
	defer rows.Close()

	var issues []healthIssue
	for rows.Next() {
		var id, hostname string
		var cpu, mem float64
		if scanErr := rows.Scan(&id, &hostname, &cpu, &mem); scanErr != nil {
			continue
		}
		var desc string
		if cpu > cpuThreshold && mem > memThreshold {
			desc = fmt.Sprintf("CPU使用率 %.1f%% (閾値: %.0f%%)、メモリ使用率 %.1f%% (閾値: %.0f%%) が高い状態です。",
				cpu, cpuThreshold, mem, memThreshold)
		} else if cpu > cpuThreshold {
			desc = fmt.Sprintf("CPU使用率 %.1f%% が閾値 %.0f%% を超えています。", cpu, cpuThreshold)
		} else {
			desc = fmt.Sprintf("メモリ使用率 %.1f%% が閾値 %.0f%% を超えています。", mem, memThreshold)
		}
		issues = append(issues, healthIssue{agentID: id, hostname: hostname, description: desc,
			title: "エージェント " + hostname + store.AgentHealthResourceTitleSuffix, dedupFor: dedupWindow})
	}
	if err := rows.Err(); err != nil {
		fail(ctx, err, "CPU/メモリの走査が途中で終わりました。見つかったぶんだけ通知します")
	}
	return issues
}

// checkStaleAgents returns agents that are still marked online but have not
// checked in within staleThreshold.
func (a *AgentHealthAlerter) checkStaleAgents(ctx context.Context) []healthIssue {
	rows, err := a.pool.Query(ctx,
		`SELECT id::text, hostname,
		        EXTRACT(EPOCH FROM (NOW() - last_seen))::int AS seconds_silent
		 FROM agents
		 WHERE status = 'online'
		   AND last_seen IS NOT NULL
		   AND last_seen < NOW() - $1::INTERVAL
		 LIMIT 50`,
		fmt.Sprintf("%.0f seconds", staleThreshold.Seconds()),
	)
	if err != nil {
		fail(ctx, err, "ステールエージェントチェック失敗")
		return nil
	}
	defer rows.Close()

	var issues []healthIssue
	for rows.Next() {
		var id, hostname string
		var secondsSilent int
		if scanErr := rows.Scan(&id, &hostname, &secondsSilent); scanErr != nil {
			continue
		}
		silent := time.Duration(secondsSilent) * time.Second
		desc := fmt.Sprintf(
			"エージェントは 'online' として登録されていますが、%s 以上ハートビートを送信していません（最終確認: %s 前）。",
			staleThreshold, silent.Round(time.Second),
		)
		issues = append(issues, healthIssue{agentID: id, hostname: hostname, description: desc,
			title: "エージェント " + hostname + staleTitleSuffix, dedupFor: dedupWindow})
	}
	if err := rows.Err(); err != nil {
		fail(ctx, err, "ステールエージェントの走査が途中で終わりました。見つかったぶんだけ通知します")
	}
	return issues
}

// metricsSilentAfter は「ハートビートは届くのにメトリクスが届かない」と見なす時間。
const metricsSilentAfter = 30 * time.Minute

// checkMetricsNotArriving は、ハートビートは届いているのにメトリクスの更新が
// 止まった端末を返す。
//
// ★**鮮度の条件（metricsFreshFor）だけを足すと、誤報が「無音」に変わる。**
// 古い 100% で鳴らなくなる代わりに、メトリクスが届かない端末は CPU が本当に
// 張り付いても鳴らない。実際に起きたのは、Windows の gRPC ハートビートが
// メタデータの日本語で毎回失敗し、メトリクスを運ばない REST に落ちていた形
// （2026-10-21）。**届いていないこと自体**を知らせる。
//
// 一度もメトリクスを送ったことのない端末（metrics_updated_at IS NULL）は対象外
// —— 測れない版・平台を毎日鳴らさないため。続いている状態なので 24 時間に 1 回。
func (a *AgentHealthAlerter) checkMetricsNotArriving(ctx context.Context) []healthIssue {
	rows, err := a.pool.Query(ctx,
		`SELECT id::text, hostname,
		        EXTRACT(EPOCH FROM (NOW() - metrics_updated_at))::int AS seconds_silent
		 FROM agents
		 WHERE status = 'online'
		   AND last_seen > NOW() - make_interval(secs => $1)
		   AND metrics_updated_at IS NOT NULL
		   AND metrics_updated_at < NOW() - make_interval(secs => $2)
		 LIMIT 50`,
		staleThreshold.Seconds(), metricsSilentAfter.Seconds(),
	)
	if err != nil {
		fail(ctx, err, "メトリクス未着チェック失敗")
		return nil
	}
	defer rows.Close()

	var issues []healthIssue
	for rows.Next() {
		var id, hostname string
		var secondsSilent int
		if scanErr := rows.Scan(&id, &hostname, &secondsSilent); scanErr != nil {
			fail(ctx, scanErr, "メトリクス未着の端末を 1 台読めませんでした。その端末は今回通知しません")
			continue
		}
		silent := time.Duration(secondsSilent) * time.Second
		desc := fmt.Sprintf(
			"ハートビートは届いていますが、CPU/メモリのメトリクスが %s 更新されていません。"+
				"gRPC のハートビートが失敗して REST に落ちている可能性があります（REST はメトリクスを運びません）。"+
				"この間、CPU/メモリの警告は出ません。",
			silent.Round(time.Minute))
		issues = append(issues, healthIssue{agentID: id, hostname: hostname, description: desc,
			title: "エージェント " + hostname + metricsSilentTitleSuffix, dedupFor: degradedSensorDedupWindow})
	}
	if err := rows.Err(); err != nil {
		fail(ctx, err, "メトリクス未着の走査が途中で終わりました。見つかったぶんだけ通知します")
	}
	return issues
}

// checkSelfMemorySustained returns online endpoints whose agent has stayed over
// its own memory ceiling (P5-45).
//
// ★これが無かったので、RHEL 機（ip-10-0-0-11）は 2026-11-21〜12-02 の
// 12 日間、上限 150MB を超え続け、10 秒ごとに GC を強制していたのに、
// サーバからは何も見えなかった。1.4.55 で端末のログには
// `mem_over_limit_sustained` が出るようになったが、ログは誰も読まない。
//
// 判定は端末の値をそのまま使う（30 tick ＝ 5 分を超えたら sustained）。
// 一瞬だけ超えて戻る形（ENDPOINT-01: 1 日 0〜3 回）では鳴らない。
// 対象の述語は store.SelfMemorySustainedSQL で、運用者が数える 1 本の
// 問い合わせ（`SELECT COUNT(*) FROM agents WHERE` ＋この述語）と同じものを見る。
func (a *AgentHealthAlerter) checkSelfMemorySustained(ctx context.Context) []healthIssue {
	rows, err := a.pool.Query(ctx,
		`SELECT id::text, hostname,
		        COALESCE(mem_limit_mb, 0), COALESCE(mem_over_limit_s, 0)
		   FROM agents
		  WHERE `+store.SelfMemorySustainedSQL)
	if err != nil {
		fail(ctx, err, "エージェント自身のメモリ上限超過のチェック失敗")
		return nil
	}
	defer rows.Close()

	var issues []healthIssue
	for rows.Next() {
		var id, hostname string
		var limitMB, overS int64
		if scanErr := rows.Scan(&id, &hostname, &limitMB, &overS); scanErr != nil {
			fail(ctx, scanErr, "メモリ上限超過の端末を 1 台読めませんでした。その端末は今回通知しません")
			continue
		}
		issues = append(issues, healthIssue{
			agentID: id, hostname: hostname,
			description: selfMemoryDescription(limitMB, time.Duration(overS)*time.Second),
			title:       "エージェント " + hostname + selfMemoryTitleSuffix,
			// 続いている状態なので、センサー降格と同じく 24 時間に 1 回。
			dedupFor: degradedSensorDedupWindow,
		})
	}
	if err := rows.Err(); err != nil {
		fail(ctx, err, "メモリ上限超過の走査が途中で終わりました。見つかったぶんだけ通知します")
	}
	return issues
}

// selfMemoryDescription is split out so the wording can be tested without a DB.
func selfMemoryDescription(limitMB int64, over time.Duration) string {
	return fmt.Sprintf(
		"エージェント自身のメモリが上限 %d MB を %s 超え続けています（P5-45）。"+
			"上限を超えている間、エージェントは 10 秒ごとに GC を強制します。"+
			"端末のログの資源の行（mem_over_limit_s・rss_anon_mb）で中身を確かめ、"+
			"上限が実態に合っていなければポリシーで上限を見直してください。",
		limitMB, over.Round(time.Minute))
}

// resolveRecoveredSelfMemoryAlerts closes the self-memory alert once the agent
// reports, freshly, that it is no longer staying over its ceiling.
//
// ★「報告が止まった」では閉じない。止まったのは直ったからとは限らない
// （古い版へ戻した、端末が止まった）。閉じるのは新しい報告が false と
// 言ったときだけ。
func (a *AgentHealthAlerter) resolveRecoveredSelfMemoryAlerts(ctx context.Context) {
	rows, err := a.pool.Query(ctx,
		`UPDATE alerts a
		    SET status = 'auto_resolved', resolved_at = NOW()
		  WHERE a.status IN ('open', 'investigating')
		    AND a.title LIKE '%' || $1
		    AND EXISTS (
		          SELECT 1 FROM agents ag
		           WHERE ag.id = a.agent_id
		             AND `+store.SelfMemoryRecoveredSQL+`
		        )
		RETURNING a.id::text, a.title`,
		selfMemoryTitleSuffix)
	if err != nil {
		fail(ctx, err, "メモリ上限超過の復旧チェック失敗。直った端末の警告が開いたまま残ります")
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id, title string
		if scanErr := rows.Scan(&id, &title); scanErr != nil {
			fail(ctx, scanErr, "自動クローズしたメモリ上限超過の 1 件を読めませんでした（閉じてはいます）")
			continue
		}
		slog.Info("メモリ上限の超過が収まったのでアラートを自動クローズしました", "alert_id", id, "title", title)
	}
	if err := rows.Err(); err != nil {
		fail(ctx, err, "メモリ上限超過の復旧の走査が途中で終わりました。閉じ切れていないアラートが残ります")
	}
}

// checkDegradedSensors returns agents whose collectors fell back from eBPF to
// userspace polling ('poll') or could not run / stopped receiving ('failed').
//
// This is the alarm that did not exist on 2026-08-03, when a Linux endpoint ran for
// days with the eBPF file and network monitors absent: port scans of closed ports
// (T1046) were structurally undetectable and ransomware detection had no process
// attribution, while the fleet view showed a healthy online agent. The data to
// notice it was being reported the whole time — nothing looked at it.
//
// Deliberately narrow, because a noisy alarm is an ignored alarm:
//   - only telemetry_mode 'poll' or 'failed', read per sensor from
//     telemetry_detail. NULL means "not reported", 'off' means disabled by
//     configuration, 'ok' means nothing degraded. ★'failed' was ignored until
//     2026-11-16 (P1-22 item 6), so no Windows ETW failure ever alerted; the
//     legacy memscan "failed" (protected processes, every Windows host) is
//     skipped by degradedFromDetail so it does not page the whole fleet.
//   - only agents currently online, so a decommissioned host does not nag.
//   - a 24h dedup rather than the 1h used for CPU spikes: a blind sensor is a
//     standing condition, not a transient, and re-paging hourly would train
//     operators to ignore it.
func (a *AgentHealthAlerter) checkDegradedSensors(ctx context.Context) []healthIssue {
	rows, err := a.pool.Query(ctx,
		`SELECT id::text, hostname, telemetry_mode, COALESCE(telemetry_detail, '')
		   FROM agents
		  WHERE status = 'online'
		    AND telemetry_mode IN ('poll', 'failed')
		    -- ★**続いている劣化だけ（migration 553）。** その瞬間の値で鳴らすと、
		    -- ok と failed を行き来する端末が判定の瞬間しだいで鳴る。
		    AND telemetry_degraded_since <= NOW() - make_interval(secs => $1)`,
		degradedSensorPersistFor.Seconds())
	if err != nil {
		// Column missing (migration 357/365 not yet applied) — degrade quietly.
		slog.Debug("センサー降格チェックをスキップ", "error", err)
		return nil
	}
	defer rows.Close()

	// ★**上限（LIMIT 50）は外した。** SQL で先に絞ると、旧版 Windows が枠を
	// 埋めて全部読み飛ばされ、本物の劣化が一度も調べられない（Codex の指摘）。
	// Go 側で 50 件に絞っても、毎回同じ 50 件が先頭に来て、それが 24 時間の
	// 重複抑止で黙った後も残りは永久に通知されない。対象は online で劣化を
	// 報告する端末だけで、同じ端末が鳴るのは 24 時間に 1 回。
	var issues []healthIssue
	for rows.Next() {
		var id, hostname, mode, detail string
		if scanErr := rows.Scan(&id, &hostname, &mode, &detail); scanErr != nil {
			continue
		}
		// 'failed' は旧版 memscan の保護プロセスで全 Windows 端末に立っていた
		// ので、センサーごとに読んで本物の劣化だけで鳴らす（agent_health_degraded.go）。
		sensors, alert := degradedFromDetail(mode, detail)
		if !alert {
			continue
		}
		desc := degradedDescription(sensors, detail)
		issues = append(issues, healthIssue{
			agentID: id, hostname: hostname, description: desc,
			title:    "エージェント " + hostname + degradedSensorTitleSuffix,
			dedupFor: degradedSensorDedupWindow,
		})
	}
	if err := rows.Err(); err != nil {
		fail(ctx, err, "センサー劣化の走査が途中で終わりました。見つかったぶんだけ通知します")
	}
	return issues
}

// refreshActiveAlert は、この端末・この題でまだ開いている警報があれば
// `updated_at` を進めて true を返す（＝新しい行は作らない）。
//
// **読めなかったときは true を返す。** false（＝「開いているものは無い」）に
// すると、確認できなかっただけで新しい行が立つ。P4-23 と同じ向きで、
// **読めない状態が続くほど行が増える**。周期実行なので、次の回で確かめ直せる。
func (a *AgentHealthAlerter) refreshActiveAlert(ctx context.Context, issue healthIssue) bool {
	var id string
	err := a.pool.QueryRow(ctx,
		`UPDATE alerts SET updated_at = NOW()
		  WHERE id = (
		        SELECT id FROM alerts
		         WHERE agent_id = $1::uuid
		           AND title = $2
		           AND status IN (`+alertstatus.ActiveSQL+`)
		         ORDER BY created_at DESC
		         LIMIT 1)
		RETURNING id::text`,
		issue.agentID, issue.title).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false
	}
	if err != nil {
		fail(ctx, err, "開いているヘルスアラートを確認できません。今回は作らず、次の周期で確かめ直します",
			"agent_id", issue.agentID, "title", issue.title)
		return true
	}
	slog.Debug("開いているヘルスアラートを更新しました（新しい行は作りません）",
		"alert_id", id, "agent_id", issue.agentID, "title", issue.title)
	return true
}

// maybeCreateAlert checks dedup and creates an alert if no similar alert
// was raised for this agent in the last dedupWindow.
//
// **まだ開いている同じ題の警報があれば、新しい行を作らず、それを触る。**
// 時間窓（`dedupFor`）だけで測ると、**窓を過ぎるたびに新しい行が立つ**ので、
// 直らない状態が続いた時間ぶん open が積み上がる。窓は 1 時間なので、
// 実測 (2026-11-19、検証 EC2) では 1 端末 1 題で **open 632 件**（約 28 日ぶん）
// だった。窓は「通知をどれだけ間引くか」で、「もう立っているか」は status。
func (a *AgentHealthAlerter) maybeCreateAlert(ctx context.Context, issue healthIssue) {
	if a.refreshActiveAlert(ctx, issue) {
		return
	}

	// Dedup: skip if a health-monitor alert already exists for this agent in the last hour.
	var existing int
	// 読めなかったときに 0 件（重複なし）と読むと、同じ通知をもう一度出す（P4-23）。
	// 記録して今回は見送る。周期実行なので次の回で確かめ直す。
	if err := a.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM alerts
		 WHERE agent_id = $1::uuid
		   AND title = $2
		   AND created_at > NOW() - $3::INTERVAL`,
		issue.agentID, issue.title,
		fmt.Sprintf("%.0f seconds", issue.dedupFor.Seconds()),
	).Scan(&existing); err != nil {
		fail(ctx, err, "ヘルスアラートの重複確認を読めません。今回は出さず、次の周期で確かめ直します", "agent_id", issue.agentID, "title", issue.title)
		return
	}

	if existing > 0 {
		slog.Debug("ヘルスアラートは重複のためスキップします", "agent_id", issue.agentID, "title", issue.title)
		return
	}

	title := issue.title

	var alertID string
	err := a.pool.QueryRow(ctx,
		`INSERT INTO alerts (rule_key, agent_id, title, description, severity, status, source, tenant_id)
		 VALUES ('detector:agent_health', $1::uuid, $2, $3, 5, 'open', 'agent_health', `+store.AlertTenantFromAgentSQL("$1::uuid")+`)
		 RETURNING id::text`,
		issue.agentID, title, issue.description,
	).Scan(&alertID)
	if err != nil {
		fail(ctx, err, "ヘルスアラートの作成に失敗しました", "agent_id", issue.agentID)
		return
	}

	slog.Info("エージェントヘルスアラートを作成しました",
		"alert_id", alertID,
		"agent_id", issue.agentID,
		"hostname", issue.hostname,
	)

	// Publish NATS notification so consumers can react immediately.
	if a.nc != nil {
		payload, _ := json.Marshal(map[string]string{
			"alert_id":    alertID,
			"agent_id":    issue.agentID,
			"hostname":    issue.hostname,
			"description": issue.description,
		})
		if pubErr := a.nc.Publish("alerts.new", payload); pubErr != nil {
			fail(ctx, pubErr, "alerts.new NATSパブリッシュに失敗しました")
		}
	}
}
