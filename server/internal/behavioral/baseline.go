package behavioral

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/metrics"
	"github.com/edr-platform/server/internal/store"
)

// ErrAgentNotFound は、その端末が agents に無いことを表します。
//
// **「端末が登録されていない」と「データベースが落ちている」は別の話です。**
// 以前はどちらも `数えられませんでした` で返り、
// `POST /admin/behavioral/baselines/:agent_id` は 500 と
// 「データベース操作に失敗しました」を返していました —— **端末 ID を打ち
// 間違えただけで、障害が起きたように見えます。**
var ErrAgentNotFound = errors.New("そのエージェントは登録されていません")

// kernelThreadPrefixes are well-known Linux kernel worker/daemon thread name
// prefixes. Their names carry dynamic suffixes — CPU id, worker id, workqueue
// name (kworker/u4:1, kworker/0:0-events, kworker/u4:0-ext4-rsv-, ...) — that
// change constantly, so each variant looks like a brand-new "process" to the
// per-agent baseline. Without this exclusion the baseline unknown-process
// detector emits a first-seen alert for every fresh suffix, flooding alerts
// with benign kernel activity (observed in prod: hundreds of thousands of
// "通常見られないプロセス: kworker/*" rows). These are kernel-managed and
// benign, so they are excluded from process-anomaly checks entirely.
var kernelThreadPrefixes = []string{
	"kworker/", "ksoftirqd/", "migration/", "rcu_", "kthreadd",
	"kswapd", "kcompactd", "ksmd", "khugepaged", "kintegrityd",
	"kblockd", "kdevtmpfs", "watchdog/", "irq/", "cpuhp/",
	"kauditd", "khungtaskd", "oom_reaper", "writeback", "kthrotld",
	"scsi_eh_", "scsi_tmf_", "jbd2/", "ext4-", "kdmflush",
	"nfsd", "lockd", "kverityd", "cryptd", "charger_manager",
}

// isLinuxKernelThread reports whether name is a Linux kernel worker/daemon
// thread. It tolerates the bracketed form (`[kworker/u4:1]`) used by ps-style
// listings before prefix matching against kernelThreadPrefixes.
func isLinuxKernelThread(name string) bool {
	name = strings.TrimSpace(name)
	name = strings.TrimPrefix(name, "[")
	name = strings.TrimSuffix(name, "]")
	if name == "" {
		return false
	}
	for _, p := range kernelThreadPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// suspiciousExecPrefixes are absolute-path directory prefixes that are classic
// malware staging / drop locations. A never-before-seen process is only worth a
// first-seen alert when it executes from one of these — a general-purpose Linux
// host legitimately spawns hundreds of distinct short-lived utilities (chmod, rm,
// bc, egrep, cron/motd scripts, sftp-server, …) that all live under the
// package-managed system directories (/usr, /bin, /sbin, /lib, /etc, /opt, …), so
// keying "unusual process" on first-seen NAME alone floods alerts with benign
// tooling (measured 2026-07-07: 771 distinct benign process names on 3 agents).
// A copy of any tool — even a renamed coreutil — dropped into one of these dirs
// is the real signal (observed here: /tmp/dropper, /tmp/xmrig, /tmp/…kworker
// masquerade). Non-system LOLBin *abuse* (e.g. `chmod +x /tmp/x`) is command-line
// shaped and stays the Sigma layer's job — this detector deliberately scopes to
// *location*, not name, so it never has to allowlist chmod/rm by name.
var suspiciousExecPrefixes = []string{
	"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "/run/user/",
	"/home/", "/root/", "/mnt/", "/media/",
}

// suspiciousExecPrefixesWindows mirrors suspiciousExecPrefixes for Windows drop
// locations. Matched case-insensitively against a normalized (backslash→slash,
// lowercased) path so `C:\Users\x\AppData\Local\Temp\evil.exe` is caught.
var suspiciousExecPrefixesWindows = []string{
	"/appdata/local/temp/", "/appdata/roaming/", "/windows/temp/",
	"/users/public/", "/downloads/", "/programdata/", "/$recycle.bin/",
	"\\temp\\", // bare \Temp\ fallback for paths without a drive/users prefix
}

// isSuspiciousExecPath reports whether imagePath is an absolute executable path
// that resolves to a known malware-staging directory (see suspiciousExecPrefixes).
// It returns false for anything it cannot confidently place there — empty paths,
// bare comm names ("chmod", "runc"), truncated telemetry ("/usr/bin8"), container
// runtime artifacts ("/moby/<hash>/bin/sh", "/proc/self/fd/6") — because on this
// platform image_path is frequently unresolved and defaulting to *suppress* is
// what keeps the benign long-tail (and the kernel-thread firehose) silent.
func isSuspiciousExecPath(imagePath string) bool {
	p := strings.TrimSpace(imagePath)
	if p == "" {
		return false
	}
	// Windows: normalize drive-letter / UNC / any backslash path to lowercase
	// forward-slash before prefix matching.
	if (len(p) >= 2 && p[1] == ':') || strings.Contains(p, `\`) {
		w := strings.ToLower(strings.ReplaceAll(p, `\`, `/`))
		for _, pref := range suspiciousExecPrefixesWindows {
			needle := strings.ToLower(strings.ReplaceAll(pref, `\`, `/`))
			if strings.Contains(w, needle) {
				return true
			}
		}
		return false
	}
	// Linux/Unix: only consider genuinely absolute paths; a bare name or a
	// relative fragment tells us nothing about the execution location.
	if !strings.HasPrefix(p, "/") {
		return false
	}
	for _, pref := range suspiciousExecPrefixes {
		if strings.HasPrefix(p, pref) {
			return true
		}
	}
	return false
}

// ActivityCategory represents a type of activity being baselined
type ActivityCategory string

const (
	CategoryProcess ActivityCategory = "process"
	CategoryNetwork ActivityCategory = "network"
	CategoryFile    ActivityCategory = "file"
	CategoryAuth    ActivityCategory = "auth"
	CategoryDNS     ActivityCategory = "dns"
)

// BaselineMetric holds statistical metrics for an activity
type BaselineMetric struct {
	Mean   float64 `json:"mean"`
	StdDev float64 `json:"std_dev"`
	Min    float64 `json:"min"`
	Max    float64 `json:"max"`
	Count  int     `json:"count"`
}

// AgentBaseline stores the behavioral baseline for an agent
type AgentBaseline struct {
	AgentID   string                               `json:"agent_id"`
	Hostname  string                               `json:"hostname"`
	UpdatedAt time.Time                            `json:"updated_at"`
	Metrics   map[ActivityCategory]*BaselineMetric `json:"metrics"`
	// Typical processes: process_name -> freq (events/hour)
	TypicalProcesses map[string]float64 `json:"typical_processes"`
	// Typical domains: domain -> freq
	TypicalDomains map[string]float64 `json:"typical_domains"`
	// Typical ports: port -> freq
	TypicalPorts map[int]float64 `json:"typical_ports"`
	// Confidence は学習がどれだけ進んだかの 0-100。BaselineConfidence 参照。
	Confidence int `json:"confidence"`
	// LookbackDays はこのベースラインを作った学習期間。設定を変えたのに
	// 古い期間のベースラインが残っていないか、あとから確かめられるように
	// 残しています。
	LookbackDays int `json:"lookback_days"`
	// Seeded は、起動時に api が保存したベースラインから種をまいただけで、
	// まだこのプロセスで作り直していないこと（seed.go）。
	Seeded bool `json:"seeded,omitempty"`
}

// AnomalyEvent represents a behavioral anomaly
type AnomalyEvent struct {
	ID        string           `json:"id"`
	AgentID   string           `json:"agent_id"`
	Category  ActivityCategory `json:"category"`
	EventType string           `json:"event_type"`
	Score     float64          `json:"anomaly_score"` // 0.0-1.0 (1.0 = most anomalous)
	Detail    string           `json:"detail"`
	Timestamp time.Time        `json:"timestamp"`
	Severity  int              `json:"severity"` // 0-100
	// AlertSeverity は alerts.severity の 1-10 スケール。Severity(0-100) とは
	// 別物で、混ぜると 65 が severity として保存されます。
	AlertSeverity int `json:"alert_severity"`
}

// Engine maintains behavioral baselines and detects anomalies
type Engine struct {
	mu        sync.RWMutex
	baselines map[string]*AgentBaseline // agentID -> baseline
	anomalies []AnomalyEvent
	pool      *pgxpool.Pool
	cfg       store.BaselineConfig
	// recountQuietUntil は、信頼度を数え直しても上がらなかった端末の、次に
	// 数え直してよい時刻（seed.go の recountQuietFor）。
	recountQuietUntil map[string]time.Time
}

// NewEngine creates a new behavioral Engine
func NewEngine(pool *pgxpool.Pool) *Engine {
	return &Engine{
		baselines:         make(map[string]*AgentBaseline),
		pool:              pool,
		cfg:               DefaultConfig(),
		recountQuietUntil: make(map[string]time.Time),
	}
}

// DefaultConfig は設定を読めなかったときに使う既定値。画面の初期表示
// （store.BehavioralBaselineStore.GetConfig）と同じ値にしてあります。
func DefaultConfig() store.BaselineConfig {
	return store.BaselineConfig{
		LearningPeriodDays:   30,
		ConfidenceThreshold:  0.85,
		AutoAlertOnDeviation: true,
		DeviationSensitivity: "medium",
	}
}

// SetConfig は画面で保存された設定を検知側に渡します。
//
// **この経路が無かったので、画面の 4 つの設定はどれも検知に届いていません
// でした。**「逸脱時自動アラート」を切っても鳴り続け、感度を「最高」にしても
// 何も変わらず、信頼度のしきい値は誰も読んでいませんでした。学習期間だけは
// 画面用のベースライン再構築に効きますが、検知側は 14 日固定でした。
func (e *Engine) SetConfig(cfg store.BaselineConfig) {
	e.mu.Lock()
	e.cfg = cfg
	e.mu.Unlock()
}

// SeverityForCurrentSensitivity は、いま設定されている逸脱感度に対応する
// アラート severity(1-10) を返します。detection 側の検査が、同じ表を写して
// 二重管理にせずに済むように公開しています。
func (e *Engine) SeverityForCurrentSensitivity() int {
	return deviationSeverity(e.Config().DeviationSensitivity)
}

// Config は現在の設定を返します。
func (e *Engine) Config() store.BaselineConfig {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.cfg
}

// deviationSeverity は画面の「逸脱感度」をアラートの severity(1-10) に写します。
//
// **上限は 8 です。** severity が AUTO_ISOLATE_MIN_SEVERITY(既定 9) に届くと、
// 未知プロセス 1 件で端末が自動隔離されます。ベースライン逸脱は「この端末では
// 初めて見た」という弱い信号で、単独で隔離帯に達してはいけません
// (detection の anomalyMaxSeverity と同じ考え方)。
func deviationSeverity(sensitivity string) int {
	switch sensitivity {
	case "low":
		return 2
	case "high":
		return 6
	case "critical":
		return 8
	default: // medium
		return 4
	}
}

// BuildBaseline constructs a behavioral baseline for an agent from historical events
func (e *Engine) BuildBaseline(ctx context.Context, agentID string, lookbackDays int) (*AgentBaseline, error) {
	if lookbackDays <= 0 {
		// 以前はここが 14 日固定でした。画面で学習期間を 7 日や 90 日に
		// 変えても、**検知側は 14 日のベースラインを作り続けます**。
		lookbackDays = e.Config().LearningPeriodDays
	}
	if lookbackDays <= 0 {
		lookbackDays = DefaultConfig().LearningPeriodDays
	}
	since := time.Now().AddDate(0, 0, -lookbackDays)

	baseline := &AgentBaseline{
		AgentID:          agentID,
		UpdatedAt:        time.Now(),
		LookbackDays:     lookbackDays,
		Metrics:          make(map[ActivityCategory]*BaselineMetric),
		TypicalProcesses: make(map[string]float64),
		TypicalDomains:   make(map[string]float64),
		TypicalPorts:     make(map[int]float64),
	}

	// 段ごとの所要時間。構築が終わるまで未知プロセスの検知は止まるので、
	// どこに時間を使っているかを端末ごとに 1 行残す（2026-11-05: クエリを
	// 単体で測ると 1 台 約 1.4 秒なのに、起動時の構築は 4 台で 8 分 37 秒だった）。
	stepStart := time.Now()
	var steps []any
	step := func(name string) {
		// キーは "<段>_elapsed"。信頼度そのもの（confidence）と同じ名前にしない。
		steps = append(steps, name+"_elapsed", time.Since(stepStart).Round(time.Millisecond).String())
		stepStart = time.Now()
	}

	// Get hostname
	if err := e.pool.QueryRow(ctx,
		`SELECT COALESCE(hostname, $1) FROM agents WHERE id::text = $1`, agentID,
	).Scan(&baseline.Hostname); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("%w: %s", ErrAgentNotFound, agentID)
		}
		return nil, fmt.Errorf("ホスト名を読めませんでした: %w", err)
	}

	// 種別ごと・1 時間ごとの件数。**events を数え直さず events_hourly を読む。**
	// 中身は同じ（time_bucket 1 時間 × agent_id × event_type の COUNT）。events を
	// 数えると 1 台 59 秒かかり、構築全体（起動時に 1 回、以後 6 時間ごと）が
	// 終わるまで未知プロセスの検知は止まる（2026-11-05 の検証 EC2、
	// WIN-ENDPOINT-01 の 30 日分: 59.0 秒 → 0.2 秒）。
	// 入らないものが 2 つある: 実体化されていない直近 1 時間と、**連続集計の
	// 更新範囲（直近 3 日）より古い日付で後から届いたイベント**（3 日以上
	// オフラインだった端末のバッファ）。ここは種別ごとの平均と分散なので、
	// 欠けても少しずれるだけ。検知を止めるかどうかを決める信頼度は、下の
	// baselineConfidence が足りないときに events で数え直す。
	step("hostname")
	rows, err := e.pool.Query(ctx, `
        SELECT event_type, event_count, bucket
        FROM events_hourly
        WHERE agent_id = $1::uuid AND bucket >= $2
    `, agentID, since)
	if err != nil {
		return nil, fmt.Errorf("query events: %w", err)
	}
	defer rows.Close()

	categoryHourly := map[ActivityCategory][]float64{}
	for rows.Next() {
		var evtType string
		var cnt int64
		var _ time.Time // hour (unused directly)
		if err := rows.Scan(&evtType, &cnt, new(time.Time)); err != nil {
			continue
		}
		cat := eventTypeToCategory(evtType)
		categoryHourly[cat] = append(categoryHourly[cat], float64(cnt))
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for cat, samples := range categoryHourly {
		baseline.Metrics[cat] = computeMetric(samples)
	}

	// 典型的プロセス。**画面に出るベースラインと同じ数え方**を使います
	// (topProcesses)。以前はここと enrich.go が別々に数えており、
	// カーネルスレッド除外の有無で中身がずれていました。
	step("hourly")
	counts, err := topProcesses(ctx, e.pool, agentID, since)
	if err != nil {
		return nil, fmt.Errorf("典型的なプロセスを取得できませんでした: %w", err)
	}
	baseline.TypicalProcesses = processRates(counts, lookbackDays)

	// Build typical DNS domains
	step("processes")
	dnsRows, err := e.pool.Query(ctx, `
        SELECT raw_data->>'query' as domain, COUNT(*) as cnt
        FROM events
        WHERE agent_id = $1::uuid AND event_type = 'dns' AND time >= $2
          AND raw_data->>'query' IS NOT NULL
        GROUP BY raw_data->>'query'
        ORDER BY cnt DESC
        LIMIT 100
    `, agentID, since)
	if err == nil {
		defer dnsRows.Close()
		totalHours := float64(lookbackDays * 24)
		for dnsRows.Next() {
			var domain string
			var cnt int
			if err := dnsRows.Scan(&domain, &cnt); err == nil && domain != "" {
				baseline.TypicalDomains[domain] = float64(cnt) / totalHours
			}
		}
		if err := dnsRows.Err(); err != nil {
			return nil, err
		}
	}

	// 学習がどれだけ進んだかを、量と広さの両方で測ります。
	// CheckProcessAnomaly はこの値を信頼度しきい値と突き合わせます。
	step("dns")
	conf, recounted, err := e.baselineConfidence(ctx, agentID, since, lookbackDays)
	if err != nil {
		// 信頼度が分からないまま「学習十分」として扱うと、しきい値を
		// すり抜けて 1 日ぶんのベースラインで逸脱を判定します。
		return nil, err
	}
	baseline.Confidence = conf
	step("confidence")
	slog.Info("行動ベースラインを構築しました", append([]any{
		"agent_id", agentID, "confidence", conf, "recounted_from_events", recounted}, steps...)...)

	e.mu.Lock()
	e.baselines[agentID] = baseline
	n := len(e.baselines)
	e.mu.Unlock()
	metrics.BehavioralBaselineAgents.Set(float64(n))

	return baseline, nil
}

// baselineConfidence は学習の進み具合（件数と日数）を出す。
//
// まず events_hourly で数える（1 台 0.3 秒。events を数えると 7.0 + 8.8 秒）。
// それで信頼度のしきい値に届けば終わり。**届かないときだけ events で数え直し、
// 大きい方を採る。** events_hourly は直近 3 日しか更新し直さないので、3 日以上
// オフラインだった端末が後から送ったイベントは入らない。そのせいで信頼度が
// しきい値を割ると、CheckProcessAnomaly はその端末で判定しなくなる。数え直しは
// 学習が足りない端末だけなので、構築全体はほぼ速いまま。
func (e *Engine) baselineConfidence(ctx context.Context, agentID string, since time.Time, lookbackDays int) (conf int, recounted bool, err error) {
	var dataPoints int64
	var activeDays int
	if err := e.pool.QueryRow(ctx, `
		SELECT COALESCE(SUM(event_count), 0)::bigint,
		       COUNT(DISTINCT date_trunc('day', bucket))
		FROM events_hourly
		WHERE agent_id = $1::uuid AND bucket >= $2
	`, agentID, since).Scan(&dataPoints, &activeDays); err != nil {
		return 0, false, fmt.Errorf("イベント数と日数 を取得できませんでした: %w", err)
	}
	fast := BaselineConfidence(dataPoints, activeDays, lookbackDays)
	threshold := int(e.Config().ConfidenceThreshold * 100)
	if fast < threshold && !e.shouldRecount(agentID, time.Now()) {
		// 前回数え直しても上がらなかった端末（seed.go の recountQuietFor）。
		return fast, false, nil
	}
	conf, err = confidenceWithFallback(fast, threshold, func() (int, error) {
		recounted = true
		var rawPoints int64
		if err := e.pool.QueryRow(ctx, `
			SELECT COUNT(*) FROM events WHERE agent_id = $1::uuid AND time >= $2
		`, agentID, since).Scan(&rawPoints); err != nil {
			return 0, fmt.Errorf("イベント数 を取得できませんでした: %w", err)
		}
		rawDays, err := countActiveDays(ctx, e.pool, agentID, since)
		if err != nil {
			return 0, fmt.Errorf("イベントのあった日数 を取得できませんでした: %w", err)
		}
		return BaselineConfidence(rawPoints, rawDays, lookbackDays), nil
	})
	if err == nil && recounted {
		e.recordRecount(agentID, conf > fast, time.Now())
	}
	return conf, recounted, err
}

// confidenceWithFallback は、速い数え方の信頼度がしきい値に届かないときだけ
// raw（events で数え直す）を呼び、大きい方を返す。
func confidenceWithFallback(fast, thresholdPct int, raw func() (int, error)) (int, error) {
	if fast >= thresholdPct {
		return fast, nil
	}
	r, err := raw()
	if err != nil {
		return 0, err
	}
	if r > fast {
		return r, nil
	}
	return fast, nil
}

// DetectAnomaly compares current activity against the baseline
func (e *Engine) DetectAnomaly(agentID, eventType string, currentHourlyCount float64, details map[string]interface{}) *AnomalyEvent {
	e.mu.RLock()
	baseline, ok := e.baselines[agentID]
	e.mu.RUnlock()
	if !ok {
		return nil
	}

	cat := eventTypeToCategory(eventType)
	metric, ok := baseline.Metrics[cat]
	if !ok || metric.Count < 10 {
		return nil // Not enough baseline data
	}

	// Z-score based anomaly detection
	zscore := 0.0
	if metric.StdDev > 0 {
		zscore = (currentHourlyCount - metric.Mean) / metric.StdDev
	}

	// Only flag positive anomalies (more than normal)
	if zscore < 3.0 {
		return nil
	}

	// Normalize to 0-1 score
	anomalyScore := math.Min(1.0, (zscore-3.0)/7.0)
	severity := int(anomalyScore*80) + 20

	detail := fmt.Sprintf("%s活動が通常の%.1f倍 (現在: %.0f/h, 平均: %.1f/h, σ=%.1f)",
		cat, currentHourlyCount/metric.Mean, currentHourlyCount, metric.Mean, metric.StdDev)

	id := fmt.Sprintf("ba-%s-%d", agentID[:min8(len(agentID))], time.Now().UnixNano())
	anomaly := &AnomalyEvent{
		ID:        id,
		AgentID:   agentID,
		Category:  cat,
		EventType: eventType,
		Score:     anomalyScore,
		Detail:    detail,
		Timestamp: time.Now(),
		Severity:  severity,
	}

	e.mu.Lock()
	e.anomalies = append(e.anomalies, *anomaly)
	if len(e.anomalies) > 1000 {
		e.anomalies = e.anomalies[100:]
	}
	e.mu.Unlock()

	return anomaly
}

// CheckProcessAnomaly checks if a process is unusual for an agent. processName is
// the observed process name (Linux comm — note the kernel truncates it to 15
// bytes, e.g. "landscape-sysin", "92-unattended-u", so it is NOT a reliable
// identity on its own); imagePath is the resolved executable path from the same
// event and is what actually drives the decision.
//
// It fires only when a never-before-seen process executes from a suspicious
// staging directory (isSuspiciousExecPath). First-seen by name alone is not a
// usable signal on a general-purpose host: legitimate short-lived userland tools
// (chmod/rm/bc/egrep/cron & motd scripts/sftp-server/…) form an unbounded long
// tail under the package-managed system dirs, and the top-50 TypicalProcesses
// baseline can never enumerate them. Scoping to *where* the binary runs from —
// rather than allowlisting benign names, which we cannot do without blinding
// ourselves to LOLBin abuse — kills that tail while still catching dropped/staged
// payloads (a copy of chmod in /tmp, a kworker-named binary under /tmp, …).
func (e *Engine) CheckProcessAnomaly(agentID, processName, imagePath string) *AnomalyEvent {
	e.mu.RLock()
	baseline, ok := e.baselines[agentID]
	cfg := e.cfg
	e.mu.RUnlock()
	if !ok {
		// 判定していない。黙って nil を返すと「未知のプロセスは無かった」と
		// 区別がつかないので数える（metrics.BehavioralChecksWithoutBaseline）。
		metrics.BehavioralChecksWithoutBaseline.Inc()
		return nil
	}

	// 画面の「逸脱時自動アラート」。**切っても鳴り続けていました。**
	if !cfg.AutoAlertOnDeviation {
		return nil
	}

	// 画面の「信頼度閾値」。**誰も読んでいませんでした。** 学習が進んでいない
	// 端末で「見たことがない」と言っても、見ていないだけです。
	if baseline.Confidence < int(cfg.ConfidenceThreshold*100) {
		return nil
	}

	if _, known := baseline.TypicalProcesses[processName]; known {
		return nil
	}
	// Linux kernel threads (kworker/*, ksoftirqd/*, rcu_*, ...) carry dynamic
	// suffixes that never stabilize in the baseline, so every fresh suffix would
	// otherwise be flagged first-seen. They are kernel-managed and benign.
	if isLinuxKernelThread(processName) {
		return nil
	}
	if len(baseline.TypicalProcesses) < 5 {
		return nil // Not enough baseline
	}
	// Location gate: a first-seen process is only anomalous when it runs from a
	// classic drop/staging directory. Everything executing from a system path
	// (or whose path we can't resolve) is treated as benign tooling. This is the
	// core FP suppression — without it a multi-purpose Linux host floods alerts
	// with benign coreutils/cron/motd tooling (measured: 771 distinct names).
	if !isSuspiciousExecPath(imagePath) {
		return nil
	}

	// Prefer the resolved image path in the detail — the *location* is the signal,
	// and the raw comm is truncated to 15 bytes so the path is more informative.
	shown := processName
	if imagePath != "" {
		shown = imagePath
	}
	id := fmt.Sprintf("ba-proc-%s-%d", agentID[:min8(len(agentID))], time.Now().UnixNano())
	return &AnomalyEvent{
		ID:        id,
		AgentID:   agentID,
		Category:  CategoryProcess,
		EventType: "process",
		Score:     0.7,
		Detail: fmt.Sprintf("未知のプロセスが不審な場所から実行: %s (ベースライン未登録・実行元=%s・信頼度=%d%%)",
			processName, shown, baseline.Confidence),
		Timestamp: time.Now(),
		Severity:  65,
		// 画面の「逸脱感度」。**アラートの severity は 4 固定で、感度を
		// 変えても何も起きていませんでした。**
		AlertSeverity: deviationSeverity(cfg.DeviationSensitivity),
	}
}

// GetBaseline returns the baseline for an agent
func (e *Engine) GetBaseline(agentID string) (*AgentBaseline, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	b, ok := e.baselines[agentID]
	return b, ok
}

// GetAllBaselines returns all baselines
func (e *Engine) GetAllBaselines() []*AgentBaseline {
	e.mu.RLock()
	defer e.mu.RUnlock()
	result := make([]*AgentBaseline, 0, len(e.baselines))
	for _, b := range e.baselines {
		result = append(result, b)
	}
	return result
}

// GetRecentAnomalies returns recent anomaly events
func (e *Engine) GetRecentAnomalies(limit int) []AnomalyEvent {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if limit <= 0 || limit > len(e.anomalies) {
		limit = len(e.anomalies)
	}
	start := len(e.anomalies) - limit
	if start < 0 {
		start = 0
	}
	result := make([]AnomalyEvent, len(e.anomalies)-start)
	copy(result, e.anomalies[start:])
	return result
}

func eventTypeToCategory(evtType string) ActivityCategory {
	switch evtType {
	case "process":
		return CategoryProcess
	case "network":
		return CategoryNetwork
	case "file":
		return CategoryFile
	case "auth":
		return CategoryAuth
	case "dns":
		return CategoryDNS
	default:
		return CategoryProcess
	}
}

func computeMetric(samples []float64) *BaselineMetric {
	if len(samples) == 0 {
		return &BaselineMetric{}
	}
	sum := 0.0
	minVal := samples[0]
	maxVal := samples[0]
	for _, s := range samples {
		sum += s
		if s < minVal {
			minVal = s
		}
		if s > maxVal {
			maxVal = s
		}
	}
	mean := sum / float64(len(samples))
	variance := 0.0
	for _, s := range samples {
		diff := s - mean
		variance += diff * diff
	}
	variance /= float64(len(samples))
	return &BaselineMetric{
		Mean:   mean,
		StdDev: math.Sqrt(variance),
		Min:    minVal,
		Max:    maxVal,
		Count:  len(samples),
	}
}

func min8(n int) int {
	if n < 8 {
		return n
	}
	return 8
}
