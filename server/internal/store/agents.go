package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/agentstatus"
)

// AgentStore handles agent database operations.
type AgentStore struct {
	pool *pgxpool.Pool
}

func NewAgentStore(db *DB) *AgentStore {
	return &AgentStore{pool: db.Pool()}
}

type AgentRow struct {
	ID             string     `json:"id"`
	Hostname       string     `json:"hostname"`
	OSType         string     `json:"os_type"`
	OSVersion      string     `json:"os_version"`
	AgentVersion   string     `json:"agent_version"`
	IPAddresses    []string   `json:"ip_addresses"`
	Status         string     `json:"status"`
	LastSeen       *time.Time `json:"last_seen,omitempty"`
	EnrolledAt     time.Time  `json:"enrolled_at"`
	GroupID        *string    `json:"group_id,omitempty"`
	PolicyID       *string    `json:"policy_id,omitempty"`
	ConfigVersion  int        `json:"config_version"`
	TLSThumbprint  *string    `json:"tls_thumbprint,omitempty"`
	Tags           []string   `json:"tags"`
	IsolatedAt     *time.Time `json:"isolated_at,omitempty"`
	IsolatedReason *string    `json:"isolated_reason,omitempty"`
	IsolatedBy     *string    `json:"isolated_by,omitempty"`
	// MachineID は同じ物理ホストの世代を繋ぐ印（OS の machine id の SHA-256）。
	// **空のときは既存の値を消さない**（心拍のように申告しない呼び手があるため）。
	// ★一意ではない。ID の統合には使わない（台帳 P4-36）。
	MachineID string `json:"machine_id,omitempty"`

	// 端末の CPU・メモリ（心拍が UpdateMetrics で書く）。**一覧（ListAgents）だけが埋める。**
	// /agent-health は以前、端末ごとに経路の無い GET /agents/:id/resources を呼び、
	// 404 のあいだ「0%」を出していた（2026-12-11、P3-1 で一覧から読むように変えた）。
	// 測れていない端末は NULL のまま返す（0 は「アイドル」という測定値になる）。
	CPUUsage         *float64   `json:"cpu_usage,omitempty"`
	MemoryUsageMB    *float64   `json:"memory_usage_mb,omitempty"`
	TotalMemoryMB    *int       `json:"total_memory_mb,omitempty"`
	MetricsUpdatedAt *time.Time `json:"metrics_updated_at,omitempty"`
}

// UpsertAgent creates or updates an agent record.
//
// **申告の無い項目は上書きしない。** 証明書の更新（Enroll の "renew:"）は
// エージェントが hostname と CSR しか送らない（agent の RenewCertificate）。
// 以前はこの行を受け取ったまま INSERT していたので、
//
//   - os_type が空文字のまま INSERT の行に入り、**ON CONFLICT で UPDATE に
//     回る前に** agents_os_type_check（windows/linux/darwin/unknown）に当たって
//     23514 で失敗していた。UPDATE 側の「空なら残す」CASE は一度も効いていない。
//     署名口は証明書を発行済みで更新トークンも消費済みなのに、Enroll は Internal
//     を返し、端末は証明書を受け取れない —— **実機の更新は 1 回も成立していなかった**
//     （2026-10-14 検証 EC2 で使い捨て端末を使って実測）。
//   - 仮に通っても、agent_version・os_version・ip_addresses を空で上書きしていた。
//
// UpdateLastSeen と同じ作りにする: INSERT 側には CHECK を通る値を入れ
// （未申告は "linux"、UpdateLastSeen・ClaimAgentCert と同じ既定）、競合時は
// 申告のあった項目だけを書き換える。
func (s *AgentStore) UpsertAgent(ctx context.Context, a *AgentRow) error {
	osType := normalizeOSType(a.OSType)
	insertOSType := osType
	if insertOSType == "" {
		insertOSType = "linux"
	}
	hostname := a.Hostname
	if hostname == "" {
		hostname = a.ID
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO agents (
			id, hostname, os_type, os_version, agent_version,
			ip_addresses, status, last_seen, tls_thumbprint, updated_at,
			machine_id
		) VALUES ($1, $2, $3, $4, $5, $6, $7, NOW(), $8, NOW(),
			NULLIF($11::text, ''))
		ON CONFLICT (id) DO UPDATE SET
			hostname       = CASE WHEN $9::text != '' THEN EXCLUDED.hostname ELSE agents.hostname END,
			os_type        = CASE WHEN $10::text != '' THEN EXCLUDED.os_type ELSE agents.os_type END,
			os_version     = COALESCE(NULLIF(EXCLUDED.os_version, ''), agents.os_version),
			agent_version  = COALESCE(NULLIF(EXCLUDED.agent_version, ''), agents.agent_version),
			ip_addresses   = CASE WHEN COALESCE(array_length(EXCLUDED.ip_addresses, 1), 0) > 0
			                      THEN EXCLUDED.ip_addresses ELSE agents.ip_addresses END,
			status         = CASE WHEN agents.status = 'isolated' THEN 'isolated' ELSE EXCLUDED.status END,
			last_seen      = NOW(),
			tls_thumbprint = EXCLUDED.tls_thumbprint,
			-- ★申告が無ければ消さない。心拍の経路は指紋を送らない。
			machine_id     = COALESCE(EXCLUDED.machine_id, agents.machine_id),
			updated_at     = NOW()`,
		a.ID, hostname, insertOSType, a.OSVersion, a.AgentVersion,
		a.IPAddresses, a.Status, a.TLSThumbprint, a.Hostname, osType,
		a.MachineID,
	)
	return err
}

// UpdateLastSeen upserts the agent's last_seen timestamp and IP list.
// If the agent does not exist yet (e.g. not formally enrolled), it is
// auto-created with minimal info so it appears in the endpoint list.
// hostname is the real hostname if known; if empty the agent ID is used
// as a placeholder. On conflict, the hostname is only updated when the
// caller provides a real hostname (non-empty, not equal to the agent ID).
// normalizeOSType keeps only the values agents.os_type's CHECK constraint
// accepts. Agents report runtime.GOOS, which on an unsupported platform
// (freebsd, openbsd, …) would otherwise reach the UPDATE and fail the whole
// heartbeat with a constraint violation. Unknown values become "" so the caller
// treats them as "not reported" and preserves whatever is already stored.
func normalizeOSType(osType string) string {
	switch osType {
	case "windows", "linux", "darwin":
		return osType
	default:
		return ""
	}
}

// agentVersion, osVersion and osType are updated when non-empty.
// osType must be "linux", "windows" or "darwin" (the agents.os_type CHECK
// constraint); anything else is treated as unreported. An unreported osType
// falls back to "linux" for the INSERT branch only — on conflict the stored
// value is kept rather than overwritten with the fallback. Correcting os_type
// on conflict matters because a Windows host that first appeared via a
// heartbeat (no formal enrollment) was otherwise pinned to the fallback
// forever, showing up as Linux in the endpoint list.
// (migration 244 が特定エージェントの os_type を UUID 直書きで手当てしていたのは
//
//	この「後から正しく申告しても既存行が直らない」挙動が原因だった。)
func (s *AgentStore) UpdateLastSeen(ctx context.Context, agentID, hostname string, ips []string, agentVersion, osVersion, osType string) error {
	if hostname == "" {
		hostname = agentID
	}
	// os_type は 2 通りに使い分ける。
	//
	//   $7 (insertOSType): 新規行用。agents.os_type は NOT NULL + CHECK
	//     ('windows','linux','darwin') なので、未申告でも何か入れる必要がある。
	//   $6 (osType):       既存行の更新用。空なら現在値を保持する。
	osType = normalizeOSType(osType)
	insertOSType := osType
	if insertOSType == "" {
		insertOSType = "linux"
	}
	// 二重登録の検出を、upsert と同じ 1 文にまとめてある。
	//
	// **別のクエリにすると、その失敗を握り潰すしかなくなる** —— ハートビート
	// そのものは成功しているのに、警告用の照会が失敗しただけで端末の
	// last_seen を失敗扱いにはできないため。同じ文なら、失敗したときは
	// upsert も失敗しているので、呼び出し側にそのまま返して正しい。
	//
	// `others` は「同じテナントで、同じホスト名なのに ID が違う、退役していない行」。
	// CTE の INSERT はこの SELECT からは見えないので、自分自身は入らない。
	//
	// ★**テナントで絞る。** 以前は hostname だけで突き合わせていたので、
	// 別の顧客が偶然同じホスト名（`DESKTOP-xxxx`、`ip-10-0-…`、`web01` は
	// ありふれている）の端末を持っていると、**その顧客の端末 ID が下の警告ログに
	// 出ていた。** RLS には頼れない —— 既定の配備は superuser の `edr` で接続して
	// おり、superuser は RLS を無条件に素通りする（`cmd/api/main.go` の起動時の
	// テナント分離の検査、台帳 P1-4）。心拍はテナントを問わず受けるので、
	// 絞るのはこの文の仕事である。
	// `IS NOT DISTINCT FROM` なのは tenant_id が NULL の古い行どうしも同じ扱いに
	// するため（migration 244 で既定値は入っているが、NULL を排除する制約は無い）。
	var inserted bool
	var others []string
	err := s.pool.QueryRow(ctx, `
		WITH up AS (
			INSERT INTO agents (id, hostname, os_type, ip_addresses, status, last_seen, enrolled_at, updated_at)
			VALUES ($1::uuid, $3, $7, $2::inet[], 'online', NOW(), NOW(), NOW())
			ON CONFLICT (id) DO UPDATE SET
				last_seen     = NOW(),
				hostname      = CASE WHEN $3 != $1::text THEN $3 ELSE agents.hostname END,
				-- **空で渡されたら現在値を保つ。** hostname / 版 / OS は下の CASE で
				-- そうしているのに、ここだけ無条件に上書きしていた。未認証の
				-- ハートビート（移行モード）は身元の値を渡さないので、無条件だと
				-- **届く者が誰でも既存端末の IP を消せる**（画面と検索から消える）。
				ip_addresses  = CASE WHEN array_length($2::inet[], 1) IS NOT NULL
				                     THEN $2::inet[] ELSE agents.ip_addresses END,
				status        = CASE WHEN agents.status = 'isolated' THEN 'isolated' ELSE 'online' END,
				agent_version = CASE WHEN $4 != '' THEN $4 ELSE agents.agent_version END,
				os_version    = CASE WHEN $5 != '' THEN $5 ELSE agents.os_version END,
				os_type       = CASE WHEN $6 != '' THEN $6 ELSE agents.os_type END,
				updated_at    = NOW()
			RETURNING id, hostname, tenant_id, (xmax = 0) AS inserted
		)
		SELECT up.inserted,
		       COALESCE(array_agg(dup.id::text) FILTER (WHERE dup.id IS NOT NULL), '{}')
		FROM up
		LEFT JOIN agents dup
		       ON dup.hostname = up.hostname
		      AND dup.tenant_id IS NOT DISTINCT FROM up.tenant_id
		      AND dup.id != up.id
		      AND dup.status != '`+agentstatus.Deleted+`'
		GROUP BY up.inserted`,
		agentID, ips, hostname, agentVersion, osVersion, osType, insertOSType,
	).Scan(&inserted, &others)
	if err != nil {
		return err
	}
	// **同じ端末が 2 台に見える事故は、これ以外に何も報告されない。** インストーラ
	// が毎回新しい UUID を振ると、入れ直しただけで別端末として登録され、古い行は
	// `inactive` として一覧に残り、プランの台数も食い続ける（実測: Windows 機 1 台が
	// 2 行になり Free の 5 台上限に達した）。古い行は勝手には消せない —— 68,190 件の
	// アラートが紐付いており、agents への FK は ON DELETE CASCADE だからである。
	// 運用者が気づいて [AgentStore.RetireAgent] を選べるように、ログに残す。
	if inserted && len(others) > 0 && hostname != agentID {
		slog.Warn("同じホスト名の端末が別のエージェントIDで登録されました。"+
			"エージェントの再インストールで二重登録になっている可能性があります。"+
			"古い方を一覧から外すとプランの台数が戻ります（履歴は保持されます）",
			"hostname", hostname, "new_agent_id", agentID, "existing_agent_ids", others)
	}
	return nil
}

// UpdateProtectionMode records the agent's reported kernel-protection tier
// (enforce/observe/poll). No-op for empty mode or unknown agent. Kept separate
// from UpdateLastSeen so the heartbeat path can call it independently without
// changing that method's widely-used signature.
func (s *AgentStore) UpdateProtectionMode(ctx context.Context, agentID, mode string) error {
	if mode == "" {
		return nil
	}
	_, err := s.pool.Exec(ctx,
		`UPDATE agents SET protection_mode = $2, updated_at = NOW() WHERE id = $1::uuid`,
		agentID, mode)
	return err
}

// UpdateTelemetryMode records which collection mechanism the agent's sensors are
// actually running on (ebpf/poll/off). No-op for empty mode or unknown agent.
//
// Distinct from UpdateProtectionMode: that stores host capability, this stores
// what the agent ended up doing. An eBPF-capable host that degraded to polling
// reports protection_mode=observe alongside telemetry_mode=poll, and only the
// latter reveals that the endpoint is collecting blind. Empty is skipped so
// platforms that do not report a mode (Windows/macOS today) leave the column
// NULL rather than overwriting it with a misleading value.
// detail is the per-sensor breakdown explaining the mode (migration 365). It is
// stored alongside because "poll" alone tells an operator that the endpoint is
// degraded but not which sensor fell back or why — the difference between an
// alert they can act on and one that starts an SSH session.
//
// ★**劣化していないときは detail を残さない（2026-11-16）。** 以前は空の
// detail を常に読み飛ばしていたので、端末が 'ok' に戻っても
// 「memscan=failed(…)」が列に残り、劣化の理由を読む人を誤らせた。劣化中は
// 旧版（detail を送らない）のために前の値を保つ。
func (s *AgentStore) UpdateTelemetryMode(ctx context.Context, agentID, mode, detail string) error {
	if mode == "" {
		return nil
	}
	_, err := s.pool.Exec(ctx,
		`UPDATE agents
		    SET telemetry_mode   = $2,
		        -- 劣化に入った時刻（migration 553）。右辺の telemetry_mode は
		        -- **更新前の値**なので、劣化が続いている間は元の時刻を保つ。
		        telemetry_degraded_since = CASE
		            WHEN $2::text NOT IN ('poll', 'failed') THEN NULL
		            WHEN telemetry_mode IN ('poll', 'failed') THEN COALESCE(telemetry_degraded_since, NOW())
		            ELSE NOW() END,
		        telemetry_detail = CASE WHEN $2::text IN ('poll', 'failed')
		                                THEN COALESCE(NULLIF($3::text, ''), telemetry_detail)
		                                ELSE NULLIF($3::text, '') END,
		        updated_at       = NOW()
		  WHERE id = $1::uuid`,
		agentID, mode, detail)
	return err
}

// UpdateMetrics records the agent's reported CPU (%) and memory (MB) usage from
// its heartbeat. Kept separate from UpdateLastSeen (same rationale as
// UpdateProtectionMode) so the heartbeat path can call it without changing that
// method's widely-used signature. Powers the fleet health alerter.
// cpuUsage is nil when the endpoint could not measure it. **その場合は列を
// NULL のままにします** —— 0 を書くと「アイドル」という測定値になり、
// 高CPUを探すアラータからは「問題なし」に見えます。
//
// エージェント側は全プラットフォームで 0.0 を返す仮実装だったので、
// この列は全端末で恒久的に 0 でした。フリート健全性アラータの高CPU判定
// （`COALESCE(cpu_usage, 0) > 閾値`）は**一度も発火できません**でした。
// totalMemoryMB は分母です。**この列を書く箇所が本番に1つもありません
// でした。** アラータのメモリ判定は `memory_usage_mb / total_memory_mb * 100`
// なので、分母が NULL のあいだは一度も発火できません。
//
// **memoryUsageMB の中身も変わりました。** 以前エージェントが送っていたのは
// `runtime.MemStats.Sys` —— エージェント自身の Go ランタイムが OS から取った
// 量で、端末のメモリ使用量ではありません。測れていないのではなく、
// 別のものを測っていました。
func (s *AgentStore) UpdateMetrics(ctx context.Context, agentID string,
	cpuUsage, memoryUsageMB, totalMemoryMB *float64) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE agents
		    SET cpu_usage          = $2,
		        memory_usage_mb    = $3,
		        total_memory_mb    = COALESCE($4, total_memory_mb),
		        metrics_updated_at = NOW()
		  WHERE id = $1::uuid`,
		agentID, cpuUsage, memoryUsageMB, totalMemoryMB)
	return err
}

// AgentSelfMemory is the agent's OWN memory-ceiling state as reported on its
// heartbeat (P5-45) — not the endpoint's memory (that is UpdateMetrics).
//
// ★Sustained is decided on the endpoint (resource.sustainedOverLimitTicks, 30
// ticks of 10 s) and stored as reported, not recomputed here from OverLimitS:
// two copies of the threshold would drift.
type AgentSelfMemory struct {
	LimitMB    uint64
	OverLimitS uint64
	Sustained  bool
}

// SelfMemorySustainedSQL is the predicate for "an online endpoint whose agent
// is staying over its own memory ceiling, by a fresh report". The health
// alerter uses it, and an operator counts with the same text
// (`SELECT COUNT(*) FROM agents WHERE <this>`), so the count and the alarm
// cannot disagree about which endpoints are meant.
//
// ★Fresh (10 minutes, 20 heartbeats) because a report that stopped arriving is
// not "still over": an endpoint downgraded to a version that does not send the
// fields would otherwise keep its last `true` forever and page daily about a
// state nobody is measuring any more.
const SelfMemorySustainedSQL = `status = 'online'
	AND mem_over_limit_sustained IS TRUE
	AND ` + selfMemoryFreshSQL

// SelfMemoryRecoveredSQL is "a fresh report says it is no longer staying
// over" — what closes the alert. ★Not merely "no longer sustained by the
// predicate above": a report that stopped arriving is not a recovery.
const SelfMemoryRecoveredSQL = `mem_over_limit_sustained IS FALSE
	AND ` + selfMemoryFreshSQL

const selfMemoryFreshSQL = `mem_reported_at > NOW() - INTERVAL '10 minutes'`

// UpdateSelfMemory records the agent's own memory-ceiling state. nil leaves
// the columns as they were: an agent that does not report (older than this
// field) must stay NULL — "not reported" — rather than read as "under".
func (s *AgentStore) UpdateSelfMemory(ctx context.Context, agentID string, m *AgentSelfMemory) error {
	if m == nil {
		return nil
	}
	_, err := s.pool.Exec(ctx,
		`UPDATE agents
		    SET mem_limit_mb             = $2,
		        mem_over_limit_s         = $3,
		        mem_over_limit_sustained = $4,
		        mem_reported_at          = NOW()
		  WHERE id = $1::uuid`,
		agentID, clampInt64(m.LimitMB), clampInt64(m.OverLimitS), m.Sustained)
	return err
}

// ValidRuleBundleVersion reports whether v has the shape of a rule-bundle
// version: the lowercase hex sha256 that rulebundle.Build computes (64 chars).
//
// ★申告は端末から来る値なので、形を確かめずに書かない。とくに REST は
// 移行モードで未認証の要求も通すので、任意の文字列を列に置けると、画面の
// 「届いた／届いていない」が誰にでも書き換えられる（そちらは認証済みの
// 要求からだけ書く。agents_handler.go）。
func ValidRuleBundleVersion(v string) bool {
	if len(v) != 64 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// UpdateRuleBundleVersion records the rule-bundle version the endpoint says it
// has verified and applied (台帳 P4-21).
//
// ★**空の申告では何も書かない。** 申告しない古い版の端末と、まだ一式を
// 持っていない端末は欄ごと送らないので、ここで空を書くと前の値が消え、
// 「届いていた」が「分からない」に化ける。形の合わない値も書かない
// （呼び出し側が警告を出す）。
func (s *AgentStore) UpdateRuleBundleVersion(ctx context.Context, agentID, version string) error {
	if version == "" {
		return nil
	}
	if !ValidRuleBundleVersion(version) {
		return fmt.Errorf("ルールバンドルの版の形ではありません: %q", truncateForLog(version, 80))
	}
	_, err := s.pool.Exec(ctx,
		`UPDATE agents
		    SET rule_bundle_version     = $2,
		        rule_bundle_reported_at = NOW()
		  WHERE id = $1::uuid`,
		agentID, version)
	return err
}

func truncateForLog(v string, n int) string {
	if len(v) <= n {
		return v
	}
	return v[:n] + "…"
}

// AgentRuleBundleVersion is one endpoint's reported rule-bundle version, for
// the admin screen that lines it up against the published version.
type AgentRuleBundleVersion struct {
	AgentID      string     `json:"agent_id"`
	Hostname     string     `json:"hostname"`
	Status       string     `json:"status"`
	AgentVersion string     `json:"agent_version"`
	LastSeen     *time.Time `json:"last_seen"`
	// Version is empty when the endpoint has never reported one.
	Version    string     `json:"rule_bundle_version"`
	ReportedAt *time.Time `json:"rule_bundle_reported_at"`
}

// maxRuleBundleVersionRows bounds the per-endpoint list (画面に並べる行の上限).
const maxRuleBundleVersionRows = 5000

// RuleBundleVersions lists the reported rule-bundle version of the endpoints
// that are not gone (退役・削除済みは除く), up to maxRuleBundleVersionRows, and
// returns how many such endpoints there are in all.
//
// ★**total は切る前の台数。** 一覧を上限で切ったまま「全台の内訳」として
// 数えると、上限より後ろの端末（古い版のまま・申告なし）が数から消える
// （#2507 のレビュー指摘）。画面は total と行数が違えば、一部だと言う。
func (s *AgentStore) RuleBundleVersions(ctx context.Context) ([]AgentRuleBundleVersion, int, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, COALESCE(hostname, ''), COALESCE(status, ''), COALESCE(agent_version, ''),
		       last_seen, COALESCE(rule_bundle_version, ''), rule_bundle_reported_at,
		       COUNT(*) OVER ()
		  FROM agents
		 WHERE `+agentstatus.NotGoneSQL+`
		 ORDER BY hostname, id
		 LIMIT $1`, maxRuleBundleVersionRows)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []AgentRuleBundleVersion{}
	total := 0
	for rows.Next() {
		var a AgentRuleBundleVersion
		if err := rows.Scan(&a.AgentID, &a.Hostname, &a.Status, &a.AgentVersion,
			&a.LastSeen, &a.Version, &a.ReportedAt, &total); err != nil {
			return nil, 0, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

func clampInt64(v uint64) int64 {
	if v > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(v)
}

// ProtectionModeSummary returns a count of agents grouped by their reported
// kernel-protection tier. Agents that have not reported a mode (NULL — older
// agents or not-yet-seen) are bucketed under "unreported".
func (s *AgentStore) ProtectionModeSummary(ctx context.Context) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT COALESCE(NULLIF(protection_mode, ''), 'unreported') AS mode, COUNT(*)
		FROM agents
		WHERE `+agentstatus.NotGoneSQL+`
		GROUP BY 1`)
	if err != nil {
		return nil, fmt.Errorf("protection_mode summary: %w", err)
	}
	defer rows.Close()

	out := map[string]int{}
	for rows.Next() {
		var mode string
		var n int
		if err := rows.Scan(&mode, &n); err != nil {
			return nil, err
		}
		out[mode] = n
	}
	return out, rows.Err()
}

// ProtectionModeByOS returns protection-mode counts grouped by OS type so the
// fleet readiness can be broken down per platform (Linux eBPF LSM / Windows
// driver / macOS ESF report the same enforce/observe/poll tiers). Outer key is
// os_type ("unknown" when unset), inner key is the mode (with "unreported" for
// agents that have not reported one yet).
func (s *AgentStore) ProtectionModeByOS(ctx context.Context) (map[string]map[string]int, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT COALESCE(NULLIF(os_type, ''), 'unknown') AS os,
		       COALESCE(NULLIF(protection_mode, ''), 'unreported') AS mode,
		       COUNT(*)
		FROM agents
		WHERE `+agentstatus.NotGoneSQL+`
		GROUP BY 1, 2`)
	if err != nil {
		return nil, fmt.Errorf("protection_mode by os: %w", err)
	}
	defer rows.Close()

	out := map[string]map[string]int{}
	for rows.Next() {
		var os, mode string
		var n int
		if err := rows.Scan(&os, &mode, &n); err != nil {
			return nil, err
		}
		if out[os] == nil {
			out[os] = map[string]int{}
		}
		out[os][mode] = n
	}
	return out, rows.Err()
}

// TelemetryModeByOS returns effective-collection-mode counts grouped by OS type.
// Same shape as ProtectionModeByOS, and meant to be read next to it: that one
// answers "could this fleet do in-kernel collection", this one answers "is it
// actually doing it". A Linux row with a large "poll" count on eBPF-capable
// hosts is the degradation this exists to surface.
//
// Inner key is the mode, with "unreported" covering both NULL and empty — today
// that is every Windows/macOS agent, since only the Linux collectors register a
// mode.
func (s *AgentStore) TelemetryModeByOS(ctx context.Context) (map[string]map[string]int, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT COALESCE(NULLIF(os_type, ''), 'unknown') AS os,
		       COALESCE(NULLIF(telemetry_mode, ''), 'unreported') AS mode,
		       COUNT(*)
		FROM agents
		WHERE `+agentstatus.NotGoneSQL+`
		GROUP BY 1, 2`)
	if err != nil {
		return nil, fmt.Errorf("telemetry_mode by os: %w", err)
	}
	defer rows.Close()

	out := map[string]map[string]int{}
	for rows.Next() {
		var os, mode string
		var n int
		if err := rows.Scan(&os, &mode, &n); err != nil {
			return nil, err
		}
		if out[os] == nil {
			out[os] = map[string]int{}
		}
		out[os][mode] = n
	}
	return out, rows.Err()
}

// AnomalousAgent is one row of the UEBA behavioral-anomaly board.
//
// スコア（MaxAnomaly/AvgAnomaly）と件数（UEBAAlertCount）は **UEBA 由来の行
// だけ** を見ます。alerts.anomaly_score には実行頻度の z スコア由来の値も
// 入っており（migration 473 のコメント参照）、混ぜると apt-config の頻度異常が
// 「行動リスク 100%」として並びます。
//
// AlertCount は同じ窓のそのエージェントの **全アラート数** です。UEBA 側の
// 件数だけを出すと「この端末は 3,000 件の異常」と読まれ、実体は
// 「検知エンジン経由のアラートが 3,000 件」でしかない、という誤読になります。
// 2 つ並べれば、UEBA が何割を占めるのかが画面上で分かります。
type AnomalousAgent struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
	OSType   string `json:"os_type"`
	// MaxAnomaly / AvgAnomaly は UEBA 由来スコア (0–1) のみの最大・平均。
	MaxAnomaly float64 `json:"max_anomaly"`
	AvgAnomaly float64 `json:"avg_anomaly"`
	// UEBAAlertCount は窓内で UEBA 由来スコアが付いたアラート数。
	UEBAAlertCount int `json:"ueba_alert_count"`
	// AlertCount は窓内のそのエージェントの全アラート数（由来を問わない）。
	AlertCount int `json:"alert_count"`
	// UnscoredCount は由来が記録されていない（旧行 = anomaly_source IS NULL）
	// スコア付きアラート数。移行中だけ 0 より大きくなります。集計には
	// 含めていないことを画面が言えるように返します。
	UnscoredCount int `json:"unscored_count"`
}

// AnomalousAgentsBoard returns the agents whose recent alerts (last 7 days) carry
// the highest UEBA behavioral-risk scores, ordered by peak risk.
//
// **スコアの母集団は anomaly_source = 'ueba' の行だけです。** 以前は
// `anomaly_score > 0` を全部数えていましたが、その集合には
//
//   - UEBA の累積行動リスク / 100（検知エンジンを通った全アラートに付く）
//   - プロセス実行頻度 z スコアの正規化値（上限に張り付いて 1.0 になる）
//
// が混ざっており、検証環境では上位端末の 100% バーが実際には
// 「apt-config を 22 件実行した」でした。件数も同様で、`anomaly_score > 0` は
// 「振る舞い異常の件数」ではなく「検知エンジン経由のアラート数」でしかなく
// （api 側の Sigma 経路はこの列を書かない）、経路の指紋を異常の量として
// 読ませていました。
func (s *AgentStore) AnomalousAgentsBoard(ctx context.Context, limit int) ([]AnomalousAgent, error) {
	if limit <= 0 || limit > 100 {
		limit = 10
	}
	rows, err := s.pool.Query(ctx, `
		SELECT a.agent_id::text,
		       COALESCE(ag.hostname, ''),
		       COALESCE(ag.os_type, ''),
		       COALESCE(MAX(a.anomaly_score) FILTER (WHERE a.anomaly_source = 'ueba'), 0),
		       COALESCE(AVG(a.anomaly_score) FILTER (WHERE a.anomaly_source = 'ueba'), 0),
		       COUNT(*) FILTER (WHERE a.anomaly_source = 'ueba'),
		       COUNT(*),
		       COUNT(*) FILTER (WHERE a.anomaly_score > 0 AND a.anomaly_source IS NULL)
		FROM alerts a
		JOIN agents ag ON ag.id = a.agent_id
		WHERE a.created_at >= NOW() - INTERVAL '7 days'
		GROUP BY a.agent_id, ag.hostname, ag.os_type
		HAVING COUNT(*) FILTER (WHERE a.anomaly_source = 'ueba') > 0
		ORDER BY MAX(a.anomaly_score) FILTER (WHERE a.anomaly_source = 'ueba') DESC,
		         COUNT(*) FILTER (WHERE a.anomaly_source = 'ueba') DESC
		LIMIT $1`, limit)
	if err != nil {
		return nil, fmt.Errorf("anomalous agents board: %w", err)
	}
	defer rows.Close()

	out := []AnomalousAgent{}
	for rows.Next() {
		var r AnomalousAgent
		if err := rows.Scan(&r.AgentID, &r.Hostname, &r.OSType, &r.MaxAnomaly, &r.AvgAnomaly,
			&r.UEBAAlertCount, &r.AlertCount, &r.UnscoredCount); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *AgentStore) GetAgentByID(ctx context.Context, id string) (*AgentRow, error) {
	row := s.pool.QueryRow(ctx, `
		SELECT id, hostname, os_type,
			   COALESCE(os_version, ''), COALESCE(agent_version, ''),
			   COALESCE(ip_addresses::text[], '{}'), status, last_seen, enrolled_at,
			   group_id, policy_id, COALESCE(config_version, 0), tls_thumbprint,
			   COALESCE(tags, '{}'), isolated_at, isolated_reason, isolated_by,
				   COALESCE(machine_id, '')
		FROM agents WHERE id = $1`, id)

	var a AgentRow
	err := row.Scan(
		&a.ID, &a.Hostname, &a.OSType, &a.OSVersion, &a.AgentVersion,
		&a.IPAddresses, &a.Status, &a.LastSeen, &a.EnrolledAt,
		&a.GroupID, &a.PolicyID, &a.ConfigVersion, &a.TLSThumbprint,
		&a.Tags, &a.IsolatedAt, &a.IsolatedReason, &a.IsolatedBy,
		&a.MachineID,
	)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// AgentTenant returns the tenant an agent belongs to.
//
// found=false means there is no such agent. An empty tenant with found=true
// means the row genuinely carries no tenant.
//
// **「この端末は誰のものか」を、リクエスト側のテナントとは別に訊きます。**
// 呼び出し側がテナントを名乗れないとき、以前はそれを「テナント分離の
// 無い構成だ」と読んで素通ししていました。名乗れない理由は構成とは
// 限りません —— APIキー認証は構成に関係なく空を置きます。行に書いて
// ある持ち主を見れば、構成の話と認証の話を混ぜずに済みます。
func (s *AgentStore) AgentTenant(ctx context.Context, agentID string) (tenant string, found bool, err error) {
	var t *string
	err = s.pool.QueryRow(ctx,
		`SELECT tenant_id::text FROM agents WHERE id = $1`, agentID).Scan(&t)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if t == nil {
		return "", true, nil
	}
	return *t, true, nil
}

// IsolateAgent marks an agent as isolated and records the reason.
func (s *AgentStore) IsolateAgent(ctx context.Context, agentID, reason, by string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE agents
		SET status = 'isolated',
			isolated_at = NOW(),
			isolated_reason = $2,
			isolated_by = $3,
			updated_at = NOW()
		WHERE id = $1`,
		agentID, reason, by,
	)
	return err
}

// RetireAgent removes an agent from the console listing and from the plan's
// agent count without destroying its history.
//
// **台帳から外すのに DeleteAgent を使ってはいけません。** agents を参照する
// 外部キーは 23 本あり、その大半が ON DELETE CASCADE です（alerts,
// vulnerabilities, quarantined_files, response_actions, fim_events …）。
// 実測では、再インストールで二重登録された Windows 端末の古い方を消すと、
// **その端末の 68,190 件のアラートが道連れになる**ところでした。
// 端末の入れ替えや二重登録の整理は、こちらを使います。
//
// **冪等です。** 以前は更新行数だけを見ていました:
//
//	WHERE id = $1 AND status != 'deleted'   → 0 行なら ErrNotFound（404）
//
// この 1 つの答えに 2 つの状態が重なっていました —— **存在しない端末**と
// **すでに退役させた端末**です。一覧の削除ボタンを 2 度押すと、実在して
// 履歴も残っている端末に「エージェントが見つかりません」が返ります。
// 画面からは端末が消えているので、運用者が確かめる先がありません。
//
// 退役は出来事ではなく状態なので、2 度目は成功とします。行が本当に無い
// ときだけ ErrNotFound を返します（その判定を更新行数と分けるために、
// 対象の存在を同じ文の中で別に数えています）。
func (s *AgentStore) RetireAgent(ctx context.Context, id string) error {
	// **1 文にまとめてある。** 存在確認を別のクエリにすると、その間に
	// 別の操作が入り、「存在した」と「更新できなかった」が別の時点の
	// 事実になる。同じ文なら同じスナップショットで答えられる。
	//
	// データ変更を含む CTE は、外側から参照されていなくても必ず実行される
	// （PostgreSQL の WITH の規定）。
	var exists, retired bool
	err := s.pool.QueryRow(ctx, `
		WITH target AS (
			SELECT id, status FROM agents WHERE id = $1
		), up AS (
			UPDATE agents
			SET status = '`+agentstatus.Deleted+`', updated_at = NOW()
			WHERE id = (SELECT id FROM target) AND status != '`+agentstatus.Deleted+`'
			RETURNING id
		)
		SELECT EXISTS (SELECT 1 FROM target), EXISTS (SELECT 1 FROM up)`, id).
		Scan(&exists, &retired)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("エージェントが見つかりません: %s: %w", id, ErrNotFound)
	}
	if !retired {
		// 何も変えていないことは言う。**黙って 200 を返すと、退役の操作が
		// 効いたのか、もともと退役していたのかが区別できない。**
		slog.Info("この端末はすでに退役済みでした（操作は成功として扱います）",
			"agent_id", id)
	}
	return nil
}

// DeleteAgent permanently removes an agent record **and everything that
// references it** —— アラート・脆弱性・隔離ファイル・レスポンス履歴まで
// ON DELETE CASCADE で消えます。通常の「一覧から消す」には
// [AgentStore.RetireAgent] を使ってください。
func (s *AgentStore) DeleteAgent(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, "DELETE FROM agents WHERE id = $1", id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("エージェントが見つかりません: %s: %w", id, ErrNotFound)
	}
	return nil
}

// UpdateAgentMeta updates an agent's tags and group assignment.
func (s *AgentStore) UpdateAgentMeta(ctx context.Context, id string, tags []string, groupID *string) error {
	if tags == nil {
		tags = []string{}
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE agents SET tags = $2, group_id = $3, updated_at = NOW()
		WHERE id = $1`,
		id, tags, groupID,
	)
	return err
}

// UnisolateAgent restores normal agent status.
func (s *AgentStore) UnisolateAgent(ctx context.Context, agentID string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE agents
		SET status = 'online',
			isolated_at = NULL,
			isolated_reason = NULL,
			isolated_by = NULL,
			updated_at = NOW()
		WHERE id = $1`,
		agentID,
	)
	return err
}

// ListAgents returns all agents with optional filtering.
// agentListWhere builds the WHERE clause and arguments for ListAgents.
//
// **切り出してあるのは、検査が本物を呼べるようにするためです。**
// 公開はしません —— `ListAgents` からしか使わないので、公開すると
// `TestStoreSymbolsAreReachable` の数が1つ増えます。
//
// 検査ファイルには写しが置いてありましたが、検索の条件が
// `"(hostname ILIKE $%d OR ...)"` —— **文字どおり `OR ...`** でした。
// 本物は1つの引数を2箇所で使います（ホスト名と IP アドレス）。
// 番号を2つに分けると引数が1つ足りず、**端末の一覧が丸ごと落ちます。**
func agentListWhere(filter AgentFilter) (string, []interface{}) {
	var conditions []string
	var args []interface{}
	i := 1

	if filter.OSType != "" {
		conditions = append(conditions, fmt.Sprintf("os_type = $%d", i))
		args = append(args, filter.OSType)
		i++
	}
	if filter.Status != "" {
		conditions = append(conditions, fmt.Sprintf("status = $%d", i))
		args = append(args, filter.Status)
		i++
	} else {
		// 退役させた端末（[AgentStore.RetireAgent]）は既定では出しません。
		// 行そのものは残す —— アラートの履歴が参照しているためです。
		// `status=deleted` を明示すれば取り出せます。
		conditions = append(conditions, "status != 'deleted'")
	}
	if filter.GroupID != "" {
		conditions = append(conditions, fmt.Sprintf("group_id = $%d", i))
		args = append(args, filter.GroupID)
		i++
	}
	if filter.TenantID != "" {
		conditions = append(conditions, fmt.Sprintf("tenant_id::text = $%d", i))
		args = append(args, filter.TenantID)
		i++
	}
	if filter.Search != "" {
		conditions = append(conditions, fmt.Sprintf(
			"(hostname ILIKE $%d OR EXISTS (SELECT 1 FROM unnest(ip_addresses) ip WHERE ip::text ILIKE $%d))",
			i, i,
		))
		args = append(args, "%"+filter.Search+"%")
		i++
	}
	_ = i

	if len(conditions) == 0 {
		return "", args
	}
	return "WHERE " + strings.Join(conditions, " AND "), args
}

func (s *AgentStore) ListAgents(ctx context.Context, filter AgentFilter) ([]*AgentRow, int, error) {
	where, args := agentListWhere(filter)
	i := len(args) + 1

	var total int
	if err := s.pool.QueryRow(ctx, "SELECT COUNT(*) FROM agents "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	listQuery := `
		SELECT id, hostname, os_type,
			   COALESCE(os_version, ''), COALESCE(agent_version, ''),
			   COALESCE(ip_addresses::text[], '{}'), status, last_seen, enrolled_at,
			   group_id, policy_id, COALESCE(config_version, 0), tls_thumbprint,
			   COALESCE(tags, '{}'), isolated_at, isolated_reason, isolated_by,
			   cpu_usage, memory_usage_mb, total_memory_mb, metrics_updated_at
		FROM agents ` + where + `
		ORDER BY last_seen DESC NULLS LAST, id
		LIMIT $` + fmt.Sprintf("%d", i) + ` OFFSET $` + fmt.Sprintf("%d", i+1)

	args = append(args, filter.Limit, filter.Offset)
	rows, err := s.pool.Query(ctx, listQuery, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var agents []*AgentRow
	for rows.Next() {
		var a AgentRow
		if err := rows.Scan(
			&a.ID, &a.Hostname, &a.OSType, &a.OSVersion, &a.AgentVersion,
			&a.IPAddresses, &a.Status, &a.LastSeen, &a.EnrolledAt,
			&a.GroupID, &a.PolicyID, &a.ConfigVersion, &a.TLSThumbprint,
			&a.Tags, &a.IsolatedAt, &a.IsolatedReason, &a.IsolatedBy,
			&a.CPUUsage, &a.MemoryUsageMB, &a.TotalMemoryMB, &a.MetricsUpdatedAt,
		); err != nil {
			return nil, 0, fmt.Errorf("agents scan: %w", err)
		}
		agents = append(agents, &a)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}

	return agents, total, nil
}

// ExpiringAgentRow holds the subset of agent fields needed by the cert renewer.
//
// CertNotAfter is the zero time when the row is one whose certificate was
// issued but whose expiry was never recorded (see ListExpiringAgents). Callers
// must not compute "days left" from a zero value.
type ExpiringAgentRow struct {
	ID           string
	Hostname     string
	CertNotAfter time.Time
}

// ExpiryUnknown reports that this row is due for renewal because the server
// issued it a certificate but never recorded when that certificate expires.
func (r *ExpiringAgentRow) ExpiryUnknown() bool { return r.CertNotAfter.IsZero() }

// ListExpiringAgents returns agents whose certificate needs renewing: the ones
// expiring within the given number of days, **and** the ones whose certificate
// was issued but whose expiry was never recorded.
//
// **期限が記録されていない行を拾わないと、その端末は一度も更新されずに黙って
// 切れる。** Enroll は証明書を署名したあと `UpdateCertExpiry` で
// `cert_not_after` を書くが、失敗しても警告だけで先へ進む（証明書はもう端末に
// 渡っているので、そこで失敗を返すと端末が証明書を失う）。その結果
// `cert_issued_at` は立っているのに `cert_not_after` が NULL の行が残る。
// 以前の条件は `cert_not_after IS NOT NULL` だけだったので、この行は
// **遅延ではなく恒久的に除外**されていた。更新が済めば同じ Enroll の経路が
// `cert_not_after` を埋めるので、拾い直しは自然に止まる。
func (s *AgentStore) ListExpiringAgents(ctx context.Context, withinDays int) ([]*ExpiringAgentRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, hostname, cert_not_after
		FROM agents
		WHERE (
		        (cert_not_after IS NOT NULL
		         AND cert_not_after < NOW() + make_interval(days => $1))
		        -- 発行済みなのに期限が記録されていない行。放置すると更新が
		        -- 一度も走らない。
		        OR (cert_not_after IS NULL AND cert_issued_at IS NOT NULL)
		      )
		  -- 'inactive'(30日以上未確認の退役扱い)も 'offline' 同様に対象外。
		  -- 戻ってこないホストの証明書失効を警告し続けても意味がない。
		  AND status NOT IN ('offline', `+agentstatus.GoneSQL+`)
		ORDER BY cert_not_after NULLS FIRST`,
		withinDays,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []*ExpiringAgentRow
	for rows.Next() {
		var r ExpiringAgentRow
		var notAfter *time.Time
		if err := rows.Scan(&r.ID, &r.Hostname, &notAfter); err != nil {
			continue
		}
		if notAfter != nil {
			r.CertNotAfter = *notAfter
		}
		out = append(out, &r)
	}
	// 部分結果を完全な一覧として返さない（scan_truncation_guard_test.go 参照）
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// UpdateCertExpiry stores the cert expiry date for an agent.
func (s *AgentStore) UpdateCertExpiry(ctx context.Context, agentID string, notAfter time.Time) error {
	_, err := s.pool.Exec(ctx,
		"UPDATE agents SET cert_not_after = $2, updated_at = NOW() WHERE id = $1",
		agentID, notAfter,
	)
	return err
}

// VerifyEnrollmentToken checks an enrollment token without consuming it.
//
// A token starting with EnrollmentTokenPrefix is a per-issue token (migration
// 521): it must exist, not be revoked or expired, and have a use left — or
// have already been used by the key hashing to pubKeySHA256 (a retry after a
// lost response; see consumeEnrollmentToken). pubKeySHA256 may be "" when the
// caller does not know the key yet; an exhausted token is then refused.
//
// Anything else is compared with the legacy settings.enrollment_token, which is
// accepted until settings.enrollment_token_legacy_until (when set).
//
// Enroll calls it before it touches any agents row, so a caller without the
// token cannot claim an agent ID (ClaimAgentCert) or trigger other writes.
// SignCSR checks the token again and consumes the use; that is intentional —
// SignCSR is also the renewal path and must stay self-contained.
func (s *AgentStore) VerifyEnrollmentToken(ctx context.Context, token, pubKeySHA256 string) error {
	if strings.HasPrefix(token, EnrollmentTokenPrefix) {
		return s.verifyIssuedEnrollmentToken(ctx, token, pubKeySHA256)
	}
	return s.verifyLegacyEnrollmentToken(ctx, token)
}

// verifyLegacyEnrollmentToken checks token against settings.enrollment_token.
func (s *AgentStore) verifyLegacyEnrollmentToken(ctx context.Context, token string) error {
	var storedToken string
	err := s.pool.QueryRow(ctx,
		"SELECT value FROM settings WHERE key = 'enrollment_token'",
	).Scan(&storedToken)
	if errors.Is(err, pgx.ErrNoRows) {
		// 登録トークンが設定されていない＝どのトークンも通らない。
		return ErrInvalidEnrollmentToken
	}
	if err != nil {
		return fmt.Errorf("トークン検証失敗: %w", err)
	}
	// **どちらかが空なら通さない。** settings.enrollment_token の初期値は ''
	// （migration 001）なので、トークンを一度も発行していない配備では、
	// 空のトークンを送れば誰でも一致してしまう（ConstantTimeCompare は空どうしを
	// 等しいとみなす）。
	if storedToken == "" || token == "" ||
		subtle.ConstantTimeCompare([]byte(storedToken), []byte(token)) != 1 {
		return ErrInvalidEnrollmentToken
	}
	// 一致した後で期限を見る（一致しないトークンに「停止中」を教えない）。
	until, err := s.legacyEnrollmentUntil(ctx)
	if errors.Is(err, errLegacyDeadlineUnreadable) {
		return ErrLegacyEnrollmentDisabled
	}
	if err != nil {
		return err
	}
	if until != nil && !time.Now().Before(*until) {
		return ErrLegacyEnrollmentDisabled
	}
	return nil
}

// ErrInvalidEnrollmentToken means the token itself was refused, as opposed to
// the check failing (DB unreachable). The agent sets a refused token aside and
// stops retrying it, so a transient failure must never be reported as this.
var ErrInvalidEnrollmentToken = errors.New("無効な登録トークンです")

// AgentIDClaimableByKey は、ClaimAgentCert がこの ID をこの鍵で取れるかを
// 読むだけで答える（行が無ければ false）。**条件は ClaimAgentCert の
// ON CONFLICT … WHERE と同じにしておくこと**:
//
//	cert_issued_at IS NULL OR cert_pubkey_sha256 = 鍵
//
// ★**COALESCE で偽に寄せる。** 鍵の記録が NULL だと `= 鍵` が NULL になり、
// 式全体も NULL になる（WHERE は NULL を偽として扱うので ClaimAgentCert は
// 取らせないが、SELECT で bool に読むとエラーになる）。試験が 493 の古い行で
// 見つけた。
// Free の台数の上限が「この登録は既に席を持つ端末の取り直しか」を決めるのに
// 使う。鍵の記録（cert_pubkey_sha256）だけを見ると、migration 493 が作る
// 「証明書は発行済みだが鍵の記録が無い」古い行を誰の鍵でも取れると読み、
// 実際には ClaimAgentCert に断られて新しい ID で 1 台増える（#2516 の
// レビュー指摘）。
func AgentIDClaimableByKey(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, agentID, pubKeySHA256 string) (bool, error) {
	if agentID == "" || pubKeySHA256 == "" {
		return false, nil
	}
	var ok bool
	err := q.QueryRow(ctx, `
		SELECT COALESCE(cert_issued_at IS NULL OR cert_pubkey_sha256 = $2, false)
		  FROM agents WHERE id = $1::uuid`, agentID, pubKeySHA256).Scan(&ok)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("端末の証明書の記録を読めません: %w", err)
	}
	return ok, nil
}

// ClaimAgentCert records, in one statement, that a certificate is about to be
// issued for agentID to the holder of the key whose SubjectPublicKeyInfo hashes
// to pubKeySHA256. It reports false when the ID is already taken by another key.
//
// The claim succeeds when the ID has never been issued a certificate
// (cert_issued_at IS NULL — a row created only by heartbeats, or no row yet)
// or when it was issued to this same key (the endpoint is retrying after the
// response was lost or it failed to save the certificate). Doing the check and
// the write in one INSERT … ON CONFLICT DO UPDATE … WHERE makes two concurrent
// claims for the same ID resolve to one winner (the row lock serialises them).
//
// A missing row is created with the given hostname/os_type so the claim holds
// before the certificate exists; Enroll's UpsertAgent fills in the rest. When
// the claim loses, nothing about the existing row is changed.
func (s *AgentStore) ClaimAgentCert(ctx context.Context, agentID, pubKeySHA256, hostname, osType string) (bool, error) {
	if pubKeySHA256 == "" {
		return false, fmt.Errorf("ClaimAgentCert: empty public key hash")
	}
	if hostname == "" {
		hostname = agentID
	}
	osType = normalizeOSType(osType)
	if osType == "" {
		osType = "linux"
	}
	var id string
	err := s.pool.QueryRow(ctx, `
		INSERT INTO agents (id, hostname, os_type, status, enrolled_at, updated_at,
		                    cert_issued_at, cert_pubkey_sha256)
		VALUES ($1::uuid, $3, $4, 'offline', NOW(), NOW(), NOW(), $2)
		ON CONFLICT (id) DO UPDATE SET
			cert_issued_at     = NOW(),
			cert_pubkey_sha256 = EXCLUDED.cert_pubkey_sha256,
			updated_at         = NOW()
		WHERE agents.cert_issued_at IS NULL
		   OR agents.cert_pubkey_sha256 = EXCLUDED.cert_pubkey_sha256
		RETURNING id::text`,
		agentID, pubKeySHA256, hostname, osType,
	).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// RecordCertKey stores the public key a renewed certificate was issued for, so
// that a later same-key re-enrollment (ClaimAgentCert) matches the current key
// and not the one the renewal replaced.
//
// **入れ替えるとき、古い鍵は捨てずに `cert_pubkey_sha256_prev` へ寄せる。**
// 接続時の照合（[[AgentCertPins]]）は前の鍵も受け付けるので、更新の応答を
// 受け取ったのに証明書をファイルに書けなかった端末（データディレクトリが
// read-only だと起こる）が、古い証明書のまま締め出されずに済む。前の鍵は
// 新しい鍵で一度でも繋がった時点で ClearPrevCertKey が落とす。
//
// 同じ鍵での再記録では前の鍵を動かさない（更新の応答が二度届いても、
// 有効な前の鍵を自分自身で上書きして失わないため）。
func (s *AgentStore) RecordCertKey(ctx context.Context, agentID, pubKeySHA256 string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE agents
		SET cert_issued_at          = COALESCE(cert_issued_at, NOW()),
		    cert_pubkey_sha256_prev = CASE
		        WHEN cert_pubkey_sha256 IS NOT NULL AND cert_pubkey_sha256 <> $2
		            THEN cert_pubkey_sha256
		        ELSE cert_pubkey_sha256_prev
		    END,
		    cert_pubkey_sha256      = $2,
		    updated_at              = NOW()
		WHERE id = $1::uuid`,
		agentID, pubKeySHA256,
	)
	return err
}

// AgentCertPin is what the connection-time check needs to know about an agent's
// certificate: which public keys may be presented, and — for rows that predate
// the fingerprint column — when the certificate the server issued expires.
type AgentCertPin struct {
	// Current is the fingerprint recorded at issuance. Empty for rows whose
	// certificate was issued before migration 493 added the column.
	Current string
	// Previous is the fingerprint the current one replaced, still accepted
	// until the agent connects with the current one. Empty when there is none.
	Previous string
	// NotAfter is agents.cert_not_after: the expiry the server recorded when it
	// issued the certificate. nil when nothing was recorded.
	NotAfter *time.Time
}

// AgentCertPins returns the certificate pin state for agentID. found is false
// when there is no such agent row.
//
// **接続時の照合はこれで行う。** 証明書が CA で検証でき CN が agent_id と一致する
// だけでは足りない —— 同じ CN の別の証明書（過去に配ったもの、別の箱で取った
// もの）が同じ端末として通ってしまう。失効リストが無いので、配ってしまった
// 証明書を止める手立ては「記録した鍵と合わなければ断る」しかない。
func (s *AgentStore) AgentCertPins(ctx context.Context, agentID string) (AgentCertPin, bool, error) {
	var cur, prev *string
	var pin AgentCertPin
	err := s.pool.QueryRow(ctx,
		`SELECT cert_pubkey_sha256, cert_pubkey_sha256_prev, cert_not_after
		 FROM agents WHERE id = $1::uuid`,
		agentID,
	).Scan(&cur, &prev, &pin.NotAfter)
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentCertPin{}, false, nil
	}
	if err != nil {
		return AgentCertPin{}, false, err
	}
	if cur != nil {
		pin.Current = *cur
	}
	if prev != nil {
		pin.Previous = *prev
	}
	return pin, true, nil
}

// PinAgentCertKey records a fingerprint for an agent that has none yet, and
// reports whether this call was the one that recorded it.
//
// **既にある指紋は決して上書きしない。** 上書きできてしまうと、繋いできた証明書が
// そのまま記録されることになり、照合が「最初に繋いだ者勝ち」に退化する。
// 競合したときは 1 回だけが true を返す（行ロックで直列化される）ので、
// false を受けた側は記録済みの指紋を読み直して照合し直すこと。
func (s *AgentStore) PinAgentCertKey(ctx context.Context, agentID, pubKeySHA256 string) (bool, error) {
	if pubKeySHA256 == "" {
		return false, fmt.Errorf("PinAgentCertKey: empty public key hash")
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE agents
		SET cert_pubkey_sha256 = $2,
		    cert_issued_at     = COALESCE(cert_issued_at, NOW()),
		    updated_at         = NOW()
		WHERE id = $1::uuid AND cert_pubkey_sha256 IS NULL`,
		agentID, pubKeySHA256,
	)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ClearPrevCertKey drops the superseded fingerprint once the agent has actually
// connected with the current one, so the certificate it replaced stops working.
func (s *AgentStore) ClearPrevCertKey(ctx context.Context, agentID string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE agents
		SET cert_pubkey_sha256_prev = NULL,
		    updated_at              = NOW()
		WHERE id = $1::uuid AND cert_pubkey_sha256_prev IS NOT NULL`,
		agentID,
	)
	return err
}

// ReleaseAgentCertClaim undoes a ClaimAgentCert whose enrollment was then
// refused by the signer (an issued enrollment token used up by a concurrent
// enrollment, revoked or expired in between; migration 521). Only the claim
// this request made is undone: the fingerprint must be the one it claimed with
// and no certificate expiry may have been recorded. rowWasNew says the claim
// created the row; such a row is deleted unless something has used it since.
//
// **外さないと、署名されなかった ID が「証明書を発行済み」に見える。** 残り回数より
// 多い端末が同じトークンで同時に登録すると、事前照合（回数を減らさない）は全員を
// 通し、ClaimAgentCert が全員の ID に印を付けてから、署名口で負けた側が断られる。
// 未登録の端末を cert_issued_at IS NULL で数える手順（mTLS 移行手順 §1）が、
// 負けた端末を登録済みと数え違える。
func (s *AgentStore) ReleaseAgentCertClaim(ctx context.Context, agentID, pubKeySHA256 string, rowWasNew bool) error {
	if pubKeySHA256 == "" {
		return fmt.Errorf("ReleaseAgentCertClaim: empty public key hash")
	}
	if rowWasNew {
		tag, err := s.pool.Exec(ctx, `
			DELETE FROM agents
			WHERE id = $1::uuid AND cert_pubkey_sha256 = $2
			  AND cert_not_after IS NULL AND last_seen IS NULL`,
			agentID, pubKeySHA256)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 1 {
			return nil
		}
		// 行は使われ始めていた（ハートビートが来た等）。消さずに印だけ外す。
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE agents
		SET cert_issued_at     = NULL,
		    cert_pubkey_sha256 = NULL,
		    updated_at         = NOW()
		WHERE id = $1::uuid AND cert_pubkey_sha256 = $2 AND cert_not_after IS NULL`,
		agentID, pubKeySHA256)
	return err
}

// SetRenewalToken stores a one-time renewal token for an agent, valid for ttl duration.
func (s *AgentStore) SetRenewalToken(ctx context.Context, agentID, token string, ttl time.Duration) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE agents
		SET cert_renewal_token = $2,
		    cert_renewal_expires = NOW() + $3::INTERVAL,
		    updated_at = NOW()
		WHERE id = $1`,
		agentID, token, ttl.String(),
	)
	return err
}

// consumeRenewalToken atomically validates and clears the renewal token.
// Returns an error if the token is missing, expired, or does not match.
func (s *AgentStore) consumeRenewalToken(ctx context.Context, token string) (agentID string, err error) {
	// **トークンから端末を引く。** 以前は呼び出し側が渡した agentID で
	// 絞っていましたが、渡ってくるのは `Enroll` が採番したばかりの新しい
	// ID でした。その ID の行は存在しないので 0 行更新になり、
	// **証明書の更新は一度も成功しませんでした。**
	//
	// 更新トークンは更新スケジューラが既存の行に保存した一度限りの秘密です。
	// 持っていること自体がその端末である証明なので、トークンで引きます。
	//
	// 副問い合わせで 1 行に確定させてから更新するのは、万一同じトークンが
	// 複数行にあっても二重に消費しないためです。
	err = s.pool.QueryRow(ctx, `
		UPDATE agents
		SET cert_renewal_token = NULL,
		    cert_renewal_expires = NULL,
		    updated_at = NOW()
		WHERE id = (
			SELECT id FROM agents
			WHERE cert_renewal_token = $1
			  AND cert_renewal_expires > NOW()
			ORDER BY cert_renewal_expires
			LIMIT 1
		)
		RETURNING id::text`,
		token,
	).Scan(&agentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("無効または期限切れの更新トークンです")
	}
	if err != nil {
		return "", fmt.Errorf("renewal token DB error: %w", err)
	}
	return agentID, nil
}

// SignCSR verifies the enrollment token and signs the agent's CSR with the server CA.
// If enrollToken starts with "renew:", the remainder is treated as a one-time renewal
// token issued by the cert renewer scheduler. The token is validated against the DB and
// consumed atomically; a fresh certificate is then signed for the same agentID.
//
// The CA comes from CA_CERT_FILE / CA_KEY_FILE (default /certs/ca.{crt,key}).
// **ingestion はこれを呼ばない。** CA の秘密鍵を持つのは api だけで、ingestion は
// api の内部専用の署名口（internal/casigner）に依頼する。
func (s *AgentStore) SignCSR(ctx context.Context, enrollToken, proposedAgentID, csrPEM string, proof RenewalProof) (signedCert, caCert, agentID string, err error) {
	caCertFile := os.Getenv("CA_CERT_FILE")
	caKeyFile := os.Getenv("CA_KEY_FILE")
	if caCertFile == "" {
		caCertFile = "/certs/ca.crt"
	}
	if caKeyFile == "" {
		caKeyFile = "/certs/ca.key"
	}
	return s.SignCSRWithCA(ctx, caCertFile, caKeyFile, enrollToken, proposedAgentID, csrPEM, proof)
}

// ErrAgentKeyMismatch: the agent ID already has a certificate for a different
// key. Only a renewal (which proves the ID with a renewal token) may change it.
var ErrAgentKeyMismatch = errors.New("この端末 ID には別の鍵で証明書を発行済みです")

// SignCSRWithCA is SignCSR with the CA files given explicitly (the signer in
// cmd/api resolves them from CERT_DIR).
//
// **署名する側でもう一度確かめる。** 以前は ingestion が署名まで行っていたので、
// ID の確保（ClaimAgentCert）を済ませてから署名する、という順序を ingestion の
// コードが守っていれば足りた。署名が api に移った今、依頼の中身を ingestion の
// 言うままに信じると、依頼の口に届く者は誰でも、登録トークン 1 つで既存の端末の
// 証明書を作れてしまう。そこで:
//
//   - CN（= 端末の身元）は UUID に限る
//   - 登録（renew: 以外）では、その ID に記録された公開鍵（ClaimAgentCert が
//     書く cert_pubkey_sha256）が CSR の鍵と同じであることを要求する。
//     行が無い・まだ発行していない ID はそのまま通す（ClaimAgentCert と同じ規則）
func (s *AgentStore) SignCSRWithCA(ctx context.Context, caCertFile, caKeyFile, enrollToken, proposedAgentID, csrPEM string, proof RenewalProof) (signedCert, caCert, agentID string, err error) {
	agentID = proposedAgentID
	renewal := strings.HasPrefix(enrollToken, "renew:")

	// ─── Load CA certificate and key ──────────────────────────
	// 更新の所持証明を確かめるのに CA の証明書が要るので、トークンを見る前に読む。
	ca, err := sharedAgentCA.load(caCertFile, caKeyFile)
	if err != nil {
		return "", "", "", err
	}

	// ─── Verify enrollment token ───────────────────────────────
	if renewal {
		renewalToken := strings.TrimPrefix(enrollToken, "renew:")
		// **トークンを消費する前に、いまの鍵を持っていることを確かめる**
		// （renewal_proof.go）。断った更新でトークンを消費すると、正規の端末の
		// 更新まで潰せてしまう。
		target, verified, perr := s.checkRenewalProof(ctx, agentCARoots(ca), renewalToken, csrPEM, proof)
		if perr != nil {
			return "", "", "", perr
		}
		// **更新では採番し直さない。** mTLS の端末の身元は証明書の CN で
		// 決まる (`extractAgentIDFromCert`) ので、CN が変われば同じ端末が
		// 別の端末として登録され、履歴が分断されます。
		existingID, cErr := s.consumeRenewalToken(ctx, renewalToken)
		if cErr != nil {
			return "", "", "", fmt.Errorf("証明書更新トークン検証失敗: %w", cErr)
		}
		if existingID != target.agentID {
			// 照合と消費のあいだにトークンが別の行へ移った（通常は起きない）。
			return "", "", "", fmt.Errorf("%w: 更新トークンの端末が照合の後で変わりました", ErrInvalidEnrollmentToken)
		}
		if verified {
			// 一度でも所持証明つきで更新した端末は、以後それ無しでは更新できない。
			if err := s.markRenewalProofRequired(ctx, existingID); err != nil {
				return "", "", "", fmt.Errorf("所持証明の記録に失敗しました: %w", err)
			}
		}
		agentID = existingID
	} else if !strings.HasPrefix(enrollToken, EnrollmentTokenPrefix) {
		// 共通トークンはここで確かめる。発行したトークン（edr_et_）は、下の
		// consumeEnrollmentToken が行ロックの下で失効・期限・回数をまとめて
		// 確かめるので、ここで同じ照会を重ねない（鍵は CSR を読むまで分からず、
		// 使い切りの判定は鍵が要る）。
		if err := s.verifyLegacyEnrollmentToken(ctx, enrollToken); err != nil {
			return "", "", "", err
		}
	}
	if _, err := uuid.Parse(agentID); err != nil {
		return "", "", "", fmt.Errorf("端末 ID が UUID ではありません: %q", agentID)
	}

	// ─── Parse agent CSR ──────────────────────────────────────
	csrBlock, _ := pem.Decode([]byte(csrPEM))
	if csrBlock == nil {
		return "", "", "", fmt.Errorf("CSRのデコードに失敗しました")
	}
	agentCSR, err := x509.ParseCertificateRequest(csrBlock.Bytes)
	if err != nil {
		return "", "", "", fmt.Errorf("CSRのパースに失敗しました: %w", err)
	}
	if err := agentCSR.CheckSignature(); err != nil {
		return "", "", "", fmt.Errorf("CSRの署名検証に失敗しました: %w", err)
	}
	if !renewal {
		if err := s.checkIssuedKey(ctx, agentID, agentCSR.RawSubjectPublicKeyInfo); err != nil {
			return "", "", "", err
		}
		// **使用回数はここで数える（署名の直前）。** 事前の照合（ingestion の
		// VerifyEnrollmentToken）は数えない。数える場所が 1 つなので、二重に
		// 数えることも、CSR が壊れていて署名しなかったのに 1 回減ることもない。
		if strings.HasPrefix(enrollToken, EnrollmentTokenPrefix) {
			sum := sha256.Sum256(agentCSR.RawSubjectPublicKeyInfo)
			usedAs, err := s.consumeEnrollmentToken(ctx, enrollToken, hex.EncodeToString(sum[:]), agentID)
			if err != nil {
				return "", "", "", err
			}
			if usedAs != agentID {
				// 同じ鍵の再試行。1 回目の端末の ID で出す（新しい ID で出すと、
				// 使い切ったトークンで端末が何台でも増える）。その ID の鍵が
				// 更新で入れ替わっていれば、これはもう再試行ではないので断る。
				if err := s.checkIssuedKey(ctx, usedAs, agentCSR.RawSubjectPublicKeyInfo); err != nil {
					return "", "", "", err
				}
				agentID = usedAs
			}
		}
	}

	// ─── Sign the CSR ─────────────────────────────────────────
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return "", "", "", fmt.Errorf("シリアル番号の生成に失敗しました: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   agentID, // Agent ID is the CN — used for auth in EventStream
			Organization: []string{"EDR Agent"},
		},
		NotBefore:             time.Now().Add(-1 * time.Minute),
		NotAfter:              time.Now().Add(5 * 365 * 24 * time.Hour), // 5 years
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, ca.cert, agentCSR.PublicKey, ca.key)
	if err != nil {
		return "", "", "", fmt.Errorf("証明書の署名に失敗しました: %w", err)
	}

	signedCertPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	return signedCertPEM, string(ca.certPEM), agentID, nil
}

// checkIssuedKey refuses to sign for an agent ID that already holds a
// certificate for a different key (see SignCSRWithCA).
func (s *AgentStore) checkIssuedKey(ctx context.Context, agentID string, spki []byte) error {
	sum := sha256.Sum256(spki)
	want := hex.EncodeToString(sum[:])
	var issued bool
	var have *string
	err := s.pool.QueryRow(ctx, `
		SELECT cert_issued_at IS NOT NULL, cert_pubkey_sha256
		FROM agents WHERE id = $1::uuid`, agentID).Scan(&issued, &have)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("端末の発行記録を確かめられません: %w", err)
	}
	if issued && (have == nil || *have != want) {
		return fmt.Errorf("%w: %s", ErrAgentKeyMismatch, agentID)
	}
	return nil
}

type AgentFilter struct {
	OSType  string
	Status  string
	GroupID string
	// TenantID limits the list to one tenant's endpoints. Empty = no limit.
	// Anything that acts on "every endpoint in X" must set it (migration 495).
	TenantID string
	Search   string
	Limit    int
	Offset   int
}

// ─── Agent Groups ──────────────────────────────────────────────

type AgentGroup struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	AgentCount  int    `json:"agent_count"`
	// ★画面は `endpoint_count` を読みます（`app/groups`）。列名のまま
	// 返していたので**台数の欄が空**でした。両方出します。
	EndpointCount int `json:"endpoint_count"`
	// PolicyCount は 0 か 1。`agent_groups.policy_id` は 1 本だけ持てる
	// ので、**「何本当たっているか」ではなく「当たっているか」**です。
	// 画面は数として出すので、その読み方を註に残します。
	PolicyCount int `json:"policy_count"`
	// AlertCount はこのグループの端末に出ているアラートの件数。
	// ★返していなかったので画面は undefined を出していました。
	AlertCount int `json:"alert_count"`
	// Color は画面のバッジの色（`#rrggbb`、migration 547）。空は「選んでいない」。
	Color     string    `json:"color,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// ListGroups returns the tenant's groups. Groups carry a tenant since
// migration 495; before that every tenant saw every group.
func (s *AgentStore) ListGroups(ctx context.Context, tenantID string) ([]*AgentGroup, error) {
	// ★policy_count は 0/1（group は policy_id を 1 本だけ持つ）。
	// alert_count はこのグループの端末に出ているアラートの件数で、
	// **端末ごとに数えてから足すのではなく 1 回の副問い合わせ**で引きます
	// （グループ 1 件ごとに引くと、一覧 N 件で N 回往復します）。
	rows, err := s.pool.Query(ctx, `
		SELECT ag.id, ag.name, COALESCE(ag.description, ''), COALESCE(ag.color, ''), ag.created_at,
		       COUNT(DISTINCT a.id) AS agent_count,
		       CASE WHEN ag.policy_id IS NULL THEN 0 ELSE 1 END AS policy_count,
		       COALESCE((
		         SELECT COUNT(*) FROM alerts al
		         WHERE al.agent_id IN (
		           SELECT a2.id FROM agents a2 WHERE a2.group_id = ag.id
		         )
		       ), 0) AS alert_count
		FROM agent_groups ag
		LEFT JOIN agents a ON a.group_id = ag.id AND a.tenant_id IS NOT DISTINCT FROM ag.tenant_id
		WHERE ag.tenant_id::text = $1
		GROUP BY ag.id
		ORDER BY ag.name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var groups []*AgentGroup
	for rows.Next() {
		var g AgentGroup
		if err := rows.Scan(&g.ID, &g.Name, &g.Description, &g.Color, &g.CreatedAt,
			&g.AgentCount, &g.PolicyCount, &g.AlertCount); err != nil {
			continue
		}
		g.EndpointCount = g.AgentCount
		groups = append(groups, &g)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return groups, nil
}

func (s *AgentStore) CreateGroup(ctx context.Context, tenantID, name, description string) (*AgentGroup, error) {
	var g AgentGroup
	err := s.pool.QueryRow(ctx, `
		INSERT INTO agent_groups (tenant_id, name, description)
		VALUES ($1::uuid, $2, $3)
		RETURNING id, name, COALESCE(description, ''), created_at`,
		tenantID, name, description,
	).Scan(&g.ID, &g.Name, &g.Description, &g.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// SetGroupColor はグループの色を書きます（`#rrggbb` か空。空は NULL に戻す）。
func (s *AgentStore) SetGroupColor(ctx context.Context, id, color string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE agent_groups SET color = NULLIF($2, '') WHERE id::text = $1`, id, color)
	return err
}

func (s *AgentStore) UpdateGroup(ctx context.Context, id, name, description string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE agent_groups SET name = $2, description = $3
		WHERE id = $1`,
		id, name, description,
	)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("グループが見つかりません")
	}
	return nil
}

// GroupTenant returns the tenant that owns a group, in the shape
// ensureOwnedByCallerTenant expects.
func (s *AgentStore) GroupTenant(ctx context.Context, groupID string) (tenant string, found bool, err error) {
	var t *string
	err = s.pool.QueryRow(ctx,
		`SELECT tenant_id::text FROM agent_groups WHERE id::text = $1`, groupID).Scan(&t)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if t == nil {
		return "", true, nil
	}
	return *t, true, nil
}

func (s *AgentStore) DeleteGroup(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM agent_groups WHERE id = $1", id)
	return err
}

// ResolveAgentOfflineAlerts resolves any open "agent offline" alerts for the
// given agent. Called when a heartbeat is received so stale offline alerts are
// automatically closed when the agent comes back online.
//
// **閉じる状態は 'auto_resolved'。** 仕組みが閉じたものは人が閉じたもの
// （'resolved'）と分ける約束で、stale_alert_closer と agent_health_alerter は
// そうしていた。ここだけが 'resolved' を付けていたので、SLA（alertSLA）は
// 「端末が戻るまでの時間」を解決時間として数え、status='resolved' を「人が解決
// した数」として数える集計（運用レポート・ダッシュボードの resolved_7d など）にも
// 入っていた（検証環境の直近 30 日で、重複排除以外の解決済み 13 件はすべてこれ）。
// 閉じたかどうかを見る読み手は alertstatus.Closed で両方を閉じたものとして扱う
// （そうしていなかった 5 か所は同じ PR で揃えた）。resolved_at も他の自動クローズ
// （agent_health_alerter）と同じく入れる。
func (s *AgentStore) ResolveAgentOfflineAlerts(ctx context.Context, agentID string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE alerts
		SET status = 'auto_resolved', resolved_at = NOW(), updated_at = NOW()
		WHERE agent_id = $1
		  AND title LIKE '%オフライン%'
		  AND status = 'open'`,
		agentID,
	)
	return err
}

// ─── 未検証の版の申告（migration 519） ───────────────────────────────────

// MaxClaimedVersionLen は保存する申告の長さの上限。
//
// **申告は未認証の相手から来ます。** 長さを切らないと、届く者が誰でも
// 1 行あたり任意長の文字列を置けます。版は semver なので 64 文字で足ります。
const MaxClaimedVersionLen = 64

// RecordClaimedAgentVersion は、未認証のハートビートが申告した版を
// 「未検証の申告」として残す。**`agent_version` は書き換えません。**
//
// #1430 で申告を捨てるようにした結果、画面の版が実体と食い違ったまま
// 誰にも分からなくなった（2026-10-06、ENDPOINT-01 は 1.4.25 を稼働しているのに
// 画面は 1.4.21）。捨てるのをやめ、信用しないまま記録して測れるようにする。
//
// 既に同じ値が入っているときは時刻だけ進めます（30 秒ごとのハートビートで
// 同じ UPDATE を書き続けないため、値が変わった時だけ列を書き換える）。
func (s *AgentStore) RecordClaimedAgentVersion(ctx context.Context, agentID, claimed string) error {
	claimed = strings.TrimSpace(claimed)
	if claimed == "" {
		return nil
	}
	if len(claimed) > MaxClaimedVersionLen {
		claimed = claimed[:MaxClaimedVersionLen]
	}
	_, err := s.pool.Exec(ctx, `
		UPDATE agents
		   SET claimed_agent_version    = $2,
		       claimed_agent_version_at = NOW()
		 WHERE id = $1::uuid
		   AND (claimed_agent_version IS DISTINCT FROM $2
		        OR claimed_agent_version_at IS NULL
		        OR claimed_agent_version_at < NOW() - INTERVAL '5 minutes')`,
		agentID, claimed)
	if err != nil {
		return fmt.Errorf("record claimed agent version: %w", err)
	}
	return nil
}

// CountUnverifiedVersionClaims は「申告された版が、こちらが持っている版と
// 違う」端末の数を返す。
//
// **これが 0 でない間、画面の版は実体と違います。** 原因は 2 つのどちらかで、
// どちらも運用で直すもの:
//
//   - 端末が gRPC のハートビート（mTLS で認証済み）に繋げず REST に落ちている
//     （api の gRPC 9090 が公開されていない、など）
//   - 移行モードのまま端末が秘密値を提示していない（issue: used が 0 のまま）
//
// 削除済み・無効の行は数えません。そこは「版が古い」ことに意味が無いので。
// AgentVersionRow は端末 1 台のホスト名と稼働している版。
type AgentVersionRow struct {
	Hostname string
	Version  string
}

// ListOnlineAgentVersions は稼働中の端末のホスト名と版を返す。
//
// **版を申告していない端末は返しません。** 空の版を 0 版遅れとして数えると、
// 繋がったばかりの端末が「最新」に見えます（[[agent_versionは常に古い]] の型）。
//
// ★**除外語彙は `agentstatus.RetiredSQL` を使います。手で並べません。**
// 最初は `'deleted','inactive'` だけを手書きしていて、**`offline` が落ちて
// いました**（Codex の指摘、2026-11-16）。`HeartbeatMonitor.markAgentOffline`
// は離脱した端末を `status='offline'` にするので、除かないと**離脱した端末が
// 最後に申告した版のまま数に残り**、繋がっている艦隊が全部最新でも遅れの
// 警報が鳴り続けます。
//
// `RetiredSQL`（offline / inactive / deleted / isolated の 4 つ。**ここに
// 引用符つきで並べると、走査が生のバイト列を見るので手書きに数えられます**）は
// **`autoupdate/manager.go` が更新の対象を選ぶときと同じ語彙**です。
// つまりここで数えるのは「更新を受け取れる端末」だけになります
// —— 受け取れない端末を遅れとして数えても、誰も直せません。
func (s *AgentStore) ListOnlineAgentVersions(ctx context.Context) ([]AgentVersionRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT COALESCE(hostname, ''), agent_version FROM agents
		 WHERE status NOT IN (`+agentstatus.RetiredSQL+`)
		   AND agent_version IS NOT NULL AND agent_version <> ''`)
	if err != nil {
		return nil, fmt.Errorf("list online agent versions: %w", err)
	}
	defer rows.Close()
	var out []AgentVersionRow
	for rows.Next() {
		var r AgentVersionRow
		if err := rows.Scan(&r.Hostname, &r.Version); err != nil {
			return nil, fmt.Errorf("scan agent version: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *AgentStore) CountUnverifiedVersionClaims(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `
		SELECT count(*) FROM agents
		 WHERE claimed_agent_version IS NOT NULL
		   AND claimed_agent_version <> COALESCE(agent_version, '')
		   AND status NOT IN ('deleted', 'inactive')`).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count unverified version claims: %w", err)
	}
	return n, nil
}

// SwapEventsDropped は端末の欠落の累計（理由ごと）を cur に置き換え、直前の値を
// 返す（migration 595）。seen が false のときは基準がまだ無かった（NULL）。
//
// ★読むと書くを 1 文で行う。ingestion が複数台で動くとき、同じ端末の
// ハートビートが別々の台に届いても、行の錠で順番が付き、各台は直前の値との
// 差分だけを取る。cur が nil なら '{}'（欠落 0）を書く —— agent が再起動して
// 累計が 0 に戻ったことを基準に反映するため。
func (s *AgentStore) SwapEventsDropped(ctx context.Context, agentID string, cur map[string]uint64) (prev map[string]uint64, seen bool, err error) {
	if cur == nil {
		cur = map[string]uint64{}
	}
	b, err := json.Marshal(cur)
	if err != nil {
		return nil, false, fmt.Errorf("欠落の累計を直列化できません: %w", err)
	}
	var old []byte
	err = s.pool.QueryRow(ctx, `
		WITH old AS (
			SELECT id, events_dropped FROM agents WHERE id = $1::uuid FOR UPDATE
		)
		UPDATE agents a
		   SET events_dropped = $2::jsonb, events_dropped_at = NOW()
		  FROM old
		 WHERE a.id = old.id
		RETURNING old.events_dropped`, agentID, b).Scan(&old)
	if errors.Is(err, pgx.ErrNoRows) {
		// 端末の行が無い（登録前）。基準も無いので数えない。
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("欠落の累計を読み替えられませんでした: %w", err)
	}
	if old == nil {
		return nil, false, nil
	}
	if err := json.Unmarshal(old, &prev); err != nil {
		return nil, false, fmt.Errorf("前回の欠落の累計を読めません: %w", err)
	}
	return prev, true, nil
}

// ZeroEventsDropped は欠落の累計の基準を「0」にする（migration 595）。
// agent は欠落が全部 0 のときヘッダを載せないので、その回はこちらを呼ぶ。
//
// ★既に 0 なら書かない（WHERE … IS DISTINCT FROM）。欠落の無い端末の
// ハートビートごとに行を書き換えないため。書くのは「基準がまだ無い」と
// 「agent が再起動して累計が 0 に戻った」ときだけになる。
func (s *AgentStore) ZeroEventsDropped(ctx context.Context, agentID string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE agents
		   SET events_dropped = '{}'::jsonb, events_dropped_at = NOW()
		 WHERE id = $1::uuid
		   AND events_dropped IS DISTINCT FROM '{}'::jsonb`, agentID)
	if err != nil {
		return fmt.Errorf("欠落の累計の基準を 0 にできませんでした: %w", err)
	}
	return nil
}
