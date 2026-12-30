package store

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// ─── エージェント更新の中止と、配布していない版（migration 517） ──────────
//
// 2026-10-01 03:53Z、RHEL 検証端末（agent 11111111-…）の実行ファイルが手ビルド
// （`-X main.Version=dev-e4d7052`、名乗る版は既定値の 0.1.0）に差し替えられた。
// update-check は毎時 1.4.21 を提示し、端末は毎回「更新を中止しました: … を 3 回
// 試しましたが…」で止まった。**4 日間、サーバもコンソールも誰も気づかなかった。**
//
// 見えていなかったものが 2 つある。
//
//  1. 端末が名乗る版（0.1.0）が、**一度も配っていない版**であること。
//     手ビルド・版の入っていないビルドが端末に載っていることそのものが異常で、
//     改ざん検知（binary_modified）と並んで、運用者が真っ先に知るべき事実。
//  2. 更新が**中止され続けている**こと。端末の ERROR ログにしか無かった。

// AgentUpdateAbortKinds は端末が送ってくる中止の種類
// （agent/internal/updater/abort.go と揃える）。知らない種類は "other" として残す ——
// 落とすと、新しいエージェントの中止が古いサーバで見えなくなる。
var AgentUpdateAbortKinds = map[string]bool{
	"attempts_exhausted": true,
	"unverifiable":       true,
	"version_mismatch":   true,
	"no_variant":         true,
	"digest_mismatch":    true,
	"size_mismatch":      true,
	"downgrade":          true,
}

// AgentUpdateAbortReport は端末からの 1 回分の中止の報告。
type AgentUpdateAbortReport struct {
	Kind           string
	Error          string
	TargetVersion  string
	CurrentVersion string
	At             *time.Time
}

// maxAbortErrorLen は文言の上限。認証済みの端末からの値だが、1 行の列に
// 無制限に書かせる理由は無い。
const maxAbortErrorLen = 2000

// RecordAgentUpdateAbort は端末の更新が中止されたことを残す。
//
// **since は同じ種類・同じ版の中止が続く限り動かさない。** 毎時の報告で
// at は進むが、「いつから入っていないか」（2026-10-01 の件では 4 日）は
// since でしか見えない。
func (s *AgentStore) RecordAgentUpdateAbort(ctx context.Context, agentID string, r AgentUpdateAbortReport) error {
	kind := r.Kind
	if !AgentUpdateAbortKinds[kind] {
		kind = "other"
	}
	msg := r.Error
	if len(msg) > maxAbortErrorLen {
		msg = strings.ToValidUTF8(msg[:maxAbortErrorLen], "") + "…"
	}
	at := time.Now().UTC()
	if r.At != nil && !r.At.After(at.Add(5*time.Minute)) {
		// 端末の時計が大きく進んでいる場合は受信時刻を使う（未来の時刻で
		// since が固定されると、「いつから」が永久に読めなくなる）。
		at = r.At.UTC()
	}

	_, err := s.pool.Exec(ctx, `
		UPDATE agents
		   SET agent_update_abort_since =
		         CASE WHEN agent_update_abort_kind = $2
		               AND agent_update_abort_target IS NOT DISTINCT FROM $4
		               AND agent_update_abort_since IS NOT NULL
		              THEN agent_update_abort_since
		              ELSE $6 END,
		       agent_update_abort_kind   = $2,
		       agent_update_abort_error  = $3,
		       agent_update_abort_target = $4,
		       agent_update_abort_from   = $5,
		       agent_update_abort_at     = $6
		 WHERE id = $1::uuid`,
		agentID, kind, msg, nullIfEmpty(r.TargetVersion), nullIfEmpty(r.CurrentVersion), at)
	if err != nil {
		return fmt.Errorf("更新の中止の記録: %w", err)
	}
	return nil
}

// ClearAgentUpdateAbort は中止の記録を消す（端末が「最新です」と言われた）。
func (s *AgentStore) ClearAgentUpdateAbort(ctx context.Context, agentID string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE agents
		   SET agent_update_abort_kind   = NULL,
		       agent_update_abort_error  = NULL,
		       agent_update_abort_target = NULL,
		       agent_update_abort_from   = NULL,
		       agent_update_abort_at     = NULL,
		       agent_update_abort_since  = NULL
		 WHERE id = $1::uuid
		   AND agent_update_abort_kind IS NOT NULL`, agentID)
	if err != nil {
		return fmt.Errorf("更新の中止の消去: %w", err)
	}
	return nil
}

// AgentUpdateAbort は「更新が中止され続けている端末」1 件。
type AgentUpdateAbort struct {
	AgentID       string     `json:"agent_id"`
	Hostname      string     `json:"hostname"`
	OSType        string     `json:"os_type"`
	AgentVersion  string     `json:"agent_version,omitempty"`
	Kind          string     `json:"kind"`
	Error         string     `json:"error"`
	TargetVersion string     `json:"target_version,omitempty"`
	FromVersion   string     `json:"from_version,omitempty"`
	At            *time.Time `json:"at,omitempty"`
	Since         *time.Time `json:"since,omitempty"`
	LastSeen      *time.Time `json:"last_seen,omitempty"`
}

// UpdateAbortedAgents は更新が中止されている端末の数と一覧（新しい順、最大 limit 件）。
func (s *AgentStore) UpdateAbortedAgents(ctx context.Context, limit int) (int, []AgentUpdateAbort, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id::text,
		       COALESCE(hostname, ''),
		       COALESCE(os_type, ''),
		       COALESCE(agent_version, ''),
		       agent_update_abort_kind,
		       COALESCE(agent_update_abort_error, ''),
		       COALESCE(agent_update_abort_target, ''),
		       COALESCE(agent_update_abort_from, ''),
		       agent_update_abort_at,
		       agent_update_abort_since,
		       last_seen,
		       COUNT(*) OVER ()
		  FROM agents
		 WHERE agent_update_abort_kind IS NOT NULL
		   AND status IS DISTINCT FROM 'deleted'
		 ORDER BY agent_update_abort_at DESC NULLS LAST
		 LIMIT $1`, limit)
	if err != nil {
		return 0, nil, fmt.Errorf("更新が中止されている端末の取得: %w", err)
	}
	defer rows.Close()

	total := 0
	out := []AgentUpdateAbort{}
	for rows.Next() {
		var a AgentUpdateAbort
		if err := rows.Scan(&a.AgentID, &a.Hostname, &a.OSType, &a.AgentVersion, &a.Kind, &a.Error,
			&a.TargetVersion, &a.FromVersion, &a.At, &a.Since, &a.LastSeen, &total); err != nil {
			return 0, nil, fmt.Errorf("読み取り: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return 0, nil, fmt.Errorf("走査: %w", err)
	}
	return total, out, nil
}

// ─── 配布していない版 ─────────────────────────────────────────────────

// 配布していない版の分類。画面の文言はこの値で引く。
const (
	// VersionUnknown は版を名乗っていない（空）。
	VersionUnknown = "unknown"
	// VersionDev は x.y.z の形をしていない（dev-e4d7052 など、手ビルドの印）。
	VersionDev = "dev"
	// VersionPlaceholder はビルド時に版が入っていない既定値（0.1.0）。
	// `-X main.version` を付け忘れた／綴りを違えた（2026-10-01 の件は
	// `-X main.Version` で、効いていなかった）ビルドがこれを名乗る。
	VersionPlaceholder = "placeholder"
	// VersionUnreleased は x.y.z の形だが、配布の記録に無い。
	VersionUnreleased = "unreleased"
)

// placeholderVersions は agent/cmd/agent/main.go の `var version` の既定値と、
// 「何も入っていない」ことを示す版。
var placeholderVersions = []string{"0.1.0", "0.0.0"}

// UnreleasedAgentVersion は「配布していない版を名乗る端末」1 件。
type UnreleasedAgentVersion struct {
	AgentID      string     `json:"agent_id"`
	Hostname     string     `json:"hostname"`
	OSType       string     `json:"os_type"`
	AgentVersion string     `json:"agent_version"`
	Kind         string     `json:"kind"`
	LastSeen     *time.Time `json:"last_seen,omitempty"`
}

// DistributedAgentVersions は段階配布の記録（migration 505）にある版を返す。
// update-check が「最新」として提示した版は、ここに必ず 1 行ある。
func (s *AgentStore) DistributedAgentVersions(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT version FROM agent_rollouts`)
	if err != nil {
		return nil, fmt.Errorf("配布の記録の取得: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, fmt.Errorf("読み取り: %w", err)
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// NormalizeReleaseVersions は照合に使う版の一覧を作る。先頭の v は外す
// （update-check も端末も、v の有無が揃っていない）。空は捨てる。
func NormalizeReleaseVersions(vs ...[]string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, list := range vs {
		for _, v := range list {
			v = strings.TrimPrefix(strings.TrimSpace(v), "v")
			if v == "" || seen[v] {
				continue
			}
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// unreleasedVersionSQL は端末ごとに分類を付ける。$1 = 照合先の版（v を外した
// もの）、$2 = 既定値の版、$3 = 無沙汰の足切り。
//
// **照合先が空のときは unreleased を出さない。** 配布の記録も署名済みマニフェストも
// 無いサーバ（配布していない開発環境）では、全端末が「配布していない版」になる。
// それは端末の異常ではなく、照合できないだけである（画面はそれを別に言う）。
// dev / placeholder / unknown は照合先が無くても判断できるので出す。
//
// 無沙汰の長い登録は数えない（WatchdogStaleAfter と同じ理由: とうに居ない
// 登録を混ぜると、数が永久に減らない）。
const unreleasedVersionSQL = `
	WITH classified AS (
		SELECT id, hostname, os_type, agent_version, last_seen,
		       CASE
		         WHEN btrim(COALESCE(agent_version, '')) = '' THEN 'unknown'
		         WHEN ltrim(btrim(agent_version), 'v') !~ '^[0-9]+\.[0-9]+\.[0-9]+' THEN 'dev'
		         WHEN ltrim(btrim(agent_version), 'v') = ANY($2::text[]) THEN 'placeholder'
		         WHEN cardinality($1::text[]) > 0
		              AND NOT (ltrim(btrim(agent_version), 'v') = ANY($1::text[])) THEN 'unreleased'
		       END AS kind
		  FROM agents
		 WHERE status IS DISTINCT FROM 'deleted'
		   AND last_seen IS NOT NULL
		   AND last_seen > NOW() - $3::interval
	)
	SELECT id::text, COALESCE(hostname, ''), COALESCE(os_type, ''),
	       COALESCE(agent_version, ''), kind, last_seen, COUNT(*) OVER ()
	  FROM classified
	 WHERE kind IS NOT NULL
	 ORDER BY last_seen DESC
	 LIMIT $4`

// UnreleasedVersionAgents は配布していない版を名乗る端末の数と一覧を返す。
// released は照合先の版（NormalizeReleaseVersions を通したもの）。
func (s *AgentStore) UnreleasedVersionAgents(ctx context.Context, released []string, limit int) (int, []UnreleasedAgentVersion, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if released == nil {
		released = []string{}
	}
	rows, err := s.pool.Query(ctx, unreleasedVersionSQL,
		released, placeholderVersions, WatchdogStaleAfter.String(), limit)
	if err != nil {
		return 0, nil, fmt.Errorf("配布していない版の端末の取得: %w", err)
	}
	defer rows.Close()

	total := 0
	out := []UnreleasedAgentVersion{}
	for rows.Next() {
		var a UnreleasedAgentVersion
		if err := rows.Scan(&a.AgentID, &a.Hostname, &a.OSType, &a.AgentVersion, &a.Kind, &a.LastSeen, &total); err != nil {
			return 0, nil, fmt.Errorf("読み取り: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return 0, nil, fmt.Errorf("走査: %w", err)
	}
	return total, out, nil
}
