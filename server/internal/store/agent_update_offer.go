package store

import (
	"context"
	"fmt"
	"time"
)

// ─── 更新を提示した事実と、その直後に黙った端末（migration 509） ─────────
//
// 2026-09-29、RHEL 機 LINUX-ENDPOINT-01 は更新の提示を受けて実体を置き、
// 終了したまま誰にも起こされず約 3 時間黙った。サーバから見えたのは
// 「オフライン」だけで、電源断や回線断と区別できなかった。**update-check が
// 提示したことを何も残していなかった**ためである。

// RecordUpdateOffered は、端末に更新を提示したことを残す。
//
// 端末は 1 時間ごとに確認に来るので、同じ版を提示し続ける間は毎時書き換わる。
// これは意図どおりで、**最後の提示の直後に黙った**ことを見たい。ただし
// update-check は認証の無い口なので、短い間に何度叩かれても書き込みが
// 増えないよう、同じ版なら 5 分以内の再記録はしない。
func (s *AgentStore) RecordUpdateOffered(ctx context.Context, agentID, version string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE agents
		   SET update_offered_version = $2,
		       update_offered_at      = NOW()
		 WHERE id = $1::uuid
		   AND (update_offered_version IS DISTINCT FROM $2
		        OR update_offered_at IS NULL
		        OR update_offered_at < NOW() - interval '5 minutes')`,
		agentID, version)
	if err != nil {
		return fmt.Errorf("更新の提示の記録: %w", err)
	}
	return nil
}

// SilentAfterUpdateWindow は「提示の直後」とみなす長さ。
//
// エージェントは提示を受けると、署名済みマニフェストとバイナリを落として
// から終了する。遅い回線ではダウンロードに数分かかるので、その間も
// ハートビート（30 秒周期）で last_seen は進む。10 分あれば取り込める。
const SilentAfterUpdateWindow = 10 * time.Minute

// SilentAfterUpdateQuiet は「黙っている」とみなす無沙汰の長さ。
// ハートビートは 30 秒周期なので、15 分届かなければ一時的な揺れではない。
const SilentAfterUpdateQuiet = 15 * time.Minute

// SilentAfterUpdate は「更新を提示した直後に連絡が途絶えた端末」1 件。
type SilentAfterUpdate struct {
	AgentID        string     `json:"agent_id"`
	Hostname       string     `json:"hostname"`
	OSType         string     `json:"os_type"`
	AgentVersion   string     `json:"agent_version,omitempty"`
	OfferedVersion string     `json:"offered_version"`
	OfferedAt      *time.Time `json:"offered_at,omitempty"`
	LastSeen       *time.Time `json:"last_seen,omitempty"`
}

// silentAfterUpdateWhere は「提示の直後に黙り、版は変わっていない」。
//
//   - last_seen が提示から SilentAfterUpdateWindow 以内で止まっている
//     （更新に成功して起き直した端末は、その後もハートビートを送るので外れる）
//   - いまは SilentAfterUpdateQuiet 以上黙っている
//   - 版が提示したものに変わっていない（成功して起き直した直後に別の理由で
//     落ちた端末を外す。表記の揺れを避けるため先頭の v は外して比べる）
//
// $1 = SilentAfterUpdateWindow、$2 = SilentAfterUpdateQuiet。
const silentAfterUpdateWhere = `
	update_offered_at IS NOT NULL
	AND last_seen IS NOT NULL
	AND last_seen <= update_offered_at + $1::interval
	AND last_seen <  NOW() - $2::interval
	AND ltrim(COALESCE(agent_version, ''), 'v') <> ltrim(update_offered_version, 'v')
	AND status IS DISTINCT FROM 'deleted'`

// SilentAfterUpdateAgents は、提示の直後に黙った端末の数と一覧（最大 limit 件）を返す。
func (s *AgentStore) SilentAfterUpdateAgents(ctx context.Context, limit int) (int, []SilentAfterUpdate, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	window, quiet := SilentAfterUpdateWindow.String(), SilentAfterUpdateQuiet.String()

	var n int
	if err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FROM agents WHERE `+silentAfterUpdateWhere, // #nosec G202 -- 定数だけを連結
		window, quiet).Scan(&n); err != nil {
		return 0, nil, fmt.Errorf("提示後に黙った端末の集計: %w", err)
	}

	// #nosec G202 -- silentAfterUpdateWhere は定数
	rows, err := s.pool.Query(ctx, `
		SELECT id::text, COALESCE(hostname, ''), COALESCE(os_type, ''),
		       COALESCE(agent_version, ''), update_offered_version, update_offered_at, last_seen
		  FROM agents
		 WHERE `+silentAfterUpdateWhere+`
		 ORDER BY update_offered_at DESC
		 LIMIT $3`, window, quiet, limit)
	if err != nil {
		return 0, nil, fmt.Errorf("提示後に黙った端末の取得: %w", err)
	}
	defer rows.Close()

	out := []SilentAfterUpdate{}
	for rows.Next() {
		var a SilentAfterUpdate
		if err := rows.Scan(&a.AgentID, &a.Hostname, &a.OSType, &a.AgentVersion,
			&a.OfferedVersion, &a.OfferedAt, &a.LastSeen); err != nil {
			return 0, nil, fmt.Errorf("提示後に黙った端末の読み取り: %w", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return 0, nil, fmt.Errorf("提示後に黙った端末の走査: %w", err)
	}
	return n, out, nil
}
