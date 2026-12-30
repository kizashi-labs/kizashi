package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// alertNearClockSkew は created_at の下限に足す余裕。created_at は行を書いた時刻、
// at はイベントの発生時刻（端末の時計）なので、端末の時計が進んでいると
// created_at < at になりうる。下限は (agent_id, created_at) の索引を効かせるため
// だけに置いているので、広めに取る。
const alertNearClockSkew = time.Hour

// AlertExistsNear は、同じ端末・同じ題名のアラートが、発生時刻 at の前後 window の
// 中に既にあるかを返す。source が空なら経路を問わない。description が空でなければ
// 説明文も一致を求める（同じ題名のまま中身が広がる所見 —— 探索バーストの技法の集合 ——
// を、最初の 1 本に畳んで落とさないため。台帳 P5-25、#2185 の Codex の指摘）。
//
// 状態付き検知器の冗長化（台帳 P5-25）で、server-detect と api の待機系が同じ事象を
// 2 本書かないための照合に使う。**両者はプロセスが別なので、メモリ上の畳み
// （isDuplicate など）では互いを見られない。** 見えるのは DB の行だけである。
//
// 時刻はイベントの発生時刻（event_time。無ければ created_at）で比べる。detection が
// 落ちて JetStream の溜まりを後から流し直すと、created_at は数時間ずれるが
// event_time はずれない。
func AlertExistsNear(ctx context.Context, pool *pgxpool.Pool, agentID, title, description, source string, at time.Time, window time.Duration) (bool, error) {
	var exists bool
	err := pool.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM alerts
			WHERE agent_id = $1::uuid
			  AND title = $2
			  AND ($3::text = '' OR source = $3::text)
			  AND ($7::text = '' OR description = $7::text)
			  AND created_at >= $4::timestamptz - make_interval(secs => $6::float8)
			  AND COALESCE(event_time, created_at) BETWEEN $4::timestamptz - make_interval(secs => $5::float8)
			                                           AND $4::timestamptz + make_interval(secs => $5::float8)
		)`,
		agentID, title, source, at, window.Seconds(), (window + alertNearClockSkew).Seconds(), description,
	).Scan(&exists)
	return exists, err
}
