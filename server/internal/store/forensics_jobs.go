package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ForensicsJobStore は forensics_jobs の、api の画面以外から触る操作です
// （画面の一覧・作成は handlers.ForensicsHandler が直接持つ）。
type ForensicsJobStore struct {
	pool *pgxpool.Pool
}

// NewForensicsJobStore creates the store.
func NewForensicsJobStore(pool *pgxpool.Pool) *ForensicsJobStore {
	return &ForensicsJobStore{pool: pool}
}

// ExpireStale は、olderThan を過ぎても結果が返らないジョブを失敗にします
// （理由は error_msg）。畳んだ件数を返します。期限は、pending なら作った時刻
// から、running なら端末へ送り出した時刻（started_at）から数えます —— 端末が
// 止まっている間に作ったジョブが、戻ってすぐ送り出されたのに取得の途中で
// 期限切れになり、結果を捨てないように。
//
// 結果が返らないジョブは、以前は pending のまま残り続けた —— 結果を返せない
// 古い端末へ送ったもの、ingestion の再起動で落ちた指示、端末が止まっている
// 間に作ったもの。画面からは「まだ取得中」と区別がつかなかった。
func (s *ForensicsJobStore) ExpireStale(ctx context.Context, olderThan time.Duration) (int64, error) {
	reason := fmt.Sprintf("timeout: 端末から %s 以内に結果が返りませんでした"+
		"（端末が止まっている・古い版で結果を返せない・指示が途中で失われた）", olderThan)
	tag, err := s.pool.Exec(ctx, `
		UPDATE forensics_jobs
		   SET status = 'failed', error_msg = $2, completed_at = NOW()
		 WHERE (status = 'pending' AND created_at < NOW() - make_interval(secs => $1))
		    OR (status = 'running' AND COALESCE(started_at, created_at) < NOW() - make_interval(secs => $1))`,
		olderThan.Seconds(), reason)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
