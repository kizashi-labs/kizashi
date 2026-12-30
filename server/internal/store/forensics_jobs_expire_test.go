package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
	"github.com/google/uuid"
)

// 結果の返らないフォレンジックのジョブだけを失敗にすること。
// 以前は pending のまま残り続け、画面からは「まだ取得中」と区別がつかなかった。
func TestForensicsJobsThatNeverReturnAreFailed(t *testing.T) {
	db := covTestDB(t)
	pool := db.Pool()
	ctx := context.Background()
	agent := uuid.NewString()
	p := "fj-exp-" + uuid.NewString()[:6] + "-"
	jobs := map[string]struct {
		status  string
		age     time.Duration
		started time.Duration // 送り出してからの時間（0 は記録なし）
		want    string
	}{
		p + "old-pending": {"pending", 2 * time.Hour, 0, "failed"},
		p + "old-running": {"running", 2 * time.Hour, 90 * time.Minute, "failed"},
		// 記録の無い running（started_at を書く前の行）は作った時刻から数える。
		p + "old-running-unstamped": {"running", 2 * time.Hour, 0, "failed"},
		// 端末が止まっている間に作り、戻ってすぐ送り出したジョブは、取得の
		// 途中で畳まない（期限は送り出した時刻から数える）。
		p + "late-sent":   {"running", 2 * time.Hour, 10 * time.Minute, "running"},
		p + "old-done":    {"done", 2 * time.Hour, 0, "done"},
		p + "new-pending": {"pending", time.Minute, 0, "pending"},
	}
	for id, j := range jobs {
		if _, err := pool.Exec(ctx,
			`INSERT INTO forensics_jobs (id, agent_id, type, status, created_at, started_at)
			 VALUES ($1, $2, 'process_list', $3, NOW() - make_interval(secs => $4),
			         CASE WHEN $5::float8 > 0 THEN NOW() - make_interval(secs => $5) END)`,
			id, agent, j.status, j.age.Seconds(), j.started.Seconds()); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM forensics_jobs WHERE agent_id = $1`, agent)
	})

	n, err := store.NewForensicsJobStore(pool).ExpireStale(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if n < 3 {
		t.Fatalf("畳んだ件数 = %d, want >= 3", n)
	}
	for id, j := range jobs {
		var status, msg string
		if err := pool.QueryRow(ctx, `SELECT status, COALESCE(error_msg, '') FROM forensics_jobs WHERE id = $1`, id).Scan(&status, &msg); err != nil {
			t.Fatal(err)
		}
		if status != j.want {
			t.Errorf("%s: status = %q, want %q", id, status, j.want)
		}
		if j.want == "failed" && msg == "" {
			t.Errorf("%s: 失敗の理由が残っていません", id)
		}
	}
}
