package scheduler

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// 「長時間オフライン」の通知は、1 回の停止につき 1 件。
//
// 以前は重複の照合が一度も当たらず、cleanup が動くたび（api の起動のたび）に
// 止まっている端末の台数分が増えていた。
func TestExtendedOfflineIsAlertedOncePerOutage(t *testing.T) {
	pool := schedulerTestPool(t)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	marker := fmt.Sprintf("outage-%d", time.Now().UnixNano())
	insert := func(host string) (id string) {
		t.Helper()
		if err := pool.QueryRow(ctx, `INSERT INTO agents (hostname, os_type, status, last_seen)
			VALUES ($1, 'linux', 'offline', NOW() - INTERVAL '3 days') RETURNING id::text`, host).Scan(&id); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_, _ = pool.Exec(ctx, `DELETE FROM alerts WHERE agent_id = $1::uuid`, id)
			_, _ = pool.Exec(ctx, `DELETE FROM agents WHERE id = $1::uuid`, id)
		})
		return id
	}
	// 名前が片方の一部になっている 2 台。ホスト名の部分一致で数えると取り違える。
	id, other := insert(marker), insert(marker+"-2")
	d := NewDeadAgentCleanup(pool, nil)
	check := func(agentID string, want int, when string) {
		t.Helper()
		d.cleanup(ctx)
		var n int
		if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM alerts
			WHERE agent_id = $1::uuid AND source = 'dead_agent_cleanup'`, agentID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Errorf("%s: 通知が %d 件です, want %d", when, n, want)
		}
	}

	check(id, 1, "止まって最初の回")
	check(id, 1, "同じ停止の 2 回目（再起動）")
	check(other, 1, "名前の似た別の端末")

	exec(`UPDATE alerts SET created_at = NOW() - INTERVAL '2 days' WHERE agent_id = $1::uuid`, id)
	check(id, 1, "通知から 24 時間を過ぎた回")
	exec(`UPDATE alerts SET status = 'resolved' WHERE agent_id = $1::uuid`, id)
	check(id, 1, "人が閉じた後の回")

	// 別の種類のアラートがあっても、オフラインの通知は出る。
	exec(`UPDATE alerts SET source = 'other' WHERE agent_id = $1::uuid`, other)
	check(other, 1, "別の種類のアラートだけがある端末")

	// いったん戻って（通知より後に連絡があって）、また 24 時間以上止まった。
	exec(`UPDATE agents SET last_seen = NOW() - INTERVAL '30 hours' WHERE id = $1::uuid`, id)
	check(id, 2, "復帰した後の次の停止")
	check(id, 2, "次の停止の 2 回目")
}
