package store

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 隔離・解除の記録は、端末の報告が操作と一致したときに完了になる (#670)。
//
// 以前は送出した時点の dispatched のまま、端末から完了が返る経路が無く、
// ExpireStale で timeout になって終わっていた。解除がハートビートの自己復旧で
// 32 分後に効いても（2026-08-05 実測）、記録は「効いたか分からない」のまま。

func containmentPool(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL が無いので skip します（これは合格ではありません）")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	var agentID string
	if err := pool.QueryRow(context.Background(), `
		INSERT INTO agents (id, hostname, os_type, status, last_seen)
		VALUES (gen_random_uuid(), 'containment-observed', 'windows', 'online', NOW())
		RETURNING id::text`).Scan(&agentID); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = pool.Exec(ctx, `DELETE FROM response_actions WHERE agent_id = $1`, agentID)
		_, _ = pool.Exec(ctx, `DELETE FROM agents WHERE id = $1`, agentID)
	})
	return pool, agentID
}

func seedAction(t *testing.T, pool *pgxpool.Pool, agentID, actionType, status string, ageSec int) string {
	t.Helper()
	var id string
	if err := pool.QueryRow(context.Background(), `
		INSERT INTO response_actions (agent_id, action_type, executed_by, status_text, error_msg, executed_at)
		VALUES ($1, $2, 'test', $3, CASE WHEN $3 = 'timeout' THEN '結果が返らないまま期限切れになりました' END,
		        NOW() - make_interval(secs => $4))
		RETURNING id::text`, agentID, actionType, status, ageSec).Scan(&id); err != nil {
		t.Fatalf("seed %s/%s: %v", actionType, status, err)
	}
	return id
}

func statusOf(t *testing.T, pool *pgxpool.Pool, id string) (string, *string) {
	t.Helper()
	var st string
	var msg *string
	if err := pool.QueryRow(context.Background(),
		`SELECT status_text, error_msg FROM response_actions WHERE id = $1`, id).Scan(&st, &msg); err != nil {
		t.Fatalf("read %s: %v", id, err)
	}
	return st, msg
}

func TestAnUnisolateIsConfirmedWhenTheEndpointReportsItIsNoLongerIsolated(t *testing.T) {
	pool, agent := containmentPool(t)
	ctx := context.Background()
	iso := seedAction(t, pool, agent, "isolate", StatusSuccess, 3600)
	un := seedAction(t, pool, agent, "unisolate", StatusDispatched, 60)

	// 端末はまだ隔離中と報告 → 解除は効いていない
	if ok, err := ConfirmContainmentObserved(ctx, pool, agent, true); err != nil || ok {
		t.Fatalf("隔離中の報告で解除を完了にした (ok=%v err=%v)", ok, err)
	}
	if st, _ := statusOf(t, pool, un); st != StatusDispatched {
		t.Fatalf("解除 = %s, want dispatched のまま", st)
	}

	// 隔離していないと報告 → 解除が効いた
	if ok, err := ConfirmContainmentObserved(ctx, pool, agent, false); err != nil || !ok {
		t.Fatalf("解除を完了にしていない (ok=%v err=%v)", ok, err)
	}
	if st, _ := statusOf(t, pool, un); st != StatusSuccess {
		t.Errorf("解除 = %s, want success", st)
	}
	if st, _ := statusOf(t, pool, iso); st != StatusSuccess {
		t.Errorf("古い隔離の行に触れている: %s", st)
	}
	// 2 回目は何もしない
	if ok, _ := ConfirmContainmentObserved(ctx, pool, agent, false); ok {
		t.Error("完了済みの行をもう一度完了にした")
	}
}

// 期限切れ（timeout）の後で効いた解除は、状態を書き換えずに「いつ反映を
// 確認したか」を書き足す（ingestion.applyCommandAcks と同じく、終了状態は
// 上書きしない）。#670 の実例（32 分後に反映）はこちらに当たる。
func TestALateUnisolateAfterTimeoutRecordsWhenItTookEffect(t *testing.T) {
	pool, agent := containmentPool(t)
	ctx := context.Background()
	un := seedAction(t, pool, agent, "unisolate", StatusTimeout, 1900)
	if ok, err := ConfirmContainmentObserved(ctx, pool, agent, false); err != nil || !ok {
		t.Fatalf("期限切れの解除に反映を書き足していない (ok=%v err=%v)", ok, err)
	}
	st, msg := statusOf(t, pool, un)
	if st != StatusTimeout {
		t.Errorf("status=%s, want timeout のまま（終了状態は上書きしない）", st)
	}
	if msg == nil || !strings.Contains(*msg, "期限切れ") || !strings.Contains(*msg, "端末の報告で反映を確認") {
		t.Errorf("error_msg=%v, want 元の期限切れの文言 + 反映を確認した時刻", msg)
	}
	// 2 回目は書き足さない
	if ok, _ := ConfirmContainmentObserved(ctx, pool, agent, false); ok {
		t.Error("反映の確認を二重に書き足した")
	}
}

// 最新の隔離系アクションだけが対象。古い timeout を、後の別の操作の結果で
// 成功に書き換えない。
func TestOnlyTheLatestContainmentActionIsConfirmed(t *testing.T) {
	pool, agent := containmentPool(t)
	oldUn := seedAction(t, pool, agent, "unisolate", StatusTimeout, 7200)
	seedAction(t, pool, agent, "isolate", StatusDispatched, 60)

	// 最新は isolate。隔離していない報告では何も完了にしない
	if ok, _ := ConfirmContainmentObserved(context.Background(), pool, agent, false); ok {
		t.Fatal("最新が隔離なのに、古い解除を完了にした")
	}
	if st, _ := statusOf(t, pool, oldUn); st != StatusTimeout {
		t.Errorf("古い解除 = %s, want timeout のまま", st)
	}
}

// 送出に失敗した行・抑止した行は対象外。抑止は「最新」の判定からも外す。
func TestFailedAndSuppressedActionsAreNotConfirmed(t *testing.T) {
	pool, agent := containmentPool(t)
	failed := seedAction(t, pool, agent, "isolate", StatusFailure, 120)
	seedAction(t, pool, agent, "isolate", "suppressed", 30)
	if ok, _ := ConfirmContainmentObserved(context.Background(), pool, agent, true); ok {
		t.Fatal("送出に失敗した隔離を完了にした")
	}
	if st, _ := statusOf(t, pool, failed); st != StatusFailure {
		t.Errorf("失敗した隔離 = %s, want failure のまま", st)
	}
}
