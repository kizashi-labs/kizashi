package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
	"github.com/google/uuid"
)

// AlertExistsNear（台帳 P5-25: server-detect と api の待機系が同じ事象を 2 本
// 書かないための照合）が、発生時刻・題名・経路で正しく引くこと。
//
// **この検査は DB が無いと skip します。** CI の Server Tests は DB 付きで回る。
func TestAlertExistsNear(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()
	pool := db.Pool()

	agent := uuid.NewString()
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM alerts WHERE agent_id = $1::uuid`, agent)
		_, _ = pool.Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, agent)
	})
	if _, err := pool.Exec(ctx, `
		INSERT INTO agents (id, hostname, os_type, status, enrolled_at, updated_at)
		VALUES ($1::uuid, 'alert-near', 'windows', 'online', NOW(), NOW())`, agent); err != nil {
		t.Fatalf("seed agent: %v", err)
	}

	// 発生は 3 時間前、書いたのは今（server-detect が溜まりを流し直した形）。
	eventAt := time.Now().Add(-3 * time.Hour).UTC().Truncate(time.Second)
	const title = "[HEURISTIC] ブルートフォースの疑い: アカウント 'administrator' に5分内で多数のログイン失敗"
	if _, err := pool.Exec(ctx, `
		INSERT INTO alerts (agent_id, title, description, severity, status, source, event_time)
		VALUES ($1::uuid, $2, '探索: T1033, T1057', 7, 'open', 'stateful_standby', $3)`, agent, title, eventAt); err != nil {
		t.Fatalf("seed alert: %v", err)
	}

	cases := []struct {
		name   string
		title  string
		desc   string
		source string
		at     time.Time
		want   bool
	}{
		{"同じ事象（経路を問わない）", title, "", "", eventAt.Add(2 * time.Minute), true},
		{"説明文も一致", title, "探索: T1033, T1057", "", eventAt, true},
		{"説明文が違う（技法の集合が広がった）", title, "探索: T1033, T1057, T1082", "", eventAt, false},
		{"同じ事象（待機系の行を名指し）", title, "", "stateful_standby", eventAt.Add(-4 * time.Minute), true},
		{"経路が違う", title, "", "heuristic", eventAt, false},
		{"題名が違う", title + "x", "", "", eventAt, false},
		{"窓の外", title, "", "", eventAt.Add(11 * time.Minute), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := store.AlertExistsNear(ctx, pool, agent, c.title, c.desc, c.source, c.at, 10*time.Minute)
			if err != nil {
				t.Fatalf("AlertExistsNear: %v", err)
			}
			if got != c.want {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}

	// event_time が無い行は created_at で比べる。
	const title2 = "[HEURISTIC] ポートスキャン検知"
	if _, err := pool.Exec(ctx, `
		INSERT INTO alerts (agent_id, title, description, severity, status, source)
		VALUES ($1::uuid, $2, '', 6, 'open', 'heuristic')`, agent, title2); err != nil {
		t.Fatalf("seed alert2: %v", err)
	}
	got, err := store.AlertExistsNear(ctx, pool, agent, title2, "", "", time.Now(), 10*time.Minute)
	if err != nil || !got {
		t.Fatalf("event_time の無い行を created_at で引けない: got=%v err=%v", got, err)
	}
}
