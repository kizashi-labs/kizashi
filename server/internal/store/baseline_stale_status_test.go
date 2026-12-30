package store

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ベースラインを作り直す BaselineRebuilder は、直近7日以内に見えた端末しか
// 対象にしません。対象から外れた端末の行は最後の状態のまま固定されるので、
// そのまま返すと **当時の「異常検知」が何か月も赤いまま残ります**。
// 検証EC2 では 2026-07-18 に凍った端末が 9 月の画面で赤バッジを出していました。
//
// この検査は、更新されなくなった端末の状態が 'stale' として返ること、
// そして生きている端末はそのままの状態で返ることを見ます。
func TestListBaselinesMarksUnrebuiltAgentsStale(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping DB integration tests")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	// t.Cleanup で閉じます。defer で閉じると、下の t.Cleanup（テスト用の行を
	// 消す処理）が動くころにはプールが閉じており、後片付けが黙って失敗します。
	// Cleanup は後入れ先出しなので、先に登録した Close が最後に走ります。
	t.Cleanup(pool.Close)

	s := NewBehavioralBaselineStore(pool)

	// last_seen / status の組み合わせごとに1台ずつ作ります。
	cases := []struct {
		hostname   string
		lastSeen   string // interval
		agentState string
		want       string
	}{
		{"baseline-stale-old", "40 days", "offline", "stale"},
		{"baseline-stale-recent", "1 day", "offline", "anomalous"},
		// last_seen は古くても online なら再構築の対象です(rebuilder と同条件)。
		{"baseline-stale-online", "40 days", "online", "anomalous"},
	}

	ids := make(map[string]string, len(cases))
	for _, c := range cases {
		var id string
		if err := pool.QueryRow(ctx, `
			INSERT INTO agents (hostname, os_type, status, last_seen)
			VALUES ($1, 'linux', $2, NOW() - $3::interval)
			RETURNING id::text
		`, c.hostname, c.agentState, c.lastSeen).Scan(&id); err != nil {
			t.Fatalf("テスト用エージェント %s を作れませんでした: %v", c.hostname, err)
		}
		ids[c.hostname] = id
		t.Cleanup(func() {
			_, _ = pool.Exec(context.Background(), `DELETE FROM agents WHERE id = $1::uuid`, id)
		})

		if _, err := pool.Exec(ctx, `
			INSERT INTO agent_behavioral_baselines
				(agent_id, baseline_status, learning_started, data_points_collected,
				 last_updated, anomaly_count, confidence_score)
			VALUES ($1::uuid, 'anomalous', NOW() - INTERVAL '60 days', 1000,
			        NOW() - INTERVAL '60 days', 20, 100)
		`, id); err != nil {
			t.Fatalf("テスト用ベースライン %s を作れませんでした: %v", c.hostname, err)
		}
	}

	all, err := s.ListAll(ctx)
	if err != nil {
		t.Fatalf("ListAll: %v", err)
	}
	got := make(map[string]string, len(all))
	for _, b := range all {
		got[b.ID] = b.BaselineStatus
	}

	for _, c := range cases {
		id := ids[c.hostname]
		if got[id] != c.want {
			t.Errorf("%s (last_seen=-%s, status=%s): baseline_status=%q（期待 %q）",
				c.hostname, c.lastSeen, c.agentState, got[id], c.want)
		}

		one, err := s.GetByAgentID(ctx, id)
		if err != nil {
			t.Fatalf("GetByAgentID(%s): %v", c.hostname, err)
		}
		// 一覧と個別で違う状態を返すと、一覧で「更新停止」の端末を開いた先が
		// 「異常検知」になります。
		if one.BaselineStatus != c.want {
			t.Errorf("%s: GetByAgentID は %q を返しました（一覧は %q、期待 %q）",
				c.hostname, one.BaselineStatus, got[id], c.want)
		}
	}
}
