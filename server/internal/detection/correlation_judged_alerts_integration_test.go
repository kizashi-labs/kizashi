//go:build integration

package detection

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// 人が片付けたアラートだけから、相関インシデントを作り直さないこと。
//
// 実測 (2026-12-31、検証 EC2): 02:22Z に人がインシデントを閉じ、02:27Z に同じ端末で
// 次が作られた。構成アラートはその時点で全部 false_positive か resolved だった。
//
// 判定は SQL の述語そのものなので、実データベースに当てて runOnce ごと測る。
func TestCorrelationIgnoresAlertsPeopleAlreadyJudged(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		t.Skip("DATABASE_URL not set — skipping correlation judged-alerts test")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Skipf("cannot connect to DATABASE_URL: %v", err)
	}
	t.Cleanup(pool.Close)
	if err := pool.Ping(ctx); err != nil {
		t.Skipf("DB ping failed: %v", err)
	}

	// into は同じ並びの中の統合先の番号（1 始まり。0 は統合されていない）。
	type alert struct {
		status string
		into   int
	}
	cases := []struct {
		name   string
		alerts []alert
		want   int   // 作られるインシデントの数
		linked []int // 紐付くはずのアラート（1 始まり）。want=1 のときだけ見る
	}{
		{"全部が誤検知なら作らない",
			[]alert{{"false_positive", 0}, {"false_positive", 0}, {"false_positive", 0}, {"false_positive", 0}}, 0, nil},
		{"誤検知と解決済みだけなら作らない（実際に起きた形）",
			[]alert{{"false_positive", 0}, {"resolved", 0}, {"resolved", 0}, {"resolved", 0}}, 0, nil},
		{"誤検知の代表に統合された写しは数えない",
			[]alert{{"false_positive", 0}, {"resolved", 1}, {"resolved", 1}, {"resolved", 1}, {"open", 0}}, 0, nil},
		{"誤検知を除くと閾値に届かなければ作らない",
			[]alert{{"open", 0}, {"open", 0}, {"false_positive", 0}, {"false_positive", 0}}, 0, nil},
		{"未対応が閾値以上なら従来どおり作る",
			[]alert{{"open", 0}, {"investigating", 0}, {"open", 0}}, 1, []int{1, 2, 3}},
		{"未対応で作るときも誤検知は紐付けない",
			[]alert{{"open", 0}, {"open", 0}, {"open", 0}, {"false_positive", 0}}, 1, []int{1, 2, 3}},
		{"解決済みの前段に続きが来たら、前段ごと束ねる",
			[]alert{{"resolved", 0}, {"resolved", 0}, {"open", 0}}, 1, []int{1, 2, 3}},
		{"仕組みが閉じただけなら人は見ていないので作る",
			[]alert{{"auto_resolved", 0}, {"auto_resolved", 0}, {"auto_resolved", 0}}, 1, []int{1, 2, 3}},
		{"未対応の代表に統合された写しは従来どおり数える",
			[]alert{{"open", 0}, {"resolved", 1}, {"resolved", 1}}, 1, []int{1, 2, 3}},
		{"誤検知の代表から人が開き直した写しは、その行の状態で数える",
			[]alert{{"false_positive", 0}, {"open", 1}, {"open", 1}, {"open", 1}}, 1, []int{2, 3, 4}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			agent := uuid.NewString()
			t.Cleanup(func() {
				bg := context.Background()
				for _, q := range []string{
					`DELETE FROM correlation_groups WHERE agent_id = $1::text`,
					`DELETE FROM alerts WHERE agent_id = $1::uuid`,
					`DELETE FROM incidents WHERE title = 'case-reuse-test ' || $1::text`,
					`DELETE FROM agents WHERE id = $1::uuid`,
				} {
					if _, err := pool.Exec(bg, q, agent); err != nil {
						t.Errorf("後片付けに失敗しました: %v", err)
					}
				}
			})
			if _, err := pool.Exec(ctx,
				`INSERT INTO agents (id, hostname, os_type, status) VALUES ($1::uuid, $2, 'linux', 'online')`,
				agent, "corr-judged-"+agent[:8]); err != nil {
				t.Fatalf("端末を作れません: %v", err)
			}
			ids := make([]string, len(tc.alerts))
			for i, a := range tc.alerts {
				var into *string
				if a.into > 0 {
					into = &ids[a.into-1]
				}
				if err := pool.QueryRow(ctx, `
					INSERT INTO alerts (agent_id, severity, status, title, mitre_technique, merged_into)
					VALUES ($1::uuid, 7, $2, 'corr-judged', 'T1059', $3::uuid) RETURNING id::text`,
					agent, a.status, into).Scan(&ids[i]); err != nil {
					t.Fatalf("アラートを置けません: %v", err)
				}
			}

			fake := &fakeIncidentCreator{pool: pool}
			NewCorrelationEngineWithConfig(pool, fake, 3, time.Hour).runOnce(ctx)

			// DB に他の試験の行が残っていても惑わされないよう、この端末の分だけ数える。
			var got int
			if err := pool.QueryRow(ctx,
				`SELECT COUNT(*) FROM correlation_groups WHERE agent_id = $1`, agent).Scan(&got); err != nil {
				t.Fatalf("ケースを数えられません: %v", err)
			}
			if got != tc.want {
				t.Fatalf("相関インシデント = %d 件, want %d", got, tc.want)
			}
			if tc.want == 0 {
				return
			}
			should := map[int]bool{}
			for _, n := range tc.linked {
				should[n] = true
			}
			for i, id := range ids {
				if fake.linkedIDs[id] != should[i+1] {
					t.Errorf("アラート %d（%s）の紐付け = %v, want %v",
						i+1, tc.alerts[i].status, fake.linkedIDs[id], should[i+1])
				}
			}
		})
	}
}
