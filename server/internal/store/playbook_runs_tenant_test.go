package store

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ListRuns は 2 段で引く（playbooks.go の注記）。1 段目は直近の窓だけ、
// 2 段目はテナントの側から引き直す。どちらの段で返しても
// 「自テナントの実行だけが、新しい順に、limit 件まで」であることを、
// 窓を小さくして両方の段を通して確かめる。
//
// 読む側は RLS を効かせるため edr_app で繋ぐ（appRolePool）。スーパーユーザーで
// 測ると方針が素通りし、テナントの絞りを検査できない。下準備（テナント・
// 端末・アラート・実行の行）は書き込みの方針に掛からないよう roundtripDB で作る。

func makeAlertFor(t *testing.T, pool *pgxpool.Pool, tenant, agent string) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := pool.Exec(tenantCtx(tenant),
		`INSERT INTO alerts (id, agent_id, severity, title, description, status)
		 VALUES ($1, $2, 5, 'pb-runs', 'd', 'open')`, id, agent); err != nil {
		t.Fatalf("アラートを作れません: %v", err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(tenantCtx(tenant), `DELETE FROM alerts WHERE id = $1`, id)
	})
	return id
}

func TestListRunsReturnsOnlyTheTenantsRunsFromEitherPhase(t *testing.T) {
	pool := roundtripDB(t)
	appPool := appRolePool(t)
	ctx := context.Background()
	mine := makeTenant(t, pool)
	other := makeTenant(t, pool)
	myAgent := makeAgent(t, pool, mine)
	otherAgent := makeAgent(t, pool, other)

	var pbID string
	if err := pool.QueryRow(ctx,
		`INSERT INTO playbooks (name) VALUES ('pb-runs-tenant') RETURNING id::text`).Scan(&pbID); err != nil {
		t.Fatalf("プレイブックを作れません: %v", err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, `DELETE FROM playbooks WHERE id = $1`, pbID) })

	base := time.Now().Add(-time.Hour)
	addRun := func(alertID string, at time.Time) {
		t.Helper()
		if _, err := pool.Exec(ctx,
			`INSERT INTO playbook_runs (playbook_id, alert_id, ran_at) VALUES ($1::uuid, $2, $3)`,
			pbID, alertID, at); err != nil {
			t.Fatalf("実行を記録できません: %v", err)
		}
	}

	// 古い順に: 自テナント 3 件、他テナント 10 件、uuid でない alert_id 1 件。
	// 自テナントの実行は「直近の窓」の外に押し出されている。
	var want []string
	for i := 0; i < 3; i++ {
		a := makeAlertFor(t, pool, mine, myAgent)
		addRun(a, base.Add(time.Duration(i)*time.Second))
		want = append([]string{a}, want...) // 新しい順
	}
	for i := 0; i < 10; i++ {
		addRun(makeAlertFor(t, pool, other, otherAgent), base.Add(time.Minute+time.Duration(i)*time.Second))
	}
	addRun("not-a-uuid", base.Add(2*time.Minute))

	s := &PlaybookStore{pool: appPool}
	check := func(name string, limit, window int, want []string) {
		t.Helper()
		got, err := s.listRuns(tenantCtx(mine), mine, pbID, limit, window)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(got) != len(want) {
			t.Fatalf("%s: %d 件（want %d）", name, len(got), len(want))
		}
		for i, r := range got {
			if r.AlertID != want[i] {
				t.Fatalf("%s: %d 件目が %s（want %s。自テナントの実行を新しい順に）", name, i, r.AlertID, want[i])
			}
		}
	}

	// 窓 5: 直近 5 件は他テナントと uuid でない 1 件だけ → 2 段目で引き直す。
	check("2 段目", 2, 5, want[:2])
	check("2 段目（limit が件数を超える）", 10, 5, want)
	// 窓が全件を覆う: 1 段目だけで終わる（件数の確認で窓が満杯でないと分かる）。
	check("1 段目で全件", 10, 100, want)
	// 1 段目で limit 件そろう: 自テナントの実行を最新にする。
	latest := makeAlertFor(t, pool, mine, myAgent)
	addRun(latest, base.Add(3*time.Minute))
	check("1 段目で足りる", 1, 5, []string{latest})

	// 他テナントからは自テナントの実行が見えないこと（逆向き）。
	got, err := s.listRuns(tenantCtx(other), other, pbID, 100, 5)
	if err != nil {
		t.Fatalf("他テナント: %v", err)
	}
	if len(got) != 10 {
		t.Fatalf("他テナント: %d 件（want 10）", len(got))
	}
	for _, r := range got {
		for _, m := range append(want, latest) {
			if r.AlertID == m {
				t.Fatalf("他テナントに自テナントの実行 %s が見えています", m)
			}
		}
	}
}
