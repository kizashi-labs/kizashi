package correlation

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// covPool connects to TEST_DATABASE_URL (the migrated schema), skipping when
// unset so pure-logic runs stay green. Drives the DB-backed incident reader
// (GetIncidents → fetchIncidentsFromDB) plus the in-memory rule/stat accessors.
func covPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping correlation coverage tests")
	}
	pool, err := pgxpool.New(context.Background(), url)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestEngine_IncidentsAndStats_DB(t *testing.T) {
	pool := covPool(t)
	e := NewEngine(pool)
	ctx := context.Background()

	// Seed a correlation incident (with the correlation-only columns added by
	// migration 323) and read it back — proving fetchIncidentsFromDB works.
	if _, err := pool.Exec(ctx,
		`INSERT INTO incidents (id, title, description, severity, status,
		     alert_ids, agent_ids, mitre_tactic, mitre_tech, correlation_rule_id)
		 VALUES (gen_random_uuid(), 'cov-corr-inc', 'd', 7, 'open',
		     '{}', '{}', 'TA0001', 'T1059', 'cov-rule')`); err != nil {
		t.Fatalf("seed incident: %v", err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(ctx, "DELETE FROM incidents WHERE title='cov-corr-inc'") })

	incs, err := e.GetIncidents(ctx, 50)
	if err != nil {
		t.Fatalf("GetIncidents: %v", err)
	}
	found := false
	for _, inc := range incs {
		if inc.Title == "cov-corr-inc" {
			found = true
		}
	}
	if !found {
		t.Fatalf("seeded correlation incident not returned by GetIncidents")
	}
	_ = e.GetStats()
	_ = e.ListRules()
	if _, ok := e.GetIncidentByID("does-not-exist"); ok {
		t.Fatalf("GetIncidentByID should miss for unknown id")
	}
}

// mitre_tactic / mitre_tech が NULL の行が 1 件あるだけで、相関インシデントの
// 一覧（GET /api/v1/admin/incidents）が丸ごと 500 になっていた（#1198）。
//
// NULL を書くのは API のインシデント作成（store.IncidentStore.Insert）と
// cmd/seed で、どちらも列を省いている。読む側は Go の string へスキャンして
// いたので NULL で落ち、しかも pgx は失敗した Scan を rows に記録するため、
// `continue` で飛ばしたつもりでもループ後の rows.Err() が同じエラーを返して
// いた（1 行飛ばすのではなく、全部落ちる）。
func TestIncidentsWithoutATacticDoNotBreakTheList(t *testing.T) {
	pool := covPool(t)
	e := NewEngine(pool)
	ctx := context.Background()

	for _, q := range []string{
		// API の作成経路と同じ列だけ（mitre_* を省く）
		`INSERT INTO incidents (title, description, severity, status)
		 VALUES ('cov-null-tactic-omitted', 'd', 5, 'open')`,
		// 明示的な NULL（古い行・手で入れた行）
		`INSERT INTO incidents (title, description, severity, status, mitre_tactic, mitre_tech)
		 VALUES ('cov-null-tactic-explicit', 'd', 5, 'open', NULL, NULL)`,
		// description も NULL 可（010）。Go の経路は書かないが、手で入れた行や
		// 将来の経路で入ると、同じく一覧全体が落ちる。
		`INSERT INTO incidents (title, description, severity, status)
		 VALUES ('cov-null-tactic-nodesc', NULL, 5, 'open')`,
		// created_at / updated_at も NULL 可（010 は DEFAULT NOW() だけ）。
		`INSERT INTO incidents (title, description, severity, status, created_at, updated_at)
		 VALUES ('cov-null-tactic-notime', 'd', 5, 'open', NULL, NULL)`,
	} {
		if _, err := pool.Exec(ctx, q); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, "DELETE FROM incidents WHERE title LIKE 'cov-null-tactic-%'")
	})

	// 書く側: 列を省いた INSERT には既定値 '' が入る（migration 492）
	var omittedIsNull bool
	if err := pool.QueryRow(ctx,
		`SELECT mitre_tactic IS NULL FROM incidents WHERE title = 'cov-null-tactic-omitted'`,
	).Scan(&omittedIsNull); err != nil {
		t.Fatalf("read back: %v", err)
	}
	if omittedIsNull {
		t.Errorf("列を省いた INSERT の mitre_tactic が NULL（migration 492 の既定値 '' が効いていない）")
	}

	incs, err := e.GetIncidents(ctx, 500)
	if err != nil {
		t.Fatalf("GetIncidents: %v（NULL の行 1 件で一覧が丸ごと落ちている）", err)
	}
	seen := map[string]*Incident{}
	for _, inc := range incs {
		seen[inc.Title] = inc
	}
	for _, title := range []string{"cov-null-tactic-omitted", "cov-null-tactic-explicit", "cov-null-tactic-nodesc", "cov-null-tactic-notime"} {
		inc, ok := seen[title]
		if !ok {
			t.Errorf("%s が一覧に無い（NULL の行を黙って落としている）", title)
			continue
		}
		if inc.MITRETactic != "" || inc.MITRETech != "" {
			t.Errorf("%s: tactic=%q tech=%q, want 空文字", title, inc.MITRETactic, inc.MITRETech)
		}
		if title == "cov-null-tactic-nodesc" && inc.Description != "" {
			t.Errorf("%s: description=%q, want 空文字", title, inc.Description)
		}
		if title == "cov-null-tactic-notime" && (!inc.CreatedAt.IsZero() || !inc.UpdatedAt.IsZero()) {
			t.Errorf("%s: created_at=%v updated_at=%v, want 零値", title, inc.CreatedAt, inc.UpdatedAt)
		}
	}
}
