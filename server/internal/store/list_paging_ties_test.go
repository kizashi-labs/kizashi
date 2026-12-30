package store_test

import (
	"context"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// 並び順が同点の行を、ページの境目で抜かしたり二度返したりしないこと。
//
// フィードの IOC・走査で見つかった脆弱性・まとめて書かれたアラートは時刻が同じに
// なり、ルールは重大度と名前が同じになりうる。並び順が一意でないと、PostgreSQL は
// LIMIT / OFFSET ごとに違う順で返してよく、全ページを読む利用者（SDK）が行を落とす。
// 件数（total）は合うので、落ちたことはどこにも出ない。
//
// 実測 (2026-12-24): 同じ時刻のアラート 45 件を 20 件ずつ読むと、返るのは 45 行だが
// 中身は 33 件だった。
func TestListPagesCoverTiedRowsExactlyOnce(t *testing.T) {
	db := covTestDB(t)
	ctx := store.WithSystemAccess(context.Background())
	pool := db.Pool()

	const rows, perPage = 95, 10
	mark := "tie-" + uuidNewStr()[:8]
	tenant, agent := uuidNewStr(), uuidNewStr()

	// 消す順は作る順の逆（外部キー）。
	for _, q := range []string{
		`DELETE FROM tenants WHERE id = '` + tenant + `'`,
		`DELETE FROM agents WHERE hostname = '` + mark + `'`,
		`DELETE FROM vulnerabilities WHERE title = '` + mark + `'`,
		`DELETE FROM incidents WHERE title = '` + mark + `'`,
		`DELETE FROM alerts WHERE title = '` + mark + `'`,
		`DELETE FROM rules WHERE name = '` + mark + `'`,
		`DELETE FROM ioc_entries WHERE description = '` + mark + `'`,
	} {
		t.Cleanup(func() {
			if _, err := pool.Exec(store.WithSystemAccess(context.Background()), q); err != nil {
				t.Errorf("片付けに失敗しました: %v", err)
			}
		})
	}

	// どの文も 1 回で全行を入れるので、時刻の既定値 now() が全行で同じになる。
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $2)`, []any{tenant, mark}},
		{`INSERT INTO agents (id, hostname, os_type, tenant_id) VALUES ($1, $2, 'linux', $3)`, []any{agent, mark, tenant}},
		{`INSERT INTO agents (hostname, os_type, tenant_id)
			SELECT $1, 'linux', $2 FROM generate_series(2, $3::int)`, []any{mark, tenant, rows}},
		{`INSERT INTO vulnerabilities (agent_id, cve_id, title, tenant_id)
			SELECT $1, 'CVE-2099-' || g, $2, $3 FROM generate_series(1, $4::int) g`, []any{agent, mark, tenant, rows}},
		{`INSERT INTO incidents (title, tenant_id) SELECT $1, $2 FROM generate_series(1, $3::int)`, []any{mark, tenant, rows}},
		{`INSERT INTO alerts (agent_id, severity, title, tenant_id)
			SELECT $1, 5, $2, $3 FROM generate_series(1, $4::int)`, []any{agent, mark, tenant, rows}},
		{`INSERT INTO rules (name, type, severity, content, enabled)
			SELECT $1, 'yara', 5, 'x', false FROM generate_series(1, $2::int)`, []any{mark, rows}},
		{`INSERT INTO ioc_entries (type, value, description, severity, is_active)
			SELECT 'domain', $1 || '-' || g || '.example.net', $1, 5, true FROM generate_series(1, $2::int) g`, []any{mark, rows}},
	} {
		if _, err := pool.Exec(ctx, q.sql, q.args...); err != nil {
			t.Fatalf("行を作れません: %v\n%s", err, q.sql)
		}
	}

	for name, page := range map[string]func(offset int) ([]string, int, error){
		"agents": func(offset int) ([]string, int, error) {
			got, total, err := store.NewAgentStore(db).ListAgents(ctx, store.AgentFilter{Search: mark, Limit: perPage, Offset: offset})
			return idsOf(got, func(r *store.AgentRow) string { return r.ID }), total, err
		},
		"alerts": func(offset int) ([]string, int, error) {
			got, total, err := store.NewAlertStore(db).ListAlerts(ctx, store.AlertFilter{Search: mark, Limit: perPage, Offset: offset})
			return idsOf(got, func(r *store.StoredAlert) string { return r.ID }), total, err
		},
		"incidents": func(offset int) ([]string, int, error) {
			got, total, err := store.NewIncidentStore(db).ListMatching(ctx, "", mark, perPage, offset)
			return idsOf(got, func(r *store.Incident) string { return r.ID }), total, err
		},
		"ioc": func(offset int) ([]string, int, error) {
			got, total, err := store.NewIOCStore(db).List(ctx, "", mark, false, perPage, offset)
			return idsOf(got, func(r *store.IOCEntry) string { return r.ID }), total, err
		},
		"rules": func(offset int) ([]string, int, error) {
			got, total, err := store.NewRuleStore(db).List(ctx, store.RuleFilter{Search: mark, Limit: perPage, Offset: offset})
			return idsOf(got, func(r *store.RuleRow) string { return r.ID }), total, err
		},
		"vulnerabilities": func(offset int) ([]string, int, error) {
			got, total, err := store.NewVulnStore(db).List(ctx, store.VulnFilter{Search: mark, Limit: perPage, Offset: offset})
			return idsOf(got, func(r *store.Vulnerability) string { return r.ID }), total, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			seen := map[string]bool{}
			for offset := 0; offset < rows; offset += perPage {
				ids, total, err := page(offset)
				if err != nil {
					t.Fatal(err)
				}
				if total != rows {
					t.Fatalf("total = %d, want %d", total, rows)
				}
				for _, id := range ids {
					seen[id] = true
				}
			}
			if len(seen) != rows {
				t.Errorf("%d 行のうち %d 行しか返りません（残りは重複）", rows, len(seen))
			}
		})
	}
}

func idsOf[T any](rows []T, id func(T) string) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = id(r)
	}
	return out
}
