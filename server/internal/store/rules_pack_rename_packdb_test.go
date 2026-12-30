//go:build packdb

package store_test

// Run against any PostgreSQL 16 (TimescaleDB not required):
//
//	EDR_PACK_TEST_DB_URL=postgres://… go test -tags packdb ./internal/store/ -run TestUpsertPackRule
//
// A separate tag from `integration` on purpose: that file set needs a Docker
// testcontainer, and does not compile at the moment (integration_test.go uses a
// testcontainers option the pinned version no longer has), which would take this
// test down with it.

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/rulepack"
	"github.com/edr-platform/server/internal/store"
)

// packTestDB connects to EDR_PACK_TEST_DB_URL and creates, in a schema of its
// own, the columns of rules that UpsertPackRule touches plus migration 449's
// partial unique index. The full migration set needs TimescaleDB; this does not.
func packTestDB(t *testing.T) *store.DB {
	t.Helper()
	url := os.Getenv("EDR_PACK_TEST_DB_URL")
	if url == "" {
		t.Skip("EDR_PACK_TEST_DB_URL is not set")
	}
	ctx := context.Background()
	schema := "packtest_" + strings.ToLower(strings.ReplaceAll(t.Name(), "/", "_"))
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	db, err := store.Connect(ctx, url+sep+"search_path="+schema)
	if err != nil {
		t.Fatalf("store.Connect: %v", err)
	}
	t.Cleanup(db.Close)
	for _, q := range []string{
		`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE`,
		`CREATE SCHEMA ` + schema,
		`CREATE TABLE ` + schema + `.rules (
			id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
			pack_key text, name text NOT NULL, type text NOT NULL,
			platform text[] NOT NULL, severity int NOT NULL, content text NOT NULL,
			description text, source text, mitre_tags text[], ref_links text[], tags text[],
			enabled boolean NOT NULL DEFAULT true,
			auto_isolate boolean DEFAULT false, auto_kill boolean DEFAULT false,
			auto_quarantine boolean DEFAULT false, compiled bytea,
			tenant_id uuid, -- 段階 2: NULL は共有。パックが名前で引き取るのは共有の行だけ
			created_at timestamptz DEFAULT now(), updated_at timestamptz DEFAULT now())`,
		`CREATE UNIQUE INDEX ON ` + schema + `.rules (pack_key) WHERE pack_key IS NOT NULL`,
	} {
		if _, err := db.Pool().Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	t.Cleanup(func() { _, _ = db.Pool().Exec(context.Background(), `DROP SCHEMA IF EXISTS `+schema+` CASCADE`) })
	return db
}

type packRow struct {
	id, packKey, name string
	enabled           bool
}

func packRowsNamed(t *testing.T, db *store.DB, names ...string) []packRow {
	t.Helper()
	rows, err := db.Pool().Query(context.Background(),
		`SELECT id::text, coalesce(pack_key,''), name, enabled FROM rules WHERE name = ANY($1) ORDER BY name, id`, names)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	defer rows.Close()
	var out []packRow
	for rows.Next() {
		var r packRow
		if err := rows.Scan(&r.id, &r.packKey, &r.name, &r.enabled); err != nil {
			t.Fatalf("scan: %v", err)
		}
		out = append(out, r)
	}
	return out
}

func behavioralRule(name string, prev ...string) rulepack.Rule {
	return rulepack.Rule{
		Name: name, Type: "behavioral", Platform: []string{"linux", "windows"}, Severity: 7,
		Content:     "window: 60s\nthreshold: 5\nevent_type: auth\nfield: action\nvalue: failed\ngroup_by: source_ip\n",
		RenamedFrom: prev,
	}
}

// A rename must not leave the old row behind. Loading never removes rows and
// pack_key is built from the name, so before renamed_from the old row stayed
// enabled and kept firing under the old name next to the new one (the reason
// "SSH ブルートフォース検知" could not simply be renamed, 2026-11-03).
func TestUpsertPackRuleRename(t *testing.T) {
	db := packTestDB(t)
	rs := store.NewRuleStore(db)
	ctx := context.Background()
	const oldName, newName = "zz-rename-old", "zz-rename-new"

	t.Run("pack row is renamed in place", func(t *testing.T) {
		if _, err := rs.UpsertPackRule(ctx, "zzpack/"+oldName, behavioralRule(oldName)); err != nil {
			t.Fatal(err)
		}
		before := packRowsNamed(t, db, oldName)
		inserted, err := rs.UpsertPackRule(ctx, "zzpack/"+newName, behavioralRule(newName, oldName))
		if err != nil {
			t.Fatal(err)
		}
		if inserted {
			t.Error("rename counted as an insert")
		}
		got := packRowsNamed(t, db, oldName, newName)
		if len(got) != 1 || got[0].name != newName || got[0].packKey != "zzpack/"+newName || !got[0].enabled {
			t.Fatalf("rows after rename = %+v", got)
		}
		if got[0].id != before[0].id {
			t.Errorf("id changed %s → %s; alerts would lose their rule", before[0].id, got[0].id)
		}
		// Loading the same pack again is a no-op.
		if _, err := rs.UpsertPackRule(ctx, "zzpack/"+newName, behavioralRule(newName, oldName)); err != nil {
			t.Fatal(err)
		}
		if n := len(packRowsNamed(t, db, oldName, newName)); n != 1 {
			t.Errorf("reload left %d rows", n)
		}
	})

	t.Run("migration row under the old name is adopted", func(t *testing.T) {
		const o, n = "zz-mig-old", "zz-mig-new"
		if _, err := db.Pool().Exec(ctx, `INSERT INTO rules (name, type, platform, severity, content, enabled)
			VALUES ($1, 'behavioral', ARRAY['linux'], 7, 'x', true)`, o); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.UpsertPackRule(ctx, "zzpack/"+n, behavioralRule(n, o)); err != nil {
			t.Fatal(err)
		}
		got := packRowsNamed(t, db, o, n)
		if len(got) != 1 || got[0].name != n || got[0].packKey != "zzpack/"+n {
			t.Fatalf("rows = %+v", got)
		}
	})

	t.Run("old copy next to an existing new row is disabled", func(t *testing.T) {
		const o, n = "zz-both-old", "zz-both-new"
		for _, nm := range []string{o, n} {
			if _, err := rs.UpsertPackRule(ctx, "zzpack/"+nm, behavioralRule(nm)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := rs.UpsertPackRule(ctx, "zzpack/"+n, behavioralRule(n, o)); err != nil {
			t.Fatal(err)
		}
		for _, r := range packRowsNamed(t, db, o, n) {
			if want := r.name == n; r.enabled != want {
				t.Errorf("%s enabled=%v, want %v", r.name, r.enabled, want)
			}
		}
	})
}

// テナントのルールは、パックと同じ名前でもパックに引き取られない（段階 2）。引き取ると
// テナントの行がパックの中身で上書きされ、持ち主のテナントにしか当たらなくなる。同じ名前の
// 共有の行が別にあっても「名前が 2 行に当たる」とパックの読み込みが断られてはいけない。
func TestUpsertPackRuleLeavesTenantRulesAlone(t *testing.T) {
	db := packTestDB(t)
	rs := store.NewRuleStore(db)
	ctx := context.Background()
	const name = "zz-tenant-same-name"
	tenant := "11111111-2222-3333-4444-555555555555"
	if _, err := db.Pool().Exec(ctx, `INSERT INTO rules (name, type, platform, severity, content, enabled, tenant_id)
		VALUES ($1, 'behavioral', ARRAY['linux'], 3, 'tenant-content', true, $2)`, name, tenant); err != nil {
		t.Fatal(err)
	}
	// 移行が入れた共有の行（パックが引き取るべきもの）も同じ名前で 1 つ。
	if _, err := db.Pool().Exec(ctx, `INSERT INTO rules (name, type, platform, severity, content, enabled)
		VALUES ($1, 'behavioral', ARRAY['linux'], 7, 'x', true)`, name); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.UpsertPackRule(ctx, "zzpack/"+name, behavioralRule(name)); err != nil {
		t.Fatalf("同名のテナントのルールがあるとパックが読めません: %v", err)
	}
	var tenantPackKey, tenantContent string
	if err := db.Pool().QueryRow(ctx,
		`SELECT coalesce(pack_key,''), content FROM rules WHERE tenant_id = $1`, tenant).Scan(&tenantPackKey, &tenantContent); err != nil {
		t.Fatal(err)
	}
	if tenantPackKey != "" || tenantContent != "tenant-content" {
		t.Errorf("テナントのルールがパックに引き取られました: pack_key=%q content=%q", tenantPackKey, tenantContent)
	}
	var sharedPackKey string
	if err := db.Pool().QueryRow(ctx,
		`SELECT coalesce(pack_key,'') FROM rules WHERE tenant_id IS NULL AND name = $1`, name).Scan(&sharedPackKey); err != nil {
		t.Fatal(err)
	}
	if sharedPackKey != "zzpack/"+name {
		t.Errorf("共有の行が引き取られていません: pack_key=%q", sharedPackKey)
	}
}
