package store

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
)

const defaultTenantID = "00000000-0000-0000-0000-000000000001"

// agentInTenant は tenant_id を明示して端末を作る。**makeAgent は使えない** ——
// agents.tenant_id の DEFAULT は既定テナントの定数で（app.tenant_id を読まない）、
// テナントの ctx で作っても既定テナントの端末になる。
func agentInTenant(t *testing.T, tenant string) string {
	t.Helper()
	pool := roundtripDB(t)
	id := uuid.NewString()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO agents (id, hostname, os_type, status, source, settings, tenant_id)
		 VALUES ($1, $2, 'linux', 'online', 'agent', '{}'::jsonb, $3)`,
		id, "at-"+id[:8], tenant); err != nil {
		t.Fatalf("端末を作れません: %v", err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM agents WHERE id = $1`, id) })
	return id
}

// systemCtx は検知エンジンと同じ名乗り（WithSystemAccess → app.tenant_id='system'）。
func systemCtx() context.Context { return WithSystemAccess(context.Background()) }

// 検知エンジン（'system' を名乗る）が SaveAlert で書いたアラートは、**端末のテナント**に
// 入ること（段階 0）。以前は列の DEFAULT が 'system' を既定テナントに読み替え、
// ほかのテナントの端末のアラートが既定テナントに入っていた。
func TestSaveAlertFromSystemLandsInAgentTenant(t *testing.T) {
	pool := roundtripDB(t)
	tenant := makeTenant(t, pool)
	agent := agentInTenant(t, tenant)

	s := (&AlertStore{pool: pool}).WithEncryptor(roundtripEncryptor(t, pool))
	id := uuid.NewString()
	a := &StoredAlert{
		ID: id, AgentID: agent, Severity: 8, Status: "open", Title: "tenant",
		RawEvent: json.RawMessage(`{"cmd":"id"}`),
	}
	if err := s.SaveAlert(systemCtx(), a); err != nil {
		t.Fatalf("保存できません: %v", err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM alerts WHERE id = $1`, id) })

	var got string
	if err := pool.QueryRow(context.Background(),
		`SELECT tenant_id::text FROM alerts WHERE id = $1`, id).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != tenant {
		t.Fatalf("alerts.tenant_id = %s, want 端末のテナント %s", got, tenant)
	}

	// 行のテナントで読めること。テナントを名乗らない書き手は今までどおり平文で書く
	// （暗号化の範囲は変えない）ので、行のテナントが変わっても読める。
	back, err := s.GetAlert(tenantCtx(tenant), id)
	if err != nil {
		t.Fatalf("端末のテナントで読めません: %v", err)
	}
	if string(back.RawEvent) != `{"cmd":"id"}` {
		t.Errorf("raw_event = %s, want 平文に戻ること", back.RawEvent)
	}
}

// 端末の無いアラートは今までどおり列の既定（'system' なら既定テナント）。
func TestSaveAlertWithoutAgentKeepsDefaultTenant(t *testing.T) {
	pool := roundtripDB(t)
	s := &AlertStore{pool: pool}
	id := uuid.NewString()
	if err := s.SaveAlert(systemCtx(), &StoredAlert{ID: id, Severity: 3, Status: "open", Title: "agentless"}); err != nil {
		t.Fatalf("保存できません: %v", err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM alerts WHERE id = $1`, id) })
	var got string
	if err := pool.QueryRow(context.Background(), `SELECT tenant_id::text FROM alerts WHERE id = $1`, id).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != defaultTenantID {
		t.Errorf("端末の無いアラートの tenant_id = %s, want 既定テナント", got)
	}
}

// TenantColumnDefaultSQL は列の DEFAULT（migration 452）の写し。**写しはずれる**ので、
// 同じ接続で列に任せた値と式の値を並べる。'system'・テナント名乗り・名乗りなしの 3 通り。
func TestTenantDefaultSQLMatchesColumnDefault(t *testing.T) {
	pool := roundtripDB(t)
	tenant := makeTenant(t, pool)
	for _, tc := range []struct {
		name string
		ctx  context.Context
	}{
		{"system", systemCtx()},
		{"tenant", tenantCtx(tenant)},
		{"none", context.Background()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, table := range []string{"alerts", "incidents"} {
				var colDefault string
				if err := pool.QueryRow(tc.ctx,
					`SELECT pg_get_expr(d.adbin, d.adrelid)
					   FROM pg_attrdef d JOIN pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
					  WHERE d.adrelid = $1::regclass AND a.attname = 'tenant_id'`, table).Scan(&colDefault); err != nil {
					t.Fatalf("%s.tenant_id の DEFAULT を読めません: %v", table, err)
				}
				var fromColumn, fromConst string
				if err := pool.QueryRow(tc.ctx,
					`SELECT (`+colDefault+`)::text, (`+TenantColumnDefaultSQL+`)::text`).Scan(&fromColumn, &fromConst); err != nil {
					t.Fatalf("%s: 式を評価できません: %v", table, err)
				}
				if fromColumn != fromConst {
					t.Errorf("%s.tenant_id の DEFAULT = %s、TenantColumnDefaultSQL = %s。"+
						"列の DEFAULT を変えたら alert_tenant.go の写しも変えること", table, fromColumn, fromConst)
				}
			}
		})
	}
}

// AlertTenantFromAgentSQL: 端末があればそのテナント、無ければ（NULL・存在しない id）列の既定。
func TestAlertTenantFromAgentSQL(t *testing.T) {
	pool := roundtripDB(t)
	tenant := makeTenant(t, pool)
	agent := agentInTenant(t, tenant)
	for _, tc := range []struct {
		name  string
		agent any
		want  string
	}{
		{"端末あり", agent, tenant},
		{"NULL", nil, defaultTenantID},
		{"存在しない端末", uuid.NewString(), defaultTenantID},
	} {
		var got string
		if err := pool.QueryRow(systemCtx(),
			`SELECT (`+AlertTenantFromAgentSQL("$1::uuid")+`)::text`, tc.agent).Scan(&got); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

// detection の相関は 'system' でインシデントを作る。InsertInTenant に端末のテナントを
// 渡せばそのテナントに、"" なら Insert と同じ列の既定に入ること。
func TestIncidentInsertInTenant(t *testing.T) {
	pool := roundtripDB(t)
	tenant := makeTenant(t, pool)
	s := &IncidentStore{pool: pool}
	for _, tc := range []struct {
		name, tenant, want string
	}{
		{"端末のテナント", tenant, tenant},
		{"空は列の既定", "", defaultTenantID},
	} {
		id, err := s.InsertInTenant(systemCtx(), &Incident{Title: "it", Severity: 5, Status: "open"}, tc.tenant)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM incidents WHERE id = $1::uuid`, id) })
		var got string
		if err := pool.QueryRow(context.Background(), `SELECT tenant_id::text FROM incidents WHERE id = $1::uuid`, id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != tc.want {
			t.Errorf("%s: incidents.tenant_id = %s, want %s", tc.name, got, tc.want)
		}
	}
}
