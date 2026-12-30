package store

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

// RLS を有効にした接続（edr_app。本番の APP_DATABASE_URL と同じ状態）でも、
// 他テナントの利用者の監査ログが運用者に「利用者を辿れない行」として出ないこと
// （migration 539）。
//
// 以前の判定は users を JOIN して利用者のテナントを辿っていた。users にも RLS が
// あるので、運用者のテナントの接続からは他テナントの利用者が見えず、JOIN が NULL に
// なって `u.id IS NULL`（辿れない行）に数えられた。DB の検査はスーパーユーザで
// 走るので RLS を素通りし、この漏れは映らなかった（台帳 P1-4 の残）。
func TestOperatorDoesNotSeeOtherTenantsAuditRowsUnderRLS(t *testing.T) {
	seed := rlsPool(t)
	app := failClosedPool(t)
	ctx := context.Background()

	operator, victim := uuid.NewString(), uuid.NewString()
	for _, tn := range []string{operator, victim} {
		if _, err := seed.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
			tn, "ar "+tn[:8], "ar-"+tn[:8]); err != nil {
			t.Fatalf("テナントを作れません: %v", err)
		}
	}
	operatorUser, victimUser := uuid.NewString(), uuid.NewString()
	for _, u := range []struct{ id, tenant string }{{operatorUser, operator}, {victimUser, victim}} {
		if _, err := seed.Exec(ctx, `INSERT INTO users (id, email, tenant_id) VALUES ($1, $2, $3)`,
			u.id, "ar-"+u.id[:8]+"@example.com", u.tenant); err != nil {
			t.Fatalf("利用者を作れません: %v", err)
		}
	}
	mark := "ar-" + uuid.NewString()[:8]
	// 書き手は AuditStore.Insert のまま（テナントは利用者から引く）。
	writer := &AuditStore{pool: seed}
	for _, e := range []AuditLog{
		{UserID: operatorUser, Action: mark + " own"},
		{UserID: victimUser, Action: mark + " victim"},
		{Action: mark + " unattributed"},
	} {
		e := e
		if err := writer.Insert(ctx, &e); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = seed.Exec(bg, `DELETE FROM audit_logs WHERE action LIKE $1`, mark+"%")
		_, _ = seed.Exec(bg, `DELETE FROM users WHERE id IN ($1::uuid, $2::uuid)`, operatorUser, victimUser)
		_, _ = seed.Exec(bg, `DELETE FROM tenants WHERE id IN ($1::uuid, $2::uuid)`, operator, victim)
	})

	// 運用者のテナントを名乗った edr_app の接続で、辿れない行も含めて読む。
	reader := &AuditStore{pool: app}
	logs, _, err := reader.List(WithTenant(ctx, operator), 50, 0, AuditFilter{
		Method: mark, TenantID: operator, WithUnattributed: true,
	})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	got := map[string]bool{}
	for _, l := range logs {
		got[l.Action] = true
	}
	if !got[mark+" own"] {
		t.Errorf("運用者が自テナントの行を読めません: %v", got)
	}
	if !got[mark+" unattributed"] {
		t.Errorf("運用者がテナントの分からない行を読めません: %v", got)
	}
	if got[mark+" victim"] {
		t.Errorf("RLS 下で、他テナントの利用者の監査ログが運用者に出ました: %v", got)
	}
}
