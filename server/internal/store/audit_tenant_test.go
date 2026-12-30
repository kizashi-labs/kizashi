package store_test

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/edr-platform/server/internal/store"
)

// 監査ログの一覧（/audit）は、操作した利用者のテナントで絞れること。
// audit_logs はテナント列を持たないので、users から辿る。利用者を辿れない行は
// WithUnattributed（プラットフォーム運用者）のときだけ出る。
func TestAuditListFiltersByTheActorsTenant(t *testing.T) {
	db := covTestDB(t)
	pool := db.Pool()
	ctx := context.Background()
	own, other := uuid.NewString(), uuid.NewString()
	for _, tn := range []string{own, other} {
		if _, err := pool.Exec(ctx, `INSERT INTO tenants (id, name, slug) VALUES ($1, $2, $3)`,
			tn, "al "+tn[:8], "al-"+tn[:8]); err != nil {
			t.Fatalf("テナントを作れません: %v", err)
		}
	}
	ownUser, otherUser := uuid.NewString(), uuid.NewString()
	for _, u := range []struct{ id, tenant string }{{ownUser, own}, {otherUser, other}} {
		if _, err := pool.Exec(ctx, `INSERT INTO users (id, email, tenant_id) VALUES ($1, $2, $3)`,
			u.id, "al-"+u.id[:8]+"@example.com", u.tenant); err != nil {
			t.Fatalf("利用者を作れません: %v", err)
		}
	}
	mark := "al-" + uuid.NewString()[:8]
	s := store.NewAuditStore(db)
	for _, e := range []store.AuditLog{
		{UserID: ownUser, Action: mark + " own"},
		{UserID: otherUser, Action: mark + " victim"},
		{Action: mark + " unattributed"},
	} {
		e := e
		if err := s.Insert(ctx, &e); err != nil {
			t.Fatalf("Insert: %v", err)
		}
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DELETE FROM audit_logs WHERE action LIKE $1`, mark+"%")
		_, _ = pool.Exec(ctx, `DELETE FROM users WHERE id IN ($1, $2)`, ownUser, otherUser)
		_, _ = pool.Exec(ctx, `DELETE FROM tenants WHERE id IN ($1, $2)`, own, other)
	})

	actions := func(f store.AuditFilter) map[string]bool {
		f.Method = mark // action の前方一致でこのテストの行だけに
		logs, _, err := s.List(ctx, 50, 0, f)
		if err != nil {
			t.Fatalf("List: %v", err)
		}
		got := map[string]bool{}
		for _, l := range logs {
			got[l.Action] = true
		}
		return got
	}

	got := actions(store.AuditFilter{TenantID: own})
	if !got[mark+" own"] || got[mark+" victim"] || got[mark+" unattributed"] {
		t.Errorf("テナントで絞った一覧 = %v。自テナントの行だけであるべき", got)
	}
	got = actions(store.AuditFilter{TenantID: own, WithUnattributed: true})
	if !got[mark+" own"] || got[mark+" victim"] || !got[mark+" unattributed"] {
		t.Errorf("運用者の一覧 = %v。自テナントと、利用者を辿れない行であるべき", got)
	}
}
