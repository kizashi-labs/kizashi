package store_test

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/edr-platform/server/internal/store"
)

// ★**二重登録の警告に、他テナントの端末 ID が出ないこと。**
//
// `UpdateLastSeen` は、同じホスト名で ID の違う行を探して警告ログに出す
// （入れ直しで端末が 2 台に見える事故を運用者に知らせるため）。以前は
// hostname だけで突き合わせていたので、**別の顧客が偶然同じホスト名の端末を
// 持っていると、その顧客の端末 ID がログに出ていた。** `web01` や
// `DESKTOP-xxxx` はありふれている。
//
// 既定の配備は superuser で接続し、superuser は RLS を素通りするので、
// 絞るのは SQL の仕事である。TEST_DATABASE_URL が無ければ skip する。
// **skip は「通った」ではない。**
func TestDuplicateHostWarningStaysInsideTheTenant(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()
	s := store.NewAgentStore(db)

	const otherTenant = "00000000-0000-0000-0000-00000000000b"
	host := "shared-" + uuid.NewString()[:8]
	otherID := uuid.NewString()
	sameTenantOld := uuid.NewString()
	newID := uuid.NewString()
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(),
			`DELETE FROM agents WHERE id = ANY($1::uuid[])`, []string{otherID, sameTenantOld, newID})
		_, _ = db.Pool().Exec(context.Background(),
			`DELETE FROM tenants WHERE id = $1 AND NOT EXISTS (SELECT 1 FROM agents WHERE tenant_id = $1)`, otherTenant)
	})

	// 他テナントに同じホスト名の端末がいる。agents.tenant_id は tenants を
	// 参照するので（migration 027）、テナントから作る。
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO tenants (id, name, slug) VALUES ($1, 'dup-host-other', 'dup-host-other')
		 ON CONFLICT (id) DO NOTHING`, otherTenant); err != nil {
		t.Fatalf("前提（他テナント）を作れません: %v", err)
	}
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO agents (id, hostname, os_type, status, tenant_id) VALUES ($1, $2, 'linux', 'online', $3)`,
		otherID, host, otherTenant); err != nil {
		t.Fatalf("前提（他テナントの端末）を作れません: %v", err)
	}

	logs := captureLogs(t)
	if err := s.UpdateLastSeen(ctx, newID, host, nil, "", "", "linux"); err != nil {
		t.Fatalf("心拍を記録できません: %v", err)
	}
	if strings.Contains(logs.String(), otherID) {
		t.Fatalf("他テナントの端末 ID がログに出ました: %s", logs.String())
	}

	// 前提: 同じテナントの二重登録は、引き続き検出されること。**ここが出ないと、
	// 上の「出ない」は検出そのものが壊れているだけかもしれない。**
	var tenant string
	if err := db.Pool().QueryRow(ctx, `SELECT tenant_id::text FROM agents WHERE id = $1`, newID).
		Scan(&tenant); err != nil {
		t.Fatalf("新しい端末のテナントを読めません: %v", err)
	}
	if _, err := db.Pool().Exec(ctx,
		`INSERT INTO agents (id, hostname, os_type, status, tenant_id) VALUES ($1, $2, 'linux', 'online', $3)`,
		sameTenantOld, host+"-b", tenant); err != nil {
		t.Fatalf("前提（同じテナントの古い端末）を作れません: %v", err)
	}
	logs.Reset()
	again := uuid.NewString()
	t.Cleanup(func() { _, _ = db.Pool().Exec(context.Background(), `DELETE FROM agents WHERE id = $1`, again) })
	if err := s.UpdateLastSeen(ctx, again, host+"-b", nil, "", "", "linux"); err != nil {
		t.Fatalf("心拍を記録できません: %v", err)
	}
	if !strings.Contains(logs.String(), sameTenantOld) {
		t.Fatalf("premise broken: 同じテナントの二重登録が検出されていません: %s", logs.String())
	}
}

// captureLogs は既定の slog をこのテストの間だけバッファに向ける。
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}
