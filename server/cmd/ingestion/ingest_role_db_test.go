package main

import (
	"context"
	"errors"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	v1 "github.com/edr-platform/proto/agent/v1"
	"github.com/edr-platform/server/internal/store"
)

// connectAsIngestRole does what the api and ingestion do in production: the
// owner gives edr_ingest a password (store.ProvisionRoleLogin), and ingestion
// connects through ingestionDatabaseURL with INGEST_DATABASE_URL set and no
// owner credentials in its environment.
func connectAsIngestRole(t *testing.T, ctx context.Context, owner *store.DB, ownerURL string) *store.DB {
	t.Helper()
	pwFile := filepath.Join(t.TempDir(), "ingest-db-password")
	ok, err := store.ProvisionRoleLogin(ctx, owner.Pool(), store.IngestRole, pwFile)
	if err != nil {
		t.Fatalf("ProvisionRoleLogin: %v", err)
	}
	if !ok {
		t.Fatal("edr_ingest が無い（migration 560 が未適用）")
	}

	u, err := url.Parse(ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.User(store.IngestRole)
	t.Setenv("INGEST_DATABASE_URL", u.String())
	t.Setenv("INGEST_DB_PASSWORD_FILE", pwFile)
	// 所有者の資格情報は ingestion に無い（compose と同じ）。
	t.Setenv("DATABASE_URL", "")
	t.Setenv("APP_DATABASE_URL", "")
	t.Setenv("PGPASSWORD", "")

	dsn, err := ingestionDatabaseURL(ctx)
	if err != nil {
		t.Fatalf("ingestionDatabaseURL: %v", err)
	}
	db, err := store.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect as %s: %v", store.IngestRole, err)
	}
	t.Cleanup(db.Close)

	var who string
	var super, bypass bool
	if err := db.Pool().QueryRow(ctx, `SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user`).
		Scan(&who, &super, &bypass); err != nil {
		t.Fatal(err)
	}
	if who != store.IngestRole || super || bypass {
		t.Fatalf("ingestion connected as %s (super=%v bypassrls=%v), want %s without either", who, super, bypass, store.IngestRole)
	}
	return db
}

// sendOneEventBatch opens an EventStream, sends one batch and leaves the stream
// open: the caller closes it (the returned func) after the rows have landed.
// Cancelling right after Send tears the stream down before the server has
// checked the certificate pin and written the batch.
func sendOneEventBatch(t *testing.T, ctx context.Context, c v1.IngestionServiceClient) (closeStream func()) {
	t.Helper()
	sctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	stream, err := c.EventStream(sctx)
	if err != nil {
		cancel()
		t.Fatalf("EventStream: %v", err)
	}
	if err := stream.Send(&v1.EventBatch{
		Platform: v1.Platform_PLATFORM_LINUX,
		Events: []*v1.Event{{
			Type: v1.EventType_EVENT_TYPE_PROCESS,
			Id:   "ingest-role-" + uuid.NewString(),
			Payload: &v1.Event_Process{Process: &v1.ProcessEvent{
				ProcessName: "bash", Pid: 4242, CommandLine: "bash -c id",
				Action: v1.ProcessEvent_PROCESS_ACTION_CREATE,
			}},
		}},
	}); err != nil {
		t.Fatalf("EventStream.Send: %v", err)
	}
	return func() { _ = stream.CloseSend(); cancel() }
}

// waitForEvents: the batch was written (through the events view) by edr_ingest.
func waitForEvents(t *testing.T, ctx context.Context, owner *store.DB, agentID string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		var n int
		if err := owner.Pool().QueryRow(store.WithSystemAccess(ctx),
			`SELECT count(*) FROM events WHERE agent_id = $1::uuid`, agentID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("ingestion（edr_ingest）が送ったイベントを 15 秒待っても events に無い。INSERT が権限で落ちている疑い（ingestion のログを見る）")
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// refusedForIngestRole: the writes (and the read) that would let a compromised
// ingestion mint certificates through the CA signer are refused for edr_ingest.
func refusedForIngestRole(t *testing.T, ctx context.Context, ingest *store.DB, agentID string) {
	t.Helper()
	ctx = store.WithSystemAccess(ctx)
	other := uuid.NewString()
	for _, tc := range []struct{ why, sql string }{
		{"更新トークンを置く（署名口に renew: で既存端末の証明書を作らせる）",
			`UPDATE agents SET cert_renewal_token = 'x', cert_renewal_expires = now() + interval '1 hour' WHERE id = '` + agentID + `'`},
		{"更新トークン付きの行を入れる（DELETE してから入れ直す形）",
			`INSERT INTO agents (id, hostname, os_type, cert_renewal_token, cert_renewal_expires) VALUES ('` + other + `', 'x', 'linux', 'x', now() + interval '1 hour')`},
		{"旧来の登録トークンを書き換える",
			`UPDATE settings SET value = 'x' WHERE key = 'enrollment_token'`},
		{"登録トークンを作る",
			`INSERT INTO settings (key, value) VALUES ('enrollment_token_legacy_until', '2999-01-01')`},
		{"発行済みの登録トークンを書き換える",
			`UPDATE agent_enrollment_tokens SET revoked_at = NULL`},
		{"登録トークンの利用記録を消す",
			`DELETE FROM agent_enrollment_token_uses`},
		{"所持証明を求める印を外す（所持証明の無い更新に戻す、migration 566）",
			`DELETE FROM agent_renewal_proof_required WHERE agent_id = '` + agentID + `'`},
		{"所持証明を求める印を書き換える",
			`UPDATE agent_renewal_proof_required SET since = now()`},
	} {
		// 必ず巻き戻すトランザクションの中で試す。拒まれなかったとき（＝この検査が
		// 赤になるとき）に書き込みが残ると、後の試験の登録トークンを壊す
		// （変異試験で実際に、settings に置いた行が次の走行の登録を落とした）。
		tx, err := ingest.Pool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.Exec(ctx, tc.sql)
		_ = tx.Rollback(ctx)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Errorf("edr_ingest で「%s」が拒まれない（err=%v、want SQLSTATE 42501）", tc.why, err)
		}
	}
}
