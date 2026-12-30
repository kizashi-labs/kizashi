package main

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/edr-platform/server/internal/aiconsent"
	"github.com/edr-platform/server/internal/detection"
	"github.com/edr-platform/server/internal/store"
)

// TestDetectionRunsAsDetectRole connects the way production does — the owner
// gives edr_detect a password (store.ProvisionRoleLogin), detection reads it
// through detectionDatabaseURL with no owner credentials in its environment —
// and then drives the detection engine's own write paths through that
// connection. A grant missing from migration 562 shows up here as 42501.
//
// その後、**資格情報に届かないこと**を測る。拒否の検査は 1 つずつ巻き戻す
// トランザクションの中で行う（権限を壊した変異の下で書き込みが残ると、以後の
// 走行を汚すため）。
func TestDetectionRunsAsDetectRole(t *testing.T) {
	ownerURL := os.Getenv("TEST_DATABASE_URL")
	if ownerURL == "" {
		t.Skip("TEST_DATABASE_URL not set - skipping the edr_detect integration test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	// detection は全テナントを名乗る（cmd/detection/main.go と同じ）。
	ctx = store.WithSystemAccess(ctx)

	owner, err := store.Connect(ctx, ownerURL)
	if err != nil {
		t.Fatalf("connect owner: %v", err)
	}
	t.Cleanup(owner.Close)
	db := connectAsDetectRole(t, ctx, owner, ownerURL)

	// ── 検知エンジンが実際に書く経路 ─────────────────────────────
	agentID := uuid.NewString()
	if _, err := owner.Pool().Exec(ctx,
		`INSERT INTO agents (id, hostname, os_type, status) VALUES ($1::uuid, $2, 'linux', 'online')`,
		agentID, "detect-role-it-"+agentID[:8]); err != nil {
		t.Fatalf("seed agent: %v", err)
	}
	t.Cleanup(func() {
		c := store.WithSystemAccess(context.Background())
		_, _ = owner.Pool().Exec(c, `DELETE FROM response_actions WHERE agent_id = $1::uuid`, agentID)
		_, _ = owner.Pool().Exec(c, `DELETE FROM alerts WHERE agent_id = $1::uuid`, agentID)
		_, _ = owner.Pool().Exec(c, `DELETE FROM agents WHERE id = $1::uuid`, agentID)
	})

	adp := newStoreAdapter(store.NewAlertStore(db), db.Pool())
	incidents := store.NewIncidentStore(db)
	adp.setIncidentStore(incidents)

	alertID := uuid.NewString()
	now := time.Now().UTC()
	if err := adp.SaveAlert(ctx, &detection.StoredAlert{
		ID: alertID, AgentID: agentID, Hostname: "detect-role-it", OS: "linux",
		Severity: 7, Status: "open", Title: "edr_detect integration", Source: "sigma",
		RuleName: "edr_detect it", MITRETech: "T1059", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("SaveAlert as edr_detect: %v", err)
	}
	investigating := "investigating"
	if err := adp.UpdateAlert(ctx, alertID, detection.AlertUpdate{Status: &investigating}); err != nil {
		t.Fatalf("UpdateAlert as edr_detect: %v", err)
	}
	incID, err := adp.CreateCorrelationIncident(ctx, agentID,
		[]detection.TechniqueSignal{{Technique: "T1059", MaxSeverity: 7}, {Technique: "T1105", MaxSeverity: 6}}, 2)
	if err != nil {
		t.Fatalf("CreateCorrelationIncident as edr_detect: %v", err)
	}
	t.Cleanup(func() {
		c := store.WithSystemAccess(context.Background())
		_, _ = owner.Pool().Exec(c, `DELETE FROM incident_alerts WHERE incident_id = $1::uuid`, incID)
		_, _ = owner.Pool().Exec(c, `DELETE FROM incidents WHERE id = $1::uuid`, incID)
	})
	if err := adp.LinkAlerts(ctx, incID, []string{alertID}); err != nil {
		t.Fatalf("LinkAlerts as edr_detect: %v", err)
	}
	if err := adp.SaveResponseAction(ctx, &detection.ResponseActionLog{
		ID: uuid.NewString(), AgentID: agentID, AlertID: alertID, ActionType: "isolate",
		ExecutedBy: "risk_monitor", Success: true, ExecutedAt: now,
	}); err != nil {
		t.Fatalf("SaveResponseAction as edr_detect: %v", err)
	}
	if err := adp.IsolateAgent(ctx, agentID, "edr_detect integration"); err != nil {
		t.Fatalf("IsolateAgent as edr_detect: %v", err)
	}
	var status string
	if err := owner.Pool().QueryRow(ctx, `SELECT status FROM agents WHERE id = $1::uuid`, agentID).Scan(&status); err != nil || status != "isolated" {
		t.Fatalf("IsolateAgent did not land: status=%q err=%v", status, err)
	}

	// 読むだけの経路。
	if _, err := adp.GetAlertHistory(agentID, 7); err != nil {
		t.Fatalf("GetAlertHistory as edr_detect: %v", err)
	}
	if _, err := adp.ListActiveSuppressions(ctx); err != nil {
		t.Fatalf("ListActiveSuppressions as edr_detect: %v", err)
	}
	if _, err := adp.ListActiveIOCs(ctx); err != nil {
		t.Fatalf("ListActiveIOCs as edr_detect: %v", err)
	}
	if _, err := store.NewNotificationStore(db).ListChannels(ctx); err != nil {
		t.Fatalf("ListChannels as edr_detect: %v", err)
	}
	if _, err := store.NewSIEMStore(db).List(ctx); err != nil {
		t.Fatalf("SIEMStore.List as edr_detect: %v", err)
	}
	if _, err := store.NewBehavioralBaselineStore(db.Pool()).GetConfig(ctx); err != nil {
		t.Fatalf("BehavioralBaselineStore.GetConfig as edr_detect: %v", err)
	}
	// 内部不正の検知器がアラートに利用者名を載せる副問い合わせ。
	var name *string
	if err := db.Pool().QueryRow(ctx,
		`SELECT (SELECT COALESCE(NULLIF(full_name, ''), email) FROM users WHERE id = $1::uuid)`, uuid.NewString()).
		Scan(&name); err != nil {
		t.Fatalf("users の id / email / full_name を読めない: %v", err)
	}
	if _, err := db.Pool().Exec(ctx, `SELECT action FROM audit_logs LIMIT 1`); err != nil {
		t.Fatalf("audit_logs を読めない: %v", err)
	}
	// AI 外部送信の同意（migration 598）。読めないと、管理者が同意しても検知エンジンの
	// AI エージェントは永久に送らない（読めない＝同意なしに倒すため、黙って止まる）。
	if _, err := aiconsent.ReadOptin(ctx, db.Pool()); err != nil {
		t.Fatalf("license_info の同意の列を読めない（migration 598）: %v", err)
	}

	// ── 資格情報には届かない ─────────────────────────────────────
	for _, q := range []string{
		// 管理者を作る・乗っ取る
		`INSERT INTO users (email) VALUES ('detect-role-it@example.invalid')`,
		`UPDATE users SET password_hash = 'x'`,
		`SELECT password_hash FROM users LIMIT 1`,
		`SELECT mfa_secret FROM users LIMIT 1`,
		// API キー・登録トークン
		`INSERT INTO api_keys DEFAULT VALUES`,
		`SELECT key_hash FROM api_keys LIMIT 1`,
		`INSERT INTO agent_enrollment_tokens DEFAULT VALUES`,
		`DELETE FROM agent_enrollment_token_uses`,
		`UPDATE settings SET value = value WHERE key = 'enrollment_token'`,
		`INSERT INTO settings (key, value) VALUES ('enrollment_token', 'x')`,
		// 署名口が信じる agents の列
		`UPDATE agents SET cert_renewal_token = 'x' WHERE id = '` + agentID + `'::uuid`,
		`UPDATE agents SET rest_token_sha256 = 'x' WHERE id = '` + agentID + `'::uuid`,
		`UPDATE agents SET cert_pubkey_sha256 = 'x' WHERE id = '` + agentID + `'::uuid`,
		`INSERT INTO agents (hostname, os_type) VALUES ('x', 'linux')`,
		`DELETE FROM agents WHERE id = '` + agentID + `'::uuid`,
		// 記録の改ざん
		`DELETE FROM audit_logs`,
		`UPDATE audit_logs SET action = action`,
		// 配信先を攻撃者に向ける
		`UPDATE notification_channels SET config = config`,
		`UPDATE siem_targets SET host = host`,
		`UPDATE webhook_targets SET url = url`,
		// 資格情報の列を持つ表
		`SELECT bind_password FROM ldap_configs LIMIT 1`,
		`SELECT client_secret_hash FROM oauth2_clients LIMIT 1`,
		// ライセンスキーは読めない。同意は読めるが書けない（migration 598 は 2 列の SELECT だけ）
		`SELECT license_key FROM license_info LIMIT 1`,
		`SELECT * FROM license_info LIMIT 1`,
		`UPDATE license_info SET ai_external_optin = TRUE`,
		// 証明書の更新に所持証明を求める印（migration 566）。外せると古い経路に戻せる
		`DELETE FROM agent_renewal_proof_required`,
		`INSERT INTO agent_renewal_proof_required (agent_id) VALUES (gen_random_uuid())`,
		// 端末へのコマンドの送り箱（migration 621）。積めると任意の端末に命令を送れる
		`INSERT INTO agent_command_queue (agent_id, id, type, payload, issued_at, expires_at)
		 VALUES ('x', 'x', 'isolate', '{}', now(), now())`,
		`UPDATE agent_command_queue SET payload = payload`,
		`DELETE FROM agent_command_queue`,
		`SELECT payload FROM agent_command_queue LIMIT 1`,
	} {
		refusedForDetectRole(t, ctx, db, q)
	}

	// ── 新しい表で外し忘れない ──────────────────────────────────
	// 資格情報らしい列（名前で判定）に edr_detect が書けないこと。新しい表は
	// DEFAULT PRIVILEGES で DML が付くので、外し忘れはここで落ちる。
	// 書けてよいのは、中身が秘密でないと確かめた列だけ。
	notSecret := map[string]string{
		"ad_users.password_last_set":               "時刻",
		"ai_usage_logs.tokens_masked":              "伏せ字にした値",
		"cspm_accounts.credentials_arn":            "IAM ロールの ARN（秘密ではない）",
		"enrichment_sources.api_key_masked":        "伏せ字にした値",
		"mdm_apps.vpp_token_ref":                   "参照名",
		"password_policies.password_history_count": "数",
		"phishing_simulations.credentials_entered": "件数",
		"sandbox_submissions.file_hash":            "検体のハッシュ",
	}
	secretCol := regexp.MustCompile(`(secret|password|passwd|token|api_key|private_key|credential|_hash$|mfa|totp)`)
	rows, err := owner.Pool().Query(ctx, `
		SELECT c.table_name, c.column_name,
		       has_column_privilege('edr_detect', format('public.%I', c.table_name), c.column_name, 'INSERT')
		    OR has_column_privilege('edr_detect', format('public.%I', c.table_name), c.column_name, 'UPDATE')
		  FROM information_schema.columns c
		  JOIN pg_class k ON k.relname = c.table_name
		  JOIN pg_namespace n ON n.oid = k.relnamespace AND n.nspname = 'public'
		 WHERE c.table_schema = 'public' AND k.relkind IN ('r', 'p')`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var scanned int
	for rows.Next() {
		var tbl, col string
		var writable bool
		if err := rows.Scan(&tbl, &col, &writable); err != nil {
			t.Fatal(err)
		}
		if !secretCol.MatchString(col) {
			continue
		}
		scanned++
		if _, ok := notSecret[tbl+"."+col]; ok || !writable {
			continue
		}
		t.Errorf("edr_detect が %s.%s を書ける。資格情報らしい列なので、migration で外すこと"+
			"（秘密でないと確かめたなら、この試験の notSecret に理由つきで足す）", tbl, col)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if scanned < 40 {
		t.Fatalf("資格情報らしい列が %d しか見つからない（40 以上あるはず）。走査が壊れている", scanned)
	}
}

// connectAsDetectRole does what the api and detection do in production.
func connectAsDetectRole(t *testing.T, ctx context.Context, owner *store.DB, ownerURL string) *store.DB {
	t.Helper()
	pwFile := filepath.Join(t.TempDir(), "detect-db-password")
	ok, err := store.ProvisionRoleLogin(ctx, owner.Pool(), store.DetectRole, pwFile)
	if err != nil {
		t.Fatalf("ProvisionRoleLogin: %v", err)
	}
	if !ok {
		t.Fatal("edr_detect が無い（migration 562 が未適用）")
	}
	u, err := url.Parse(ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.User(store.DetectRole)
	t.Setenv("DETECT_DATABASE_URL", u.String())
	t.Setenv("DETECT_DB_PASSWORD_FILE", pwFile)
	// 所有者の資格情報は detection に無い（compose と同じ）。
	t.Setenv("DATABASE_URL", "")
	t.Setenv("APP_DATABASE_URL", "")
	t.Setenv("PGPASSWORD", "")

	dsn, err := detectionDatabaseURL(ctx)
	if err != nil {
		t.Fatalf("detectionDatabaseURL: %v", err)
	}
	db, err := store.Connect(ctx, dsn)
	if err != nil {
		t.Fatalf("connect as %s: %v", store.DetectRole, err)
	}
	t.Cleanup(db.Close)

	var who string
	var super, bypass bool
	if err := db.Pool().QueryRow(ctx, `SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user`).
		Scan(&who, &super, &bypass); err != nil {
		t.Fatal(err)
	}
	if who != store.DetectRole || super || bypass {
		t.Fatalf("detection connected as %s (super=%v bypassrls=%v), want %s without either", who, super, bypass, store.DetectRole)
	}
	return db
}

// refusedForDetectRole runs q in a transaction that is always rolled back and
// expects 42501 (insufficient_privilege).
func refusedForDetectRole(t *testing.T, ctx context.Context, db *store.DB, q string) {
	t.Helper()
	tx, err := db.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, q)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Errorf("edr_detect で %q が権限で拒否されなかった（err=%v）", q, err)
	}
}
