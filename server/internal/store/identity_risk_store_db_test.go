package store_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/store"
)

// コンソール利用者のリスク採点を**実際の DB で**確かめます。
//
// 見るのは「点が付くか」ではなく、
//   - どの列を読んでいるか（綴り違いはここでしか出ない）
//   - **測っていない要因を「該当なし」にしていないこと**
//   - 重みが保存され、次の採点に効くこと
//
// `TEST_DATABASE_URL` が無ければ skip します —— **skip は緑ではありません。**

func riskPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL が無いので skip します（これは合格ではありません）")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(pool.Close)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, "TRUNCATE user_sessions CASCADE"); err != nil {
		t.Fatalf("truncate user_sessions: %v", err)
	}
	if _, err := pool.Exec(ctx, "DELETE FROM users"); err != nil {
		t.Fatalf("delete users: %v", err)
	}
	if _, err := pool.Exec(ctx,
		"DELETE FROM system_settings WHERE key = 'identity_risk_weights'"); err != nil {
		t.Fatalf("delete weights: %v", err)
	}
	return pool
}

func addUser(t *testing.T, pool *pgxpool.Pool, email, role string,
	mfa bool, lastLogin *time.Time, failed int, active bool) string {
	t.Helper()
	var id string
	err := pool.QueryRow(context.Background(), `
		INSERT INTO users (email, full_name, role, mfa_enabled, last_login,
		                   failed_login_count, is_active)
		VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id::text`,
		email, email, role, mfa, lastLogin, failed, active).Scan(&id)
	if err != nil {
		t.Fatalf("insert user %s: %v", email, err)
	}
	return id
}

func findUser(users []store.RiskUser, email string) *store.RiskUser {
	for i := range users {
		if users[i].Email == email {
			return &users[i]
		}
	}
	return nil
}

func TestRiskFactorsComeFromRealColumns(t *testing.T) {
	ctx := context.Background()
	pool := riskPool(t)
	s := store.NewIdentityRiskStore(pool)

	recent := time.Now().Add(-2 * time.Hour)
	old := time.Now().Add(-200 * 24 * time.Hour)

	addUser(t, pool, "clean@example.com", "analyst", true, &recent, 0, true)
	addUser(t, pool, "nomfa@example.com", "analyst", false, &recent, 0, true)
	addUser(t, pool, "stale@example.com", "analyst", true, &old, 0, true)
	addUser(t, pool, "failed@example.com", "analyst", true, &recent, 9, true)
	addUser(t, pool, "admin@example.com", "admin", true, &recent, 0, true)
	addUser(t, pool, "never@example.com", "analyst", true, nil, 0, true)

	users, err := s.ListRiskUsers(ctx, store.DefaultRiskWeights())
	if err != nil {
		t.Fatalf("list: %v", err)
	}

	for _, tc := range []struct {
		email  string
		want   string
		absent bool
	}{
		{"nomfa@example.com", "no_mfa", false},
		{"stale@example.com", "stale_account", false},
		{"failed@example.com", "failed_logins", false},
		{"admin@example.com", "privileged", false},
		// 一度もログインしていない利用者も「久しく使われていない」側。
		{"never@example.com", "stale_account", false},
		{"clean@example.com", "no_mfa", true},
	} {
		u := findUser(users, tc.email)
		if u == nil {
			t.Errorf("%s が一覧にいません", tc.email)
			continue
		}
		has := false
		for _, f := range u.RiskFactors {
			if f == tc.want {
				has = true
			}
		}
		if has == tc.absent {
			t.Errorf("%s の要因が %v です（%q は %v のはず）",
				tc.email, u.RiskFactors, tc.want, !tc.absent)
		}
	}

	// **点が付かない利用者は 0 点であること。** 既定値を混ぜていないか。
	if u := findUser(users, "clean@example.com"); u != nil && u.RiskScore != 0 {
		t.Errorf("要因が無いのに %d 点です", u.RiskScore)
	}
}

// **測っていない要因を名指しで返すこと。**
// ここが空だと、一覧に無いことが「問題なし」と読まれる。
func TestNotEvaluatedFactorsAreNamed(t *testing.T) {
	ctx := context.Background()
	pool := riskPool(t)
	s := store.NewIdentityRiskStore(pool)
	now := time.Now()
	addUser(t, pool, "a@example.com", "analyst", true, &now, 0, true)

	users, err := s.ListRiskUsers(ctx, store.DefaultRiskWeights())
	if err != nil || len(users) != 1 {
		t.Fatalf("list: %d 件 err=%v", len(users), err)
	}
	got := users[0].NotEvaluated
	for _, want := range []string{"lateral_movement", "department"} {
		found := false
		for _, g := range got {
			if g == want {
				found = true
			}
		}
		if !found {
			t.Errorf("not_evaluated に %q がありません: %v", want, got)
		}
	}
	// 要因の一覧に混ざっていないこと（測っていないものを 0 点で並べない）。
	for _, f := range users[0].RiskFactors {
		if f == "lateral_movement" {
			t.Error("評価していない lateral_movement が risk_factors に入っています")
		}
	}
}

// ログイン履歴は user_sessions から。**成功したものしか無い**と名乗ること。
func TestLoginHistoryComesFromSessions(t *testing.T) {
	ctx := context.Background()
	pool := riskPool(t)
	s := store.NewIdentityRiskStore(pool)

	now := time.Now()
	id := addUser(t, pool, "s@example.com", "analyst", true, &now, 0, true)

	for i, at := range []time.Time{
		time.Now().Add(-1 * time.Hour),
		time.Now().Add(-25 * time.Hour),
		time.Now().Add(-49 * time.Hour),
	} {
		// `jti` は migration 031 が作る NOT NULL 列。**手元の DB に無くて
		// CI にはあった** —— 完全に移行されていない DB で「実 DB で緑」と
		// 言っていた。列を省くと 23502 で落ちる。
		if _, err := pool.Exec(ctx, `
			INSERT INTO user_sessions (user_id, jti, token_hash, ip_address, user_agent,
			                           created_at, expires_at)
			VALUES ($1::uuid, $2, $3, $4::inet, $5, $6, NOW() + INTERVAL '1 day')`,
			id,
			"jti-"+time.Now().Format("150405.000000000")+string(rune('a'+i)),
			"hash-"+time.Now().Format("150405.000000000")+string(rune('a'+i)),
			"10.0.0.1", "Mozilla/5.0", at); err != nil {
			t.Fatalf("insert session: %v", err)
		}
	}

	users, err := s.ListRiskUsers(ctx, store.DefaultRiskWeights())
	if err != nil || len(users) != 1 {
		t.Fatalf("list: %d 件 err=%v", len(users), err)
	}
	u := users[0]
	if len(u.LoginHistory) != 3 {
		t.Errorf("履歴が %d 件です（3 件のはず）", len(u.LoginHistory))
	}
	if u.SessionsCounted != len(u.LoginHistory) {
		t.Errorf("sessions_counted=%d と履歴 %d 件が一致しません",
			u.SessionsCounted, len(u.LoginHistory))
	}
	if !u.HistoryIsSuccess {
		t.Error("history_is_successful_logins_only が false です。失敗は user_sessions に入りません")
	}
	for _, e := range u.LoginHistory {
		if e.IP != "10.0.0.1" {
			t.Errorf("IP が %q です", e.IP)
		}
		if !e.Success {
			t.Error("成功でないログインが履歴に入っています")
		}
	}
	if u.BusinessHoursNote == "" {
		t.Error("business_hours_note が空です。何を業務時間としたか画面に出せません")
	}
}

// 重みが保存され、**次の採点に効くこと。**
// 保存できても採点が既定値のままなら、調整は無意味。
func TestSavedWeightsChangeTheScore(t *testing.T) {
	ctx := context.Background()
	pool := riskPool(t)
	s := store.NewIdentityRiskStore(pool)

	now := time.Now()
	addUser(t, pool, "nomfa@example.com", "analyst", false, &now, 0, true)

	base, err := s.ListRiskUsers(ctx, store.DefaultRiskWeights())
	if err != nil || len(base) != 1 {
		t.Fatalf("list: %v", err)
	}
	if base[0].RiskScore != store.DefaultRiskWeights().NoMFA {
		t.Fatalf("既定の重みで %d 点です（%d のはず）",
			base[0].RiskScore, store.DefaultRiskWeights().NoMFA)
	}

	w := store.DefaultRiskWeights()
	w.NoMFA = 60
	if err := s.SaveWeights(ctx, w, ""); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := s.GetWeights(ctx)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.NoMFA != 60 {
		t.Errorf("保存した重みが %d で返りました", got.NoMFA)
	}

	after, err := s.ListRiskUsers(ctx, got)
	if err != nil || len(after) != 1 {
		t.Fatalf("list: %v", err)
	}
	if after[0].RiskScore != 60 {
		t.Errorf("保存した重みが採点に効いていません: %d 点", after[0].RiskScore)
	}
}

// 状態は is_active / locked_until から。
func TestStatusReflectsTheAccountState(t *testing.T) {
	ctx := context.Background()
	pool := riskPool(t)
	s := store.NewIdentityRiskStore(pool)

	now := time.Now()
	addUser(t, pool, "active@example.com", "analyst", true, &now, 0, true)
	addUser(t, pool, "disabled@example.com", "analyst", true, &now, 0, false)
	lockedID := addUser(t, pool, "locked@example.com", "analyst", true, &now, 0, true)
	if _, err := pool.Exec(ctx,
		`UPDATE users SET locked_until = NOW() + INTERVAL '1 hour' WHERE id = $1::uuid`,
		lockedID); err != nil {
		t.Fatalf("lock: %v", err)
	}

	users, err := s.ListRiskUsers(ctx, store.DefaultRiskWeights())
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	for email, want := range map[string]string{
		"active@example.com":   "active",
		"disabled@example.com": "disabled",
		"locked@example.com":   "locked",
	} {
		u := findUser(users, email)
		if u == nil {
			t.Errorf("%s が一覧にいません", email)
			continue
		}
		if u.Status != want {
			t.Errorf("%s の状態が %q です（%q のはず）", email, u.Status, want)
		}
	}
}
