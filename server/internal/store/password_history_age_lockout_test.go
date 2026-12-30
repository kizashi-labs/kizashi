package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/edr-platform/server/internal/store"
	"github.com/google/uuid"
)

// 管理画面の「直近 N 回は再利用不可」「N 日で期限切れ」「N 回失敗で M 分ロック」が
// 実際に効くこと。以前は 3 つとも保存されるだけで、どこも見ていなかった
// （ロックはコードの定数 5 回・15 分）。

// setPolicy は有効なポリシーの列を一時的に変え、終わったら戻します。
func setPolicy(t *testing.T, db *store.DB, col string, v int) {
	t.Helper()
	ctx := context.Background()
	var before int
	if err := db.Pool().QueryRow(ctx,
		`SELECT `+col+` FROM password_policies WHERE is_active ORDER BY created_at LIMIT 1`).Scan(&before); err != nil {
		t.Skipf("password_policies に有効な行がありません: %v", err)
	}
	if _, err := db.Pool().Exec(ctx, `UPDATE password_policies SET `+col+` = $1 WHERE is_active`, v); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = db.Pool().Exec(context.Background(), `UPDATE password_policies SET `+col+` = $1 WHERE is_active`, before)
	})
}

func newHistUser(t *testing.T, db *store.DB, pw string) *store.UserRow {
	t.Helper()
	us := store.NewUserStore(db)
	u, err := us.Create(context.Background(), "hist-"+uuid.NewString()[:8]+"@example.com", pw, "Hist", "analyst")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	t.Cleanup(func() { _, _ = db.Pool().Exec(context.Background(), `DELETE FROM users WHERE id = $1`, u.ID) })
	return u
}

func TestPasswordHistoryIsRecordedAndReuseIsRefused(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()
	setPolicy(t, db, "password_history_count", 3)
	us := store.NewUserStore(db)
	ps := store.NewPasswordPolicyStoreWithPool(db.Pool())

	const a, b, c, d = "First-Pass-111!", "Second-Pass-222!", "Third-Pass-333!", "Fourth-Pass-444!"
	u := newHistUser(t, db, a)

	var n int
	_ = db.Pool().QueryRow(ctx, `SELECT COUNT(*) FROM password_history WHERE user_id = $1`, u.ID).Scan(&n)
	if n != 1 {
		t.Fatalf("作成で履歴が %d 件（1 件のはず。トリガが書いていません）", n)
	}
	var reused *store.ErrPasswordReused
	if err := ps.CheckPasswordForUser(ctx, u.ID, a); !errors.As(err, &reused) {
		t.Errorf("今のパスワードへの変更を通しています: %v", err)
	}
	for _, pw := range []string{b, c, d} {
		if err := us.UpdatePassword(ctx, u.ID, pw); err != nil {
			t.Fatal(err)
		}
	}
	// 直近 3 件は b・c・d。a は 4 回前なので使える。
	if err := ps.CheckPasswordForUser(ctx, u.ID, b); !errors.As(err, &reused) {
		t.Errorf("2 回前のパスワードを通しています: %v", err)
	}
	if err := ps.CheckPasswordForUser(ctx, u.ID, a); err != nil {
		t.Errorf("4 回前のパスワードが断られました（直近 3 回のはず）: %v", err)
	}
	// 同じハッシュを書き直しても（パスワード以外の更新）履歴は増えない。
	_ = db.Pool().QueryRow(ctx, `SELECT COUNT(*) FROM password_history WHERE user_id = $1`, u.ID).Scan(&n)
	if _, err := db.Pool().Exec(ctx, `UPDATE users SET full_name = 'x', password_hash = password_hash WHERE id = $1`, u.ID); err != nil {
		t.Fatal(err)
	}
	var n2 int
	_ = db.Pool().QueryRow(ctx, `SELECT COUNT(*) FROM password_history WHERE user_id = $1`, u.ID).Scan(&n2)
	if n2 != n {
		t.Errorf("パスワードを変えていないのに履歴が %d → %d に増えました", n, n2)
	}
}

func TestAnExpiredPasswordMustBeChangedAtLogin(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()
	setPolicy(t, db, "max_age_days", 90)
	us := store.NewUserStore(db)
	const pw = "Expiry-Pass-123!"
	u := newHistUser(t, db, pw)
	// 管理者が作った利用者は最初から変更を求められる（Create の仕様）。最初の
	// 変更を済ませた状態から始めます。
	if err := us.ClearMustChangePassword(ctx, u.ID); err != nil {
		t.Fatal(err)
	}

	got, err := us.Authenticate(ctx, u.Email, pw)
	if err != nil {
		t.Fatal(err)
	}
	if got.MustChangePassword {
		t.Fatal("変えたばかりのパスワードで変更を求めています")
	}
	if _, err := db.Pool().Exec(ctx,
		`UPDATE users SET password_changed_at = NOW() - INTERVAL '91 days' WHERE id = $1`, u.ID); err != nil {
		t.Fatal(err)
	}
	got, err = us.Authenticate(ctx, u.Email, pw)
	if err != nil {
		t.Fatal(err)
	}
	if !got.MustChangePassword {
		t.Error("91 日前のパスワード（期限 90 日）で変更を求めていません")
	}
	var flag bool
	_ = db.Pool().QueryRow(ctx, `SELECT must_change_password FROM users WHERE id = $1`, u.ID).Scan(&flag)
	if !flag {
		t.Error("変更の要求が記録されていません（次のログインで求められません）")
	}
	// 変えると日時が進み、要求は解ける側の処理（ClearMustChangePassword）に任せる。
	if err := us.UpdatePassword(ctx, u.ID, "Expiry-Pass-456!"); err != nil {
		t.Fatal(err)
	}
	var changed time.Time
	_ = db.Pool().QueryRow(ctx, `SELECT password_changed_at FROM users WHERE id = $1`, u.ID).Scan(&changed)
	if time.Since(changed) > time.Minute {
		t.Errorf("変えたのに変更日時が進んでいません: %v", changed)
	}
}

func TestAccountLockoutFollowsThePolicy(t *testing.T) {
	db := covTestDB(t)
	ctx := context.Background()
	setPolicy(t, db, "lockout_attempts", 3)
	us := store.NewUserStore(db)
	u := newHistUser(t, db, "Lockout-Pass-123!")

	waitCount := func(want int) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for {
			var n int
			_ = db.Pool().QueryRow(ctx, `SELECT COALESCE(failed_login_count,0) FROM users WHERE id = $1`, u.ID).Scan(&n)
			if n >= want || time.Now().After(deadline) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	for i := 1; i <= 3; i++ {
		_, _ = us.Authenticate(ctx, u.Email, "wrong")
		waitCount(i) // 失敗回数は非同期で書く
	}
	deadline := time.Now().Add(3 * time.Second)
	var locked *time.Time
	for time.Now().Before(deadline) {
		_ = db.Pool().QueryRow(ctx, `SELECT locked_until FROM users WHERE id = $1`, u.ID).Scan(&locked)
		if locked != nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if locked == nil {
		t.Fatal("ポリシーの 3 回で失敗してもロックされません（定数の 5 回を見ています）")
	}
	// ロック時間はポリシーの lockout_duration_minutes（既定 30 分）。
	if d := time.Until(*locked); d < 25*time.Minute || d > 31*time.Minute {
		t.Errorf("ロックの長さが %v（ポリシーの 30 分のはず）", d)
	}
}
