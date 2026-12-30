package auth

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ★**どの経路で書かれた失効も、どの replica にも届くこと。**
//
// 認証ミドルウェアはメモリの blocklist しか見ない。以前は起動時にしか表を
// 読まなかったので、
//
//	- 他の replica でのログアウトは、このプロセスでは効かない（最長 24 時間）
//	- セッション管理の画面・管理者の強制ログアウト（表を UPDATE するだけ）は、
//	  replica が 1 台でも**次の再起動まで効かない**
//
// ここでは 2 つの TokenBlocklist を「2 台の replica」に見立てて、同じ表の上で
// 確かめる。TEST_DATABASE_URL が無ければ skip する。**skip は「通った」ではない。**

func revocationPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL 未設定のため skip（**これは合格ではない**）")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("接続できません: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// replica A のログアウトが、読み直しのあと replica B にも効くこと。
func TestLogoutOnOneReplicaReachesTheOther(t *testing.T) {
	pool := revocationPool(t)
	ctx := context.Background()
	a, b := NewTokenBlocklist(pool), NewTokenBlocklist(pool)

	jti := "replica-" + uuid.NewString()
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM revoked_tokens WHERE jti = $1`, jti) })

	if err := a.Revoke(ctx, jti, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("replica A で失効できません: %v", err)
	}
	// 前提: 読み直す前の B は知らない。ここが true だと、下の確認は何も言わない。
	if b.IsRevoked(jti) {
		t.Fatal("premise broken: 読み直す前から B が知っています")
	}

	b.resyncOnce(ctx)

	if !b.IsRevoked(jti) {
		t.Fatal("replica A のログアウトが、読み直したあとの replica B で効いていません。" +
			"**盗まれたトークンが、ログアウト後も片方の replica で通ります**")
	}
}

// env の管理者（UserID = "admin"。users に行が無く uuid でもない）の失効が保存されること。
//
// 以前は `($1::uuid, …)` で user_sessions に書いていたので 22P02 で必ず失敗し、
// **compose の既定のログインで入る管理者のログアウトは、一度も保存されなかった。**
func TestEnvAdminLogoutIsPersisted(t *testing.T) {
	pool := revocationPool(t)
	ctx := context.Background()
	jti := "env-admin-" + uuid.NewString()
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM revoked_tokens WHERE jti = $1`, jti) })

	if err := NewTokenBlocklist(pool).Revoke(ctx, jti, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("env の管理者のトークンを失効できません: %v", err)
	}
	// 再起動したプロセスに見立てた新しい blocklist が、表から読めること。
	fresh := NewTokenBlocklist(pool)
	if _, err := fresh.LoadRevoked(ctx); err != nil {
		t.Fatalf("読み込めません: %v", err)
	}
	if !fresh.IsRevoked(jti) {
		t.Fatal("再起動後に env の管理者のログアウトが取り消されています")
	}
}

// ログアウトが user_sessions に行を作らないこと。
//
// 作ると identity_risk_store がそれを「認証が通ったログイン」として数え、
// ログアウトのたびに識別リスクの採点が膨らむ。
func TestLogoutDoesNotFabricateALoginRow(t *testing.T) {
	pool := revocationPool(t)
	ctx := context.Background()
	jti := "no-login-row-" + uuid.NewString()
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM revoked_tokens WHERE jti = $1`, jti) })

	if err := NewTokenBlocklist(pool).Revoke(ctx, jti, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("失効できません: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM user_sessions WHERE jti = $1`, jti).Scan(&n); err != nil {
		t.Fatalf("数えられません: %v", err)
	}
	if n != 0 {
		t.Fatalf("ログアウトで user_sessions に %d 行できました。ログイン履歴として数えられます", n)
	}
}

// 表を直接更新する失効（セッション管理・管理者の強制ログアウト）も、読み直しで届くこと。
//
// 以前はこの経路はメモリに届かず、**replica が 1 台でも再起動まで効かなかった。**
func TestSessionTableRevocationIsPickedUp(t *testing.T) {
	pool := revocationPool(t)
	ctx := context.Background()

	var userID string
	if err := pool.QueryRow(ctx, `INSERT INTO users (email) VALUES ($1) RETURNING id::text`,
		"revoke-"+uuid.NewString()+"@example.com").Scan(&userID); err != nil {
		t.Fatalf("前提の利用者を作れません: %v", err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, userID) })

	jti := "session-" + uuid.NewString()
	if _, err := pool.Exec(ctx,
		`INSERT INTO user_sessions (user_id, jti, expires_at) VALUES ($1, $2, NOW() + INTERVAL '1 hour')`,
		userID, jti); err != nil {
		t.Fatalf("前提のログイン行を作れません: %v", err)
	}

	bl := NewTokenBlocklist(pool)
	if _, err := bl.LoadRevoked(ctx); err != nil {
		t.Fatalf("読み込めません: %v", err)
	}
	if bl.IsRevoked(jti) {
		t.Fatal("premise broken: 失効させる前から失効しています")
	}

	// 管理者の「利用者の全セッションを失効」と同じ書き方。
	if _, err := pool.Exec(ctx,
		`UPDATE user_sessions SET revoked = true, revoked_at = NOW() WHERE user_id = $1 AND revoked = false`,
		userID); err != nil {
		t.Fatalf("失効させられません: %v", err)
	}
	bl.resyncOnce(ctx)
	if !bl.IsRevoked(jti) {
		t.Fatal("表で失効させたセッションが、読み直しのあとも通ります。" +
			"**管理者の強制ログアウトが効きません**")
	}
}

// 期限の切れた失効行が消えること。**消さないとログアウトのたびに 1 行ずつ永久に増える。**
func TestExpiredRevocationsArePruned(t *testing.T) {
	pool := revocationPool(t)
	ctx := context.Background()
	jti := "expired-" + uuid.NewString()
	if _, err := pool.Exec(ctx,
		`INSERT INTO revoked_tokens (jti, expires_at) VALUES ($1, NOW() - INTERVAL '2 hours')`, jti); err != nil {
		t.Fatalf("前提の行を作れません: %v", err)
	}
	NewTokenBlocklist(pool).resyncOnce(ctx)
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM revoked_tokens WHERE jti = $1`, jti).Scan(&n); err != nil {
		t.Fatalf("数えられません: %v", err)
	}
	if n != 0 {
		t.Fatal("期限の切れた失効行が残っています。無制限に積み上がります")
	}
}
