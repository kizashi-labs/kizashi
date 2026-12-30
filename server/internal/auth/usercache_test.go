package auth

import (
	"context"
	"testing"
	"time"
)

// ─── UserStatusCache ────────────────────────────────────────────────────────

func TestNewUserStatusCache_NotNil(t *testing.T) {
	c := NewUserStatusCache(nil)
	if c == nil {
		t.Fatal("NewUserStatusCache は nil を返すべきではありません")
	}
}

func TestUserStatusCache_IsActive_FreshCacheHit_ReturnsActiveTrue(t *testing.T) {
	// pool=nil: a DB hit would panic, so a non-panicking true result proves the
	// fresh cache entry was used and the DB was never touched.
	c := NewUserStatusCache(nil)
	c.mu.Store("user-1", &userStatusEntry{active: true, loadedAt: time.Now()})

	if !c.IsActive(context.Background(), "user-1") {
		t.Error("有効なキャッシュエントリーは active=true を返すべきです")
	}
}

func TestUserStatusCache_IsActive_FreshCacheHit_ReturnsActiveFalse(t *testing.T) {
	c := NewUserStatusCache(nil)
	c.mu.Store("user-2", &userStatusEntry{active: false, loadedAt: time.Now()})

	if c.IsActive(context.Background(), "user-2") {
		t.Error("無効化済みユーザーのキャッシュエントリーは active=false を返すべきです（アカウント無効化の反映）")
	}
}

func TestUserStatusCache_IsActive_JustWithinTTL_UsesCachedValue(t *testing.T) {
	c := NewUserStatusCache(nil)
	// TTLぎりぎり手前（まだ有効なキャッシュ）
	c.mu.Store("user-3", &userStatusEntry{active: false, loadedAt: time.Now().Add(-(userCacheTTL - time.Second))})

	if c.IsActive(context.Background(), "user-3") {
		t.Error("TTL内のキャッシュエントリーはDBに問い合わせず、キャッシュ値を返すべきです")
	}
}

func TestUserStatusCache_IsActive_ExpiredCache_DoesNotTrustStaleEntry(t *testing.T) {
	// SECURITY: once the TTL has elapsed, a deactivated (or any changed) account
	// must be re-verified against the DB rather than trusting a stale in-memory
	// entry indefinitely. With pool=nil, that re-verification attempt panics —
	// which is exactly what proves the stale entry was NOT trusted blindly.
	c := NewUserStatusCache(nil)
	c.mu.Store("user-4", &userStatusEntry{active: true, loadedAt: time.Now().Add(-userCacheTTL - time.Minute)})

	defer func() {
		if r := recover(); r == nil {
			t.Error("TTL失効後は再度DB照会を試みるべきです（キャッシュを無条件に信頼してはいけません）")
		}
	}()
	c.IsActive(context.Background(), "user-4")
}

func TestUserStatusCache_Invalidate_RemovesEntryFromCache(t *testing.T) {
	c := NewUserStatusCache(nil)
	c.mu.Store("user-5", &userStatusEntry{active: true, loadedAt: time.Now()})

	c.Invalidate("user-5")

	if _, ok := c.mu.Load("user-5"); ok {
		t.Error("Invalidate 後はキャッシュにエントリーが残っていてはいけません")
	}
}

func TestUserStatusCache_Invalidate_ForcesRecheckOnNextIsActive(t *testing.T) {
	// SECURITY: after deactivating a user, callers invoke Invalidate so the very
	// next IsActive check re-verifies against the DB immediately, instead of
	// waiting out the remainder of the TTL window. Panic (nil pool) proves the
	// DB path was actually attempted.
	c := NewUserStatusCache(nil)
	c.mu.Store("user-6", &userStatusEntry{active: true, loadedAt: time.Now()})
	c.Invalidate("user-6")

	defer func() {
		if r := recover(); r == nil {
			t.Error("Invalidate 後は次回の IsActive が必ずDB照会を試みるべきです")
		}
	}()
	c.IsActive(context.Background(), "user-6")
}

func TestUserStatusCache_Invalidate_UnknownUser_NoPanic(t *testing.T) {
	c := NewUserStatusCache(nil)
	// キャッシュされていないユーザーの Invalidate はパニックしてはいけません。
	c.Invalidate("never-cached")
}

// ─── AcceptsToken（パスワード変更より前のトークンを断る。台帳 P1-26）──────────

func TestUserStatusCache_AcceptsToken_RejectsTokensIssuedBeforePasswordChange(t *testing.T) {
	c := NewUserStatusCache(nil) // pool=nil: DB に行けば panic する＝キャッシュだけで答えている
	changed := time.Now().Add(-10 * time.Minute)
	c.mu.Store("u", &userStatusEntry{active: true, passwordChangedAt: changed, loadedAt: time.Now()})

	if ok, _ := c.AcceptsToken(context.Background(), "u", changed.Add(-time.Hour)); ok {
		t.Error("パスワードを変える 1 時間前に発行したトークンが通ります（乗っ取られたセッションが残る）")
	}
	if ok, reason := c.AcceptsToken(context.Background(), "u", changed.Add(time.Minute)); !ok {
		t.Errorf("変えた後に発行したトークンが断られます: %s", reason)
	}
	// 変えた直後に本人へ返すトークン（同じ秒・時計のずれ 1 秒）は通す
	if ok, reason := c.AcceptsToken(context.Background(), "u", changed.Truncate(time.Second).Add(-time.Second)); !ok {
		t.Errorf("時計のずれの範囲で発行したトークンが断られます: %s", reason)
	}
}

func TestUserStatusCache_AcceptsToken_NeverChangedAndInactive(t *testing.T) {
	c := NewUserStatusCache(nil)
	c.mu.Store("never", &userStatusEntry{active: true, loadedAt: time.Now()})
	c.mu.Store("off", &userStatusEntry{active: false, loadedAt: time.Now()})

	if ok, reason := c.AcceptsToken(context.Background(), "never", time.Now().Add(-23*time.Hour)); !ok {
		t.Errorf("一度もパスワードを変えていない利用者の古いトークンが断られます: %s", reason)
	}
	if ok, _ := c.AcceptsToken(context.Background(), "off", time.Now()); ok {
		t.Error("無効化した利用者のトークンが通ります")
	}
}
