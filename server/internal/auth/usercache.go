package auth

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const userCacheTTL = 5 * time.Minute

// tokenClockSkew は、パスワードを変えた時刻（DB の NOW()）と JWT の発行時刻
// （api の time.Now()）の時計のずれの許容。DB の時計が少し進んでいると、変えた
// 直後に本人へ返した新しいトークンまで「変更より前」と読んでしまう。2 秒より前に
// 発行されたトークンは断る。
const tokenClockSkew = 2 * time.Second

type userStatusEntry struct {
	active bool
	// passwordChangedAt はパスワードを最後に変えた時刻（無ければゼロ）。
	// これより前に発行された JWT は通さない（台帳 P1-26）。列は migration 544 が
	// 作り、password_hash が変わるたびにトリガが書く（Go の書き込み口に依らない）。
	passwordChangedAt time.Time
	// role は DB 上のいまの役割（admin / analyst / viewer）。空は「分からない」
	// （DB 障害で fail-open したとき）。トークンに焼き込んだ役割ではなく、これを
	// 使う（台帳 P1-27）。
	role string
	// adminLocked は管理者がロックしたか（users.admin_locked_at、migration 597）。
	// 誤入力の自動ロック（locked_until）はここでは見ない —— 見ると、誰でも誤入力を
	// 送るだけでログイン中の本人を追い出せる。
	adminLocked bool
	loadedAt    time.Time
}

// UserStatusCache provides a short-lived in-memory cache of user active status.
// This lets the auth middleware avoid a DB hit on every request while still
// reflecting account deactivation within ~5 minutes.
type UserStatusCache struct {
	mu   sync.Map // userID → *userStatusEntry
	pool *pgxpool.Pool
}

// NewUserStatusCache creates a UserStatusCache backed by the given DB pool.
func NewUserStatusCache(pool *pgxpool.Pool) *UserStatusCache {
	return &UserStatusCache{pool: pool}
}

// IsActive returns true if the user account is currently active.
// Uses a 5-minute TTL in-memory cache to avoid per-request DB queries.
// Returns true on DB errors to avoid inadvertent lockouts.
func (c *UserStatusCache) IsActive(ctx context.Context, userID string) bool {
	e, ok := c.load(ctx, userID)
	if !ok {
		return false
	}
	return e.active
}

// AcceptsToken は、userID に発行された JWT（発行時刻 issuedAt）をいま通してよいかを
// 答える。通さないときは理由を返す。
//
// **パスワードを変えたら、それより前のトークンは通さない。** 以前は is_active しか
// 見ておらず、パスワードを再設定しても、それまでにログインしていた端末・ブラウザ
// （乗っ取りなら攻撃者のセッション）は期限（24 時間）まで使えた。refresh を通せば
// 期限も延ばせた。
//
// 発行時刻は秒の精度（JWT の iat）なので、変えた時刻を秒に切り捨てて比べる。
// 切り捨てないと、変えた直後に同じ秒のうちにログインし直したトークンまで断る。
// 反映はキャッシュの TTL（5 分）以内。変えたプロセスでは Invalidate で即時。
func (c *UserStatusCache) AcceptsToken(ctx context.Context, userID string, issuedAt time.Time) (bool, string) {
	e, ok := c.load(ctx, userID)
	if !ok {
		return false, "アカウントが無効化されています"
	}
	if !e.active {
		return false, "アカウントが無効化されています"
	}
	if e.adminLocked {
		return false, "アカウントは管理者によりロックされています"
	}
	if !e.passwordChangedAt.IsZero() && issuedAt.Before(e.passwordChangedAt.Truncate(time.Second).Add(-tokenClockSkew)) {
		return false, "パスワードが変更されたため、このトークンは無効です。再ログインしてください"
	}
	return true, ""
}

// Role は userID の DB 上のいまの役割を返す。分からないとき（DB 障害で fail-open
// したとき・存在しない利用者）は第 2 返り値が false。
//
// **トークンに焼き込んだ役割を信じない。** JWT の role はログインした時点の値で、
// 以前はそれをそのまま user_role に置いていた。管理者を閲覧者に下げても、
// 発行済みのトークンは期限（24 時間）まで管理者として通り、refresh はその古い役割で
// 新しいトークンを出すので、使い続ければ期限なく残った（台帳 P1-27）。
// 反映はキャッシュの TTL（5 分）以内、役割を変えたプロセスでは Invalidate で即時。
func (c *UserStatusCache) Role(ctx context.Context, userID string) (string, bool) {
	e, ok := c.load(ctx, userID)
	if !ok || e.role == "" {
		return "", false
	}
	return e.role, true
}

// load は利用者の状態をキャッシュか DB から返す。第 2 返り値が false なら、その利用者は
// もう存在しない（トークンは通さない）。DB 障害のときは「有効・変更なし」として通す。
func (c *UserStatusCache) load(ctx context.Context, userID string) (*userStatusEntry, bool) {
	if v, ok := c.mu.Load(userID); ok {
		entry := v.(*userStatusEntry)
		if time.Since(entry.loadedAt) < userCacheTTL {
			return entry, true
		}
	}

	// Cache miss or expired — load from DB
	var active bool
	var changed *time.Time
	var role string
	var adminLocked bool
	err := c.pool.QueryRow(ctx,
		"SELECT is_active, password_changed_at, COALESCE(role, ''), admin_locked_at IS NOT NULL FROM users WHERE id = $1", userID,
	).Scan(&active, &changed, &role, &adminLocked)
	if errors.Is(err, pgx.ErrNoRows) {
		// そのユーザーがもう存在しない。トークンは通しません。
		// 以前はここも DB 障害と同じ「通す」でした。削除したユーザーの
		// トークンが、期限切れまで有効なままになります。
		slog.Warn("usercache: 存在しないユーザーのトークンを拒否しました", "user", userID)
		return nil, false
	}
	if err != nil {
		// DB 障害のときは通します。ここは意図した fail-open です ——
		// データベースが落ちている間、全員を締め出すほうが被害が大きい。
		// ただし黙って通すのはやめました。無効化したはずの利用者が通り
		// 続けている時間帯が、ログにも何にも残らないからです。
		// JWT の期限は依然として効きます。
		slog.Error("usercache: 利用者の状態を確認できないまま通しました（fail-open）",
			"user", userID, "error", err)
		return &userStatusEntry{active: true}, true
	}

	e := &userStatusEntry{active: active, role: role, adminLocked: adminLocked, loadedAt: time.Now()}
	if changed != nil {
		e.passwordChangedAt = *changed
	}
	c.mu.Store(userID, e)
	return e, true
}

// Remember は利用者の状態をキャッシュに入れる（DB を引かずに答えさせる）。
// 試験と、書き込んだ側が新しい状態を知っているときのためのもの。
func (c *UserStatusCache) Remember(userID string, active bool, passwordChangedAt time.Time) {
	c.RememberWithRole(userID, active, passwordChangedAt, "")
}

// RememberWithRole は Remember に役割も添える。
func (c *UserStatusCache) RememberWithRole(userID string, active bool, passwordChangedAt time.Time, role string) {
	c.mu.Store(userID, &userStatusEntry{active: active, passwordChangedAt: passwordChangedAt, role: role, loadedAt: time.Now()})
}

// Invalidate removes a user from the cache, forcing a DB check on the next request.
// Call this immediately after deactivating a user.
func (c *UserStatusCache) Invalidate(userID string) {
	c.mu.Delete(userID)
}
