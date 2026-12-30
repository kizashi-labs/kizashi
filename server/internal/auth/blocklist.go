// Package auth provides JWT token management utilities.
package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/tick"
)

// TokenBlocklist tracks revoked JWT IDs (JTI).
//
// ── なぜ表に残すか ──────────────────────────────────────────────────
//
// 以前はメモリの map だけだった。設計コメントにも "in memory" と書いてあり、
// 事故ではなく意図された作りだったが、**帰結が書かれていなかった**:
//
//	トークンの有効期間は 24 時間。失効はプロセス内にしか無い。
//	**API を再起動すると、ログアウト済みのトークンが再び有効になる。**
//
// デプロイや `docker compose up -d` のたびに、それまでの全ログアウトが
// 取り消される。共有端末でログアウトした、漏洩を疑って失効させた、という
// 場面で効かない。
//
// `user_sessions` 表 (migration 031) は最初からあり、`jti` 列には
// **「blocklist連携」というコメントまで書いてあった。** 読み書きだけが
// 無かった。
//
// ── 速さのために、読みはメモリのまま ────────────────────────────────
//
// IsRevoked は認証済みリクエストのたびに呼ばれる。ここで DB を引くと
// 1 リクエスト 1 クエリになる。**起動時に表から読み込んで memory を
// 完全な状態にし、書き込みだけ両方へ出す。**
//
// ── ★起動時にしか読まなかったので、失効の大半が効いていなかった ─────
//
// 2026-09-25 の実測（main の HEAD を読んで確認）。認証ミドルウェアは
// **メモリの blocklist しか見ない**（`router.go` の `blocklist.IsRevoked`）。
// ところが失効の経路は 4 本あり、メモリに入るのは 1 本だけだった:
//
//	POST   /auth/logout                  このプロセスのメモリ + 表
//	DELETE /auth/sessions                表だけ（全端末からログアウト）
//	DELETE /admin/sessions/:id           表だけ（管理者による強制ログアウト）
//	DELETE /admin/users/:id/sessions     表だけ（利用者の全セッション失効）
//
// 表だけの 3 本は、**replica が 1 台でも、次に再起動するまで何も起きない。**
// アカウントの乗っ取りを疑った管理者が強制ログアウトしても、そのトークンは
// 通り続ける。ログアウトの 1 本も、出荷既定の `api.replicaCount: 2` では
// もう片方の replica に届かない（最長でトークンの寿命の 24 時間）。
//
// **表を正とし、メモリは表の写しにする。** 定期に読み直す（StartResync）ので、
// どの経路で表に書かれた失効も、どの replica にも ResyncInterval 以内に届く。
//
// NATS の `*.invalidate`（この repo で他の設定の伝播に使っている形）には
// 頼らない。pub/sub は届かないことがあり、**届かなかった replica はその失効を
// 永久に知らない** —— ここで欲しいのはまさにその逆の性質である。
// 読み直しの遅れは上限があり、取りこぼしは次の回で埋まる。
//
// Thread-safe. StartCleanup / StartResync は起動時に 1 度だけ呼ぶ。
type TokenBlocklist struct {
	mu      sync.RWMutex
	entries map[string]time.Time // jti → token expiry
	pool    *pgxpool.Pool        // nil のときはメモリのみ（再起動で消える）
}

// NewTokenBlocklist creates an empty blocklist.
//
// pool が nil なら従来どおりメモリのみで動く。**その場合、再起動で
// ログアウトが取り消されることは変わらない。**
func NewTokenBlocklist(pool *pgxpool.Pool) *TokenBlocklist {
	return &TokenBlocklist{
		entries: make(map[string]time.Time),
		pool:    pool,
	}
}

// LoadRevoked reads the still-valid revocations from the table.
// Call it once at start-up, before serving requests.
//
// **失敗したら error を返す。** 呼び出し側は「失効情報を読めないまま
// 受け付け始める」ことを承知で進むか、起動を止めるかを選べる。黙って
// 空のまま始めると、**ログアウト済みのトークンが通る。**
func (b *TokenBlocklist) LoadRevoked(ctx context.Context) (int, error) {
	if b.pool == nil {
		return 0, errors.New("失効情報の保存先がありません（メモリのみで動きます）")
	}
	// 2 か所を読む。revoked_tokens は Revoke が書く（利用者の行に縛られない）。
	// user_sessions はセッション管理の画面・管理者の強制ログアウトが書く。
	rows, err := b.pool.Query(ctx, `
		SELECT jti, expires_at FROM revoked_tokens
		 WHERE expires_at > NOW()
		UNION ALL
		SELECT jti, expires_at FROM user_sessions
		 WHERE revoked = TRUE AND expires_at > NOW()`)
	if err != nil {
		return 0, fmt.Errorf("失効情報を読めません: %w", err)
	}
	defer rows.Close()
	loaded := map[string]time.Time{}
	for rows.Next() {
		var jti string
		var exp time.Time
		// **1 件でも読めなければ全体を失敗にする。** continue で飛ばすと
		// 失効が 1 本だけ黙って消え、そのトークンが通る。
		if err := rows.Scan(&jti, &exp); err != nil {
			return 0, fmt.Errorf("失効情報を読めません: %w", err)
		}
		loaded[jti] = exp
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("失効情報の読み出しが途中で失敗しました: %w", err)
	}
	b.mu.Lock()
	for jti, exp := range loaded {
		b.entries[jti] = exp
	}
	b.mu.Unlock()
	return len(loaded), nil
}

// Revoke marks a JTI as revoked, in the table and in memory.
//
// **error を返すようにした。** 以前は戻り値が無く、呼び出し側は必ず成功と
// して 200 を返していた。**失効できなかったことが誰にも届かない。**
//
// 表への書き込みが失敗してもメモリには入れる —— ここは ZeroTrust の
// ポリシーと逆の判断。**失効は「効きすぎる」方が安全側**で、書けなかった
// ぶんは再起動で失われるが、動いている間は効く。
//
// ★**利用者 ID を取らなくなった。** 以前は `user_sessions` に
// `($1::uuid, …)` で INSERT していたので、
//
//   - `users` に行の無い env の管理者（`UserID = "admin"`）は 22P02 で必ず失敗し、
//     **その管理者のログアウトは一度も保存されなかった**
//   - login 行の無いトークン（MFA ログイン・Refresh の発行分）では新しい行を
//     作り、ログイン履歴として数えられて識別リスクの採点を膨らませていた
//
// 失効は jti だけの事実なので、利用者に縛らない表（migration 523）に書く。
// セッション一覧に「失効済み」と出すため、該当する login 行があれば
// そちらにも印を付ける（UPDATE だけ。行は作らない）。
func (b *TokenBlocklist) Revoke(ctx context.Context, jti string, expiry time.Time) error {
	b.MarkRevoked(jti, expiry)

	if b.pool == nil {
		return errors.New("失効を保存できません（保存先がありません）。再起動で取り消されます")
	}
	if _, err := b.pool.Exec(ctx, `
		INSERT INTO revoked_tokens (jti, expires_at)
		VALUES ($1, $2)
		ON CONFLICT (jti) DO NOTHING`, jti, expiry); err != nil {
		return fmt.Errorf("失効を保存できません（再起動で取り消され、他の replica にも届きません）: %w", err)
	}
	// セッション一覧の表示のため。**失敗しても失効は保存済み**なので返さない
	// —— ここで error を返すと、効いている失効を「失敗」と伝えることになる。
	if _, err := b.pool.Exec(ctx, `
		UPDATE user_sessions SET revoked = TRUE, last_seen_at = NOW()
		 WHERE jti = $1 AND revoked = FALSE`, jti); err != nil {
		slog.Warn("失効は保存しましたが、セッション一覧への印付けに失敗しました",
			"error", err)
	}
	return nil
}

// MarkRevoked puts a JTI into this process's blocklist without touching the table.
//
// 表を直接更新する経路（セッション管理の一括失効など）が、**このプロセスでは
// すぐ効く**ようにするためのもの。他の replica には StartResync が届ける。
func (b *TokenBlocklist) MarkRevoked(jti string, expiry time.Time) {
	if jti == "" {
		return
	}
	b.mu.Lock()
	b.entries[jti] = expiry
	b.mu.Unlock()
}

// ErrRevocationNotStored は、Consume がこのプロセスの中でだけ引き換えたこと（保存先が
// 無い）を表す。他の replica や再起動の後には効かない。
var ErrRevocationNotStored = errors.New("失効を保存する先がありません（このプロセスの中でだけ効きます）")

// Consume は jti を**1 回だけ**引き換える（台帳 P1-29）。まだ使われていなかったとき
// だけ true を返し、失効させる。refresh が古いトークンを新しいトークンに替えるのに使う。
//
// Revoke では足りない: 同じトークンで refresh が同時に来ると、どちらも IsRevoked を
// 抜けてから Revoke し、新しいトークンを 2 本出す。replica をまたぐと同時でなくても
// 起きる（失効の一覧は 15 秒ごとにしか揃わず、Revoke の INSERT は ON CONFLICT DO
// NOTHING で「もう使われていた」を区別しない）。
//
//   - このプロセスの中: ロックを取ったまま「失効していないか」を見て失効させる
//   - replica をまたいで: 共有の表に INSERT … ON CONFLICT DO NOTHING RETURNING。
//     行が返らなければ、他が先に使った（false）
//   - 保存先が無い: このプロセスの中でだけ引き換え、ErrRevocationNotStored を返す
//   - 表に書けない: true と error を返す。このプロセスでは失効させてある。呼び出し側は
//     新しいトークンを出さない（他の replica が同じトークンを替えられるかもしれない）
func (b *TokenBlocklist) Consume(ctx context.Context, jti string, expiry time.Time) (bool, error) {
	if jti == "" {
		return false, nil
	}
	b.mu.Lock()
	if exp, ok := b.entries[jti]; ok && time.Now().Before(exp) {
		b.mu.Unlock()
		return false, nil
	}
	b.entries[jti] = expiry
	b.mu.Unlock()

	if b.pool == nil {
		return true, ErrRevocationNotStored
	}
	var got string
	err := b.pool.QueryRow(ctx, `
		INSERT INTO revoked_tokens (jti, expires_at)
		VALUES ($1, $2)
		ON CONFLICT (jti) DO NOTHING
		RETURNING jti`, jti, expiry).Scan(&got)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil // 他の replica が先に引き換えた
	}
	if err != nil {
		return true, fmt.Errorf("失効を保存できません: %w", err)
	}
	if _, err := b.pool.Exec(ctx, `
		UPDATE user_sessions SET revoked = TRUE, last_seen_at = NOW()
		 WHERE jti = $1 AND revoked = FALSE`, jti); err != nil {
		slog.Warn("失効は保存しましたが、セッション一覧への印付けに失敗しました", "error", err)
	}
	return true, nil
}

// IsRevoked reports whether the JTI has been revoked and the revocation is still active.
func (b *TokenBlocklist) IsRevoked(jti string) bool {
	if jti == "" {
		return false
	}
	b.mu.RLock()
	exp, ok := b.entries[jti]
	b.mu.RUnlock()
	if !ok {
		return false
	}
	// If the token has naturally expired anyway, it's not a concern —
	// but return true to be consistent (expired tokens are also rejected by JWT validation).
	return time.Now().Before(exp)
}

// StartCleanup starts a background goroutine that removes expired entries every minute.
// Call once at application startup.
func (b *TokenBlocklist) StartCleanup() {
	safego.Loop("auth.TokenBlocklist.StartCleanup", func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			b.pruneExpired()
		}
	})
}

// ResyncInterval は、表に書かれた失効がこのプロセスに届くまでの上限。
//
// トークンの寿命は 24 時間。読み直すのは「まだ期限内の失効」だけで、
// `expires_at` の索引（migration 069 / 523）で引くので軽い。
const ResyncInterval = 15 * time.Second

// StartResync periodically re-reads revocations from the table until ctx ends.
//
// **これが失効の正しさを担保する。** どの経路で表に書かれた失効も、
// どの replica にも ResyncInterval 以内に届く（型の説明を参照）。
// 期限の切れた revoked_tokens の行もここで消す —— 放っておくと、
// ログアウトのたびに 1 行ずつ永久に増える。
func (b *TokenBlocklist) StartResync(ctx context.Context) {
	if b.pool == nil {
		slog.Warn("失効情報の保存先が無いため、他の経路・他の replica の失効は届きません")
		return
	}
	tick.Register("token_blocklist_resync", ResyncInterval)
	safego.Loop("auth.TokenBlocklist.StartResync", func() {
		t := time.NewTicker(ResyncInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				tick.Run(ctx, "token_blocklist_resync", b.resyncOnce)
			}
		}
	})
}

func (b *TokenBlocklist) resyncOnce(ctx context.Context) {
	if _, err := b.LoadRevoked(ctx); err != nil {
		// **この回は失効が届いていない**ことを記録に残す。読めない状態が続くと
		// 他の replica のログアウトが効かないので、黙ると最も危ない。
		tick.FailComponent(ctx, "token_blocklist", err,
			"失効情報を読み直せませんでした。他の経路・他の replica の失効が届いていません")
		return
	}
	if _, err := b.pool.Exec(ctx,
		`DELETE FROM revoked_tokens WHERE expires_at < NOW() - INTERVAL '1 hour'`); err != nil {
		tick.Fail(ctx, err, "期限切れの失効行を消せませんでした")
	}
}

func (b *TokenBlocklist) pruneExpired() {
	now := time.Now()
	b.mu.Lock()
	for jti, exp := range b.entries {
		if now.After(exp) {
			delete(b.entries, jti)
		}
	}
	b.mu.Unlock()
}
