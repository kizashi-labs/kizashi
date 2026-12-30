package auth

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// WSTicketTTL はチケットの有効期間。画面は受け取ってすぐ接続するので短くてよい。
const WSTicketTTL = 30 * time.Second

// WSTicket は、ヘッダを付けられない接続（WebSocket・EventSource）のために、
// ログインのトークンの代わりに URL へ載せる**使い捨ての合札**（台帳 P1-28）。
//
// 以前は JWT そのものを `?token=` に載せていた。URL は逆プロキシのログに残り
// （検証 EC2 の Caddy に 2026-08-31 から 1,216 行）、ログを読めた人は期限内に
// refresh を通して他人のセッションを使い続けられた。チケットは 1 回で消え、
// 30 秒で切れるので、ログに残っても使えない。
type WSTicket struct {
	UserID   string
	Role     string
	TenantID string
	// JTI と IssuedAt は、チケットを出したときのトークンのもの。引き換えのときに
	// 失効（ログアウト）とパスワード変更を、元のトークンに対して確かめ直す。
	JTI      string
	IssuedAt time.Time
	expires  time.Time
}

// WSTicketStore はプロセスの中だけにチケットを持つ。**api が複数台なら、出した
// 台でしか引き換えられない**（いまの配備は 1 台。台を増やすなら共有の置き場が要る）。
type WSTicketStore struct {
	mu      sync.Mutex
	tickets map[string]WSTicket
	now     func() time.Time
}

// NewWSTicketStore は空の置き場を作る。
func NewWSTicketStore() *WSTicketStore {
	return &WSTicketStore{tickets: map[string]WSTicket{}, now: time.Now}
}

// Issue はチケットを出す。
func (s *WSTicketStore) Issue(t WSTicket) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := hex.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, v := range s.tickets { // 期限切れを掃除する（数は接続の数しか無い）
		if now.After(v.expires) {
			delete(s.tickets, k)
		}
	}
	t.expires = now.Add(WSTicketTTL)
	s.tickets[id] = t
	return id, nil
}

// Redeem はチケットを引き換える。**引き換えたら消す**（2 回目は false）。
// 期限切れも false。
func (s *WSTicketStore) Redeem(id string) (WSTicket, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tickets[id]
	if !ok {
		return WSTicket{}, false
	}
	delete(s.tickets, id)
	if s.now().After(t.expires) {
		return WSTicket{}, false
	}
	return t, true
}
