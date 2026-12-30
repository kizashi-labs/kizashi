package auth

import (
	"testing"
	"time"
)

// 台帳 P1-28: チケットは 1 回きり・30 秒で切れる。
func TestWSTicketIsSingleUseAndExpires(t *testing.T) {
	s := NewWSTicketStore()
	now := time.Now()
	s.now = func() time.Time { return now }

	id, err := s.Issue(WSTicket{UserID: "u", Role: "analyst"})
	if err != nil || len(id) != 64 {
		t.Fatalf("Issue: %q %v", id, err)
	}
	got, ok := s.Redeem(id)
	if !ok || got.UserID != "u" || got.Role != "analyst" {
		t.Fatalf("1 回目の引き換えに失敗: %+v %v", got, ok)
	}
	if _, ok := s.Redeem(id); ok {
		t.Error("使ったチケットが 2 回目も通ります（ログに残ったチケットで繋げる）")
	}

	id2, _ := s.Issue(WSTicket{UserID: "u"})
	s.now = func() time.Time { return now.Add(WSTicketTTL + time.Second) }
	if _, ok := s.Redeem(id2); ok {
		t.Error("期限の切れたチケットが通ります")
	}
	if _, ok := s.Redeem("nonexistent"); ok {
		t.Error("出していないチケットが通ります")
	}
}
