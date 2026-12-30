package aiconsent

import (
	"context"
	"errors"
	"testing"
	"time"
)

func gateWithReader(read func(context.Context) (bool, error)) *DBGate {
	return &DBGate{read: read}
}

// 写しは RereadInterval のあいだ使い回し、過ぎたら読み直す。別プロセス（detection）は
// api の SetAIExternalOptin で写しを捨てられないので、取り消しはこの間隔で届く。
func TestDBGateRereadsAfterTheInterval(t *testing.T) {
	reads, val := 0, true
	g := gateWithReader(func(context.Context) (bool, error) { reads++; return val, nil })
	ctx := context.Background()

	for i := 0; i < 2; i++ {
		if !g.Allowed(ctx) {
			t.Fatalf("%d 回目: 同意ありが読めていません", i+1)
		}
	}
	if reads != 1 {
		t.Errorf("写しの期間内に %d 回読みました（1 回を期待）", reads)
	}

	val = false // 管理者が取り消した（別プロセスから）
	g.mu.Lock()
	g.at = time.Now().Add(-RereadInterval - time.Second)
	g.mu.Unlock()
	if g.Allowed(ctx) {
		t.Error("期限が過ぎても古い「同意あり」を使い続けています。取り消しが背景の経路に届きません")
	}
}

// 読めなければ送らない側に倒し、その結果は写しに残さない（次の呼びで読み直す）。
func TestDBGateFailsClosedAndRetries(t *testing.T) {
	fail := true
	g := gateWithReader(func(context.Context) (bool, error) {
		if fail {
			return true, errors.New("DB に届きません")
		}
		return true, nil
	})
	if g.Allowed(context.Background()) {
		t.Fatal("読めなかったのに「同意あり」と答えました")
	}
	fail = false
	if !g.Allowed(context.Background()) {
		t.Error("読めなかった結果を写しに残しています（30 秒止まります）")
	}
}

// DB が結線されていない（pool が nil）なら送らない。
func TestForPoolWithoutDBIsFalse(t *testing.T) {
	if ForPool(nil).Allowed(context.Background()) {
		t.Error("DB の無いゲートが「同意あり」と答えました")
	}
}

// 同じ pool には同じゲートを返す。別々だと、/admin/license で同意を変えたときの
// Forget が一部の経路にしか効かない。
func TestForPoolSharesOneGatePerPool(t *testing.T) {
	a, b := ForPool(nil), ForPool(nil)
	if a != b {
		t.Error("同じ pool に別のゲートを返しました")
	}
}

// 同じプロセスで同意を変えたら写しを捨てる（30 秒待たせない）。
func TestDBGateForgetDropsTheCopy(t *testing.T) {
	val := true
	g := gateWithReader(func(context.Context) (bool, error) { return val, nil })
	_ = g.Allowed(context.Background())
	val = false
	g.Forget()
	if g.Allowed(context.Background()) {
		t.Error("写しを捨てた後も古い値を返しました")
	}
}
