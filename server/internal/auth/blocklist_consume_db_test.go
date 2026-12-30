package auth

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// 台帳 P1-29（Codex の指摘）: replica をまたいでも、同じ jti を引き換えられるのは
// 1 回だけ。2 つの TokenBlocklist（2 台の api に当たる）が同じ表を見る。
// 以前の Revoke（INSERT … ON CONFLICT DO NOTHING）は、もう使われていたことを
// 区別しなかった。
func TestConsumeIsOnceAcrossReplicas(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	// 後片付けは登録の逆順に走る。先に Close を登録し、行の削除をその後に登録する
	// （defer だと削除より先に Close され、削除が閉じた pool で走る）。
	t.Cleanup(pool.Close)
	jti := "consume-test-" + time.Now().Format("150405.000000000")
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM revoked_tokens WHERE jti = $1`, jti) })

	a, b := NewTokenBlocklist(pool), NewTokenBlocklist(pool)
	exp := time.Now().Add(time.Hour)

	won, err := a.Consume(ctx, jti, exp)
	if err != nil || !won {
		t.Fatalf("1 台目の引き換え: won=%v err=%v", won, err)
	}
	won, err = b.Consume(ctx, jti, exp)
	if err != nil || won {
		t.Errorf("2 台目でも同じ jti を引き換えられました: won=%v err=%v（want false）", won, err)
	}
	if won, _ := a.Consume(ctx, jti, exp); won {
		t.Error("同じ台で 2 回目も引き換えられました")
	}
}

// 同じプロセスの中で同時に引き換えても、勝つのは 1 件だけ（保存先なし）。
func TestConsumeIsOnceUnderConcurrency(t *testing.T) {
	b := NewTokenBlocklist(nil)
	const n = 100
	wins := make(chan bool, n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		go func() {
			<-start
			won, _ := b.Consume(context.Background(), "same-jti", time.Now().Add(time.Hour))
			wins <- won
		}()
	}
	close(start)
	total := 0
	for i := 0; i < n; i++ {
		if <-wins {
			total++
		}
	}
	if total != 1 {
		t.Errorf("同じ jti の同時引き換え %d 本のうち %d 本が勝ちました（want 1）", n, total)
	}
	if !b.IsRevoked("same-jti") {
		t.Error("引き換えた jti が失効していません")
	}
}
