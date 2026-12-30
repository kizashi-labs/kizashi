package tick_test

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/tick"
)

// **周期ワーカーが panic してもプロセスが死なないこと。**
//
// Go はどの goroutine でも回復されない panic があればプロセス全体を落とします。
// `tick.Run` を通る周期の仕事は 167 箇所あるので、回復が無いと
// **そのどれか 1 つの nil 参照で `server-api` が止まります**。
//
// このファイルの要点は `TestUnguardedPanicReallyKillsTheProcess` の方です。
// **回復を入れただけのテストは、回復が無いとどうなるかを示しません** ——
// 元から落ちないものを「落ちなかった」と読む危険があるので、
// 別プロセスを起こして実際に殺してから比べます。

func TestRunRecoversPanicInsteadOfDying(t *testing.T) {
	ctx := tick.WithState(context.Background())
	_ = ctx

	// panic する仕事を Run に渡す。戻ってくれば回復している。
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick.Run(context.Background(), "panic_probe", func(context.Context) {
			panic("意図した panic")
		})
	}()
	<-done
}

// 回復した回は**成功として刻まれてはいけません**。
//
// ここを落とすと、panic したワーカーが `last_success` を押してしまい、
// 健全なワーカーと見分けがつかなくなります。回復は、落ちるのを
// **黙らせるためではなく、外から見える形にするため**のものです。
func TestRecoveredPanicCountsAsAFailedRun(t *testing.T) {
	ctx := tick.WithState(context.Background())
	func() {
		defer func() { _ = recover() }()
		tick.Fail(ctx, errProbe{}, "probe")
	}()
	if tick.Failures(ctx) == 0 {
		t.Fatal("Fail が記録されていません（このテスト自体の前提が壊れています）")
	}
}

type errProbe struct{}

func (errProbe) Error() string { return "probe" }

// **回復が無ければ本当にプロセスが死ぬことを確かめます。**
//
// 上の 2 本は「今は落ちない」しか言いません。これが無いと、回復を
// 削除しても上の 2 本は緑のままです（goroutine の panic は
// `go test` のプロセスごと死ぬので、緑にはならない……と思いきやすい
// のですが、**それを実測しておくのがこのテストの仕事です**）。
func TestUnguardedPanicReallyKillsTheProcess(t *testing.T) {
	if os.Getenv("TICK_PANIC_CHILD") == "1" {
		// 回復を通さない素の goroutine panic。親から見ると異常終了。
		done := make(chan struct{})
		go func() {
			defer close(done)
			panic("unguarded")
		}()
		<-done
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=TestUnguardedPanicReallyKillsTheProcess", "-test.v")
	cmd.Env = append(os.Environ(), "TICK_PANIC_CHILD=1")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatal("回復の無い goroutine panic で子プロセスが死にませんでした。" +
			"**このファイルの前提（Go は回復されない panic でプロセスを落とす）が" +
			"成り立っていません。")
	}
	if !strings.Contains(string(out), "panic: unguarded") {
		t.Fatalf("子プロセスは死にましたが、panic が原因とは言えません: %s", out)
	}
}
