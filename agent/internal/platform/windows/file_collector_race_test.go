//go:build windows

package windows

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// 監視ハンドルの登録が、同時に呼ばれても壊れないこと。
//
// **Start は監視パスの数だけ watchDirectory を起動します。** 以前はその全部が
// 排他なしで同じスライスに append していました。**並行 append はスライス
// ヘッダ（ポインタ・長さ・容量）を破り、任意のアドレスへ書き込みます。**
// 症状はアクセス違反 (0xc0000005) で、落ちる場所は append そのものとは限りません。
//
// 検証端末で実測 (2026-09-01): エージェントは起動のたびに 2〜3 回 0xc0000005 で
// 落ちてから安定していました。スタックの先頭は
// 「created by WindowsFileCollector.Start in goroutine 35」です。
//
// **この検査は `-race` で走らせたときに意味を持ちます。** 排他を外すと
// レースディテクタが addHandle の書き込み衝突を報告します。
func TestAddHandleIsSafeUnderConcurrency(t *testing.T) {
	c := NewWindowsFileCollector()

	const n = 32
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func(i int) {
			defer wg.Done()
			// **実在しない値を使います。** 低い値は実際のハンドルと衝突し得るので、
			// Stop がそれを閉じるとテストプロセス自身の何かを壊します。
			c.addHandle(fakeHandle(i))
		}(i)
	}
	wg.Wait()

	c.mu.Lock()
	got := len(c.handles)
	c.mu.Unlock()
	if got != n {
		t.Errorf("登録されたハンドルが %d 個です（期待 %d）。**並行登録で取りこぼしています**", got, n)
	}
}

// Stop と登録・解放が同時に走っても壊れないこと。
//
// Stop も同じ入れ物を読みます。停止のたびに競合していました。
// 監視役のゴルーチンは、登録してすぐ解放する（= 監視が抜けた）ふりをする。
func TestStopIsSafeWhileHandlesAreRegistered(t *testing.T) {
	c := NewWindowsFileCollector()
	defer setStopWaitTimeout(100 * time.Millisecond)()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			h := fakeHandle(i)
			if _, ok := c.addHandle(h); ok {
				c.releaseHandle(h)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			_ = c.Stop()
		}
	}()
	wg.Wait()
}

// **Stop はハンドルを閉じない。** 閉じるのは監視している本人（releaseHandle）
// だけ。
//
// 同期ハンドルで ReadDirectoryChangesW が待っているあいだに別スレッドから
// CloseHandle すると、その CloseHandle は待ちが終わるまで戻らない（手元で
// 実測、試験が 10 分止まった）。また、閉じる人が 2 人いると二重クローズになり、
// **OS に再利用された無関係なハンドルを閉じる**。
//
// 本物のハンドルで確かめる（偽の値では「閉じられたか」が観測できない）。
func TestStopDoesNotCloseHandlesOnlyTheWatcherDoes(t *testing.T) {
	c := NewWindowsFileCollector()
	defer setStopWaitTimeout(100 * time.Millisecond)()

	h := openDirHandle(t, t.TempDir())
	done, ok := c.addHandle(h)
	if !ok {
		t.Fatal("Stop 前の登録が断られた")
	}

	// 監視役がいないので、Stop は待ち切って error を返すのが正しい。
	if err := c.Stop(); err == nil {
		t.Error("抜けない監視があるのに Stop が nil を返した")
	}

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		t.Fatalf("Stop の後でハンドルが使えない（Stop が閉じた）: %v", err)
	}
	select {
	case <-done:
		t.Fatal("監視が抜けていないのに done が閉じている")
	default:
	}

	c.releaseHandle(h)
	select {
	case <-done:
	default:
		t.Fatal("releaseHandle の後も done が閉じていない（Stop が監視の終了に気づけない）")
	}
	if err := windows.GetFileInformationByHandle(h, &info); err == nil {
		t.Error("releaseHandle の後もハンドルが開いている")
	}
}

// Stop の後に始まろうとした監視は登録を断られる。登録できてしまうと、
// Stop が見終わった後に始まった監視を誰も止めない。
func TestAddHandleIsRefusedAfterStop(t *testing.T) {
	c := NewWindowsFileCollector()
	if err := c.Stop(); err != nil {
		t.Fatalf("監視の無い Stop が error: %v", err)
	}
	if _, ok := c.addHandle(fakeHandle(1)); ok {
		t.Fatal("Stop の後の登録が通った")
	}
}

// Stop のソースに CloseHandle が無く、CancelIoEx があること。
//
// 上の試験は Windows でしか走らない。ここは同じことを、**CloseHandle に
// 戻されたとき**に理由つきで落とすための検査。
func TestStopCancelsInsteadOfClosing(t *testing.T) {
	b, err := os.ReadFile("file_collector.go")
	if err != nil {
		t.Fatal(err)
	}
	var body strings.Builder
	for _, name := range []string{"func (c *WindowsFileCollector) Stop(", "func cancelUntilDone("} {
		src := string(b)
		i := strings.Index(src, name)
		if i < 0 {
			t.Fatalf("%s が見つからない", name)
		}
		src = src[i:]
		if end := strings.Index(src, "\n}\n"); end > 0 {
			src = src[:end]
		}
		for _, line := range strings.Split(src, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "//") {
				body.WriteString(line + "\n")
			}
		}
	}
	if strings.Contains(body.String(), "CloseHandle") {
		t.Error("Stop が CloseHandle を呼んでいる。同期 ReadDirectoryChangesW の待機中は戻らない（Stop のコメント参照）")
	}
	if !strings.Contains(body.String(), "CancelIoEx") {
		t.Error("Stop が CancelIoEx を呼んでいない。待機中の ReadDirectoryChangesW が解けない")
	}
}

// 非同期フラグと nil OVERLAPPED を組み合わせていないこと。
//
// **その組み合わせの動作は未定義です。** 非同期ハンドルへの
// ReadDirectoryChangesW は即座に戻り、カーネルはその後で buf に書きます ——
// こちらは戻ってきた buf をすぐ読み、次の周回で同じ buf を渡し直すので、
// **カーネルの書き込みと Go 側の読み書きが重なります。**
func TestWatchDirectoryDoesNotMixOverlappedWithNilOverlapped(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("file_collector.go"))
	if err != nil {
		t.Fatalf("file_collector.go を読めません: %v", err)
	}
	src := string(b)

	i := strings.Index(src, "func (c *WindowsFileCollector) watchDirectory(")
	if i < 0 {
		t.Fatal("watchDirectory が見つかりません。走査が届いていません")
	}
	body := src[i:]
	if end := strings.Index(body, "\nfunc "); end > 0 {
		body = body[:end]
	}

	// **コメントは除きます。** なぜ外したのかを説明する文にも
	// FILE_FLAG_OVERLAPPED と書くので、素朴に走査すると自分の説明に当たります
	// （同じ罠を CI の走査でも踏みました）。
	var code strings.Builder
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		code.WriteString(line)
		code.WriteString("\n")
	}
	body = code.String()

	usesOverlappedFlag := regexp.MustCompile(`FILE_FLAG_OVERLAPPED`).MatchString(body)
	// ReadDirectoryChanges(..., &bytesReturned, nil, 0) の nil が OVERLAPPED。
	passesNilOverlapped := regexp.MustCompile(`ReadDirectoryChanges\((?s).*?nil,\s*\n?\s*0,\s*\n?\s*\)`).MatchString(body)

	if usesOverlappedFlag && passesNilOverlapped {
		t.Error("FILE_FLAG_OVERLAPPED で開いたハンドルに nil の OVERLAPPED を渡しています。\n" +
			"  **その組み合わせの動作は未定義で、カーネルの書き込みと読み出しが重なります**\n" +
			"  同期ハンドルにするか、正しい OVERLAPPED を渡してください")
	}
}

// fakeHandle returns a value that cannot be a live handle in this process.
//
// **実ハンドルと衝突させないこと。** 低い値を使うと、Stop がテストプロセス
// 自身のハンドルを閉じてしまいます。
func fakeHandle(i int) windows.Handle {
	return windows.Handle(uintptr(0xFFFF0000) + uintptr(i))
}

// setStopWaitTimeout shortens Stop's wait for the duration of a test and
// returns the restore func.
func setStopWaitTimeout(d time.Duration) func() {
	old := stopWaitTimeout
	stopWaitTimeout = d
	return func() { stopWaitTimeout = old }
}

// openDirHandle opens dir the same way watchDirectory does.
func openDirHandle(t *testing.T, dir string) windows.Handle {
	t.Helper()
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(p, windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	return h
}
