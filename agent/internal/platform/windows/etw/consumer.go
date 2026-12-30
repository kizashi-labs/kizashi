//go:build windows

package etw

import (
	"context"
	"fmt"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ERROR_CTX_CLOSE_PENDING。CloseTrace は「まだ ProcessTrace が動いている」
// ことを示すこの値を返すのが正常系で、失敗ではない。
const errorCtxClosePending = windows.Errno(7007)

// Consumer は 1 つ以上のセッションからリアルタイムでイベントを受け取る。
//
//	consumer := etw.NewRealTimeConsumer(ctx).FromSessions(session)
//	consumer.EventCallback = func(e *etw.Event) error { ... }
//	consumer.Start()
type Consumer struct {
	// EventCallback はイベントごとに呼ばれる。Start より前に設定すること。
	//
	// ETW のコールバックスレッド上で同期的に呼ばれる。ここで時間を使うと
	// トレースバッファが埋まってイベントが落ちるので、重い処理はチャネルへ
	// 逃がすこと（既存のコレクタはそうしている）。
	EventCallback func(*Event) error

	ctx context.Context

	mu       sync.Mutex
	sessions []Session
	handles  []uint64
	token    uintptr
	started  bool
	stopped  bool

	wg sync.WaitGroup
}

// NewRealTimeConsumer はコンシューマを用意する。ctx がキャンセルされると
// 自動的に Stop する。
func NewRealTimeConsumer(ctx context.Context) *Consumer {
	if ctx == nil {
		ctx = context.Background()
	}
	return &Consumer{ctx: ctx}
}

// FromSessions は購読対象のセッションを足す。自分自身を返すので
// NewRealTimeConsumer(ctx).FromSessions(s) と繋げられる。
func (c *Consumer) FromSessions(sessions ...Session) *Consumer {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessions = append(c.sessions, sessions...)
	return c
}

// ─── コールバックの登録簿 ──────────────────────────────────────
//
// EVENT_TRACE_LOGFILEW.Context に Go のポインタを直接入れることはできない
// (OS 側が保持し、Go のヒープ管理の外で生き続けるため)。整数のトークンを
// 入れておき、コールバック側でこの表から引く。
//
// windows.NewCallback はプロセスあたりの登録数に上限があるので、
// コンシューマごとではなくパッケージで 1 つだけ作る。

var (
	consumerRegMu sync.Mutex
	consumerReg   = map[uintptr]*Consumer{}
	consumerNext  uintptr
)

func registerConsumer(c *Consumer) uintptr {
	consumerRegMu.Lock()
	defer consumerRegMu.Unlock()
	consumerNext++
	consumerReg[consumerNext] = c
	return consumerNext
}

func unregisterConsumer(tok uintptr) {
	consumerRegMu.Lock()
	defer consumerRegMu.Unlock()
	delete(consumerReg, tok)
}

func lookupConsumer(tok uintptr) *Consumer {
	consumerRegMu.Lock()
	defer consumerRegMu.Unlock()
	return consumerReg[tok]
}

// 引数は uintptr ではなく *eventRecord で受ける。uintptr から
// unsafe.Pointer への変換は go vet が正しく警告する操作であり
// (GC から見えない整数を再びポインタとして扱うため)、コールバックの
// シグネチャで型を付ければその変換自体が不要になる。
var eventRecordCallback = windows.NewCallback(func(rec *eventRecord) uintptr {
	if rec == nil {
		return 0
	}
	c := lookupConsumer(rec.UserContext)
	if c == nil || c.EventCallback == nil {
		return 0
	}
	// コールバック内の panic は OS のスレッド上で起きるためプロセスごと落ちる。
	// 1 件のイベントのために収集全体を止めない。
	defer func() { _ = recover() }()
	_ = c.EventCallback(decodeEvent(rec))
	return 0
})

// ─── 開始・停止 ────────────────────────────────────────────────

// Start はセッションを開き、ProcessTrace をバックグラウンドで回し始める。
func (c *Consumer) Start() error {
	c.mu.Lock()
	if c.started {
		c.mu.Unlock()
		return fmt.Errorf("etw: consumer はすでに開始しています")
	}
	if len(c.sessions) == 0 {
		c.mu.Unlock()
		return fmt.Errorf("etw: 購読するセッションがありません")
	}
	c.started = true
	c.token = registerConsumer(c)
	sessions := append([]Session(nil), c.sessions...)
	token := c.token
	c.mu.Unlock()

	handles := make([]uint64, 0, len(sessions))
	for _, s := range sessions {
		h, err := openTrace(s.TraceName(), token)
		if err != nil {
			for _, opened := range handles {
				_ = closeTrace(opened)
			}
			unregisterConsumer(token)
			c.mu.Lock()
			c.started = false
			c.mu.Unlock()
			return err
		}
		handles = append(handles, h)
	}

	c.mu.Lock()
	c.handles = handles
	c.mu.Unlock()

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		processTrace(handles)
	}()

	// ctx のキャンセルで停止する。Stop が先に呼ばれた場合は
	// stopped フラグで二重停止を防ぐ。
	go func() {
		<-c.ctx.Done()
		_ = c.Stop()
	}()

	return nil
}

// Stop はトレースを閉じ、ProcessTrace が戻るまで待つ。
// 複数回呼んでも安全（呼び出し側はエラー経路で無条件に呼ぶ）。
func (c *Consumer) Stop() error {
	c.mu.Lock()
	if c.stopped || !c.started {
		c.mu.Unlock()
		return nil
	}
	c.stopped = true
	handles := c.handles
	c.handles = nil
	token := c.token
	c.mu.Unlock()

	var firstErr error
	for _, h := range handles {
		if err := closeTrace(h); err != nil && firstErr == nil {
			firstErr = err
		}
	}

	c.wg.Wait()
	unregisterConsumer(token)
	return firstErr
}

// Wait は ProcessTrace が戻るまでブロックする。
//
// 戻る理由は 2 つある。自分で Stop したか、セッションが外部から奪われた
// (同名セッションを別のツールが開いた、あるいは NT Kernel Logger を横取り
// された) か。呼び出し側の監視ループはこれで後者を検知して張り直す。
func (c *Consumer) Wait() {
	c.wg.Wait()
}

// ─── Win32 呼び出し ────────────────────────────────────────────

func openTrace(name string, token uintptr) (uint64, error) {
	nameUTF16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}

	logfile := eventTraceLogfile{
		LoggerName:          nameUTF16,
		ProcessTraceMode:    processTraceModeRealTime | processTraceModeEventRecord,
		EventRecordCallback: eventRecordCallback,
		Context:             token,
	}

	r, _, _ := procOpenTraceW.Call(uintptr(unsafe.Pointer(&logfile)))
	h := uint64(r)
	if h == invalidProcessTraceHandle {
		return 0, fmt.Errorf("etw: OpenTraceW(%s): %w", name, windows.GetLastError())
	}
	return h, nil
}

func processTrace(handles []uint64) {
	if len(handles) == 0 {
		return
	}
	// ProcessTrace は戻るまでブロックする。CloseTrace で戻る。
	_, _, _ = procProcessTrace.Call(
		uintptr(unsafe.Pointer(&handles[0])),
		uintptr(len(handles)),
		0, // StartTime: 制限なし
		0, // EndTime:   制限なし
	)
}

func closeTrace(h uint64) error {
	r, _, _ := procCloseTrace.Call(uintptr(h))
	switch e := windows.Errno(r); e {
	case 0, errorCtxClosePending:
		// CLOSE_PENDING は「ProcessTrace はこれから戻る」という正常系。
		return nil
	default:
		return fmt.Errorf("etw: CloseTrace: %w", e)
	}
}
