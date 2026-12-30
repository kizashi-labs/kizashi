//go:build windows

package etw

import (
	"fmt"
	"log/slog"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/edr-platform/agent/internal/telemetryloss"
)

// ─── ETW の欠落を数える（2026-12-11） ───────────────────────────────────────
//
// ETW のセッションは、消費側が追いつかないとイベントやバッファを捨て、その数を
// EVENT_TRACE_PROPERTIES の EventsLost / RealTimeBuffersLost に積む。
// **製品の agent はそれを一度も読んでいなかった**（ControlTrace は STOP でしか
// 呼ばない）。ENDPOINT-01 の agent.log 51MB に events_lost の行は 0 —— 「欠落 0」
// ではなく「読んでいない」だった。
//
// ここでは動いている全セッションを控え、ハートビートのたびに QUERY で累計を
// 読む（telemetryloss.RegisterSource）。止めたセッションの分は止める直前に
// 読んで足しておくので、再起動したセッションの分も消えない。

// liveSession は控えているセッションの、QUERY に要る値。s.mu を取らずに
// 読めるように、開始したときに写しておく。
//
// lastEvents / lastBuffers は最後に読めた累計。★QUERY が失敗した回は 0 では
// なくこれを足す。0 にすると合計が一時的に減り（100 → 0 → 100）、サーバは
// 減少を agent の再起動と読んで同じ 100 件をもう 1 度数える（Codex の指摘）。
type liveSession struct {
	handle      uint64
	name        string
	lastEvents  uint64
	lastBuffers uint64
}

// read は QUERY して最後に読めた累計を更新し、足すべき値を返す（liveMu を
// 持って呼ぶ）。失敗したら最後に読めた値を返す。ETW の累計は減らないが、
// 念のため前回より小さい値は採らない。
func (ls *liveSession) read() (ev, rt uint64, err error) {
	e, r, err := queryLost(ls.handle, ls.name)
	if err == nil {
		ls.lastEvents = max(ls.lastEvents, uint64(e))
		ls.lastBuffers = max(ls.lastBuffers, uint64(r))
	}
	return ls.lastEvents, ls.lastBuffers, err
}

var (
	// liveMu は「動いているセッションの累計」と「止めたセッションの累計」を
	// 1 つの錠で守る。
	//
	// ★**合計は錠の中で一度に取る。** 以前は止めたセッションの分を
	// telemetryloss.Add で先に足し、動いている分を後から QUERY していた。
	// ハートビートの読み取りとセッションの停止が重なると、止めた分は古い値で、
	// 動いている分からはそのセッションが既に外れていて、合計が一時的に
	// 減った（100 → 0 → 100）。サーバは累計の減少を agent の再起動と読むので、
	// 同じ 100 件を 2 度数えていた（Codex の指摘）。いまは移し替えと合計が
	// 同じ錠の下にあるので、各セッションの分はちょうど 1 度だけ入る。
	liveMu         sync.Mutex
	live           = map[*RealTimeSession]*liveSession{}
	retiredEvents  uint64
	retiredBuffers uint64
)

func init() {
	telemetryloss.RegisterSource(telemetryloss.ETWEventsLost, func() uint64 {
		ev, _ := lostTotals()
		return ev
	})
	telemetryloss.RegisterSource(telemetryloss.ETWRealTimeBuffersLost, func() uint64 {
		_, rt := lostTotals()
		return rt
	})
}

// trackLive は開始したセッションを控える（s.mu を持った状態で呼ばれる）。
func trackLive(s *RealTimeSession, handle uint64, name string) {
	liveMu.Lock()
	live[s] = &liveSession{handle: handle, name: name}
	liveMu.Unlock()
}

// retireLive は止める直前のセッションの最後の累計を読み、控えから外して
// 止めた分へ移す。**読むことと移すことを liveMu の中で一度に行う**ので、
// lostTotals はこのセッションを「動いている分」か「止めた分」のどちらか
// ちょうど一方でしか見ない（s.mu を持った状態で呼ばれる。順番は s.mu → liveMu）。
func retireLive(s *RealTimeSession) {
	liveMu.Lock()
	defer liveMu.Unlock()
	ls, ok := live[s]
	if !ok {
		return
	}
	delete(live, s)
	// 読めなくても最後に読めた分は移す（落とすと合計が減る）。
	ev, rt, _ := ls.read()
	retiredEvents += ev
	retiredBuffers += rt
}

// lostTotals は止めた分と動いている分を合わせた累計を返す。読めなかった
// セッションは最後に読めた累計を足す（合計を減らさない）。
//
// ★s.mu は取らない（控えに写した handle を使う）。stopLocked は s.mu を
// 持ったまま liveMu を取るので、ここで liveMu の中から s.mu を取ると詰まる。
// 控えにある間はまだ止められていない（止める前に retireLive が外す）ので、
// handle は有効である。
func lostTotals() (eventsLost, rtBuffersLost uint64) {
	liveMu.Lock()
	defer liveMu.Unlock()
	eventsLost, rtBuffersLost = retiredEvents, retiredBuffers
	var failed []string
	var lastErr error
	for _, ls := range live {
		ev, rt, err := ls.read()
		eventsLost += ev
		rtBuffersLost += rt
		if err != nil {
			failed = append(failed, ls.name)
			lastErr = err
		}
	}
	// 読めなかったセッションの分は最後に読めた値で足している（その後の増分は
	// 入っていない）。黙ると気づけないので、1 時間に 1 回だけ出す（ハートビートごとには出さない）。
	if len(failed) > 0 && time.Since(lastQueryWarn) >= time.Hour {
		lastQueryWarn = time.Now()
		slog.Warn("[etw] セッションの欠落数を読めませんでした。最後に読めた値で数えています",
			"sessions", failed, "error", lastErr)
	}
	return eventsLost, rtBuffersLost
}

// lastQueryWarn は lostTotals の警告を間引く（liveMu を持って読み書きする）。
var lastQueryWarn time.Time

// Lost はこのセッションの EventsLost と RealTimeBuffersLost を返す。
// 開始していなければ 0。
func (s *RealTimeSession) Lost() (eventsLost, rtBuffersLost uint32, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.started {
		return 0, 0, nil
	}
	return queryLost(s.handle, s.name)
}

// queryLost は ControlTraceW(EVENT_TRACE_CONTROL_QUERY) で累計を読む。
//
// 出力のためにセッション名とログファイル名の領域を構造体の後ろに用意する
// （QUERY では OS が両方を書き戻す。足りないと ERROR_MORE_DATA）。
func queryLost(handle uint64, name string) (uint32, uint32, error) {
	nameUTF16, err := windows.UTF16FromString(name)
	if err != nil {
		return 0, 0, err
	}
	const propsSize = unsafe.Sizeof(eventTraceProperties{})
	const nameRoom = 1024 * 2 // 名前とファイル名それぞれ 1024 文字分
	total := int(propsSize) + nameRoom*2
	buf := make([]byte, total)
	props := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	props.Wnode.BufferSize = uint32(total)
	props.LoggerNameOffset = uint32(propsSize)
	props.LogFileNameOffset = uint32(propsSize) + nameRoom

	r, _, _ := procControlTraceW.Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(&nameUTF16[0])),
		uintptr(unsafe.Pointer(props)),
		uintptr(eventTraceControlQuery),
	)
	if r != 0 {
		return 0, 0, fmt.Errorf("etw: ControlTraceW(QUERY %s): %w", name, windows.Errno(r))
	}
	return props.EventsLost, props.RealTimeBuffersLost, nil
}
