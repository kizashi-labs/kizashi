//go:build windows

package etw

import (
	"fmt"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Session は Consumer が購読できるトレースセッション。
// 実装は RealTimeSession だけだが、Consumer 側が具象型に依存しないよう
// インタフェースを挟む。
type Session interface {
	// TraceName は OpenTraceW に渡すセッション名。
	TraceName() string
	Start() error
	Stop() error
}

// RealTimeSession はリアルタイムモードの ETW セッション。
//
// 通常のプロバイダ用セッションと、NT Kernel Logger の両方を表す。両者は
// StartTraceW に渡す内容が違うだけで、開始・停止・購読の扱いは同じ。
type RealTimeSession struct {
	mu sync.Mutex

	name string

	// kernel が true のとき NT Kernel Logger。名前は OS 固定で、
	// Wnode.Guid に SystemTraceControlGuid を、EnableFlags に
	// EVENT_TRACE_FLAG_* を入れる必要がある。
	kernel      bool
	kernelFlags uint32

	handle  uint64
	started bool

	// Start より先に EnableProvider されたプロバイダ。Start 時にまとめて有効化する。
	pending []Provider
}

// NewRealTimeSession は名前付きのリアルタイムセッションを用意する。
// この時点では OS 上のセッションはまだ作られない（Start または
// EnableProvider で作られる）。
func NewRealTimeSession(name string) *RealTimeSession {
	return &RealTimeSession{name: name}
}

// NewKernelRealTimeSession は NT Kernel Logger を用意する。
// flags は EVENT_TRACE_FLAG_* の論理和。
func NewKernelRealTimeSession(flags ...uint32) *RealTimeSession {
	var f uint32
	for _, v := range flags {
		f |= v
	}
	return &RealTimeSession{name: kernelLoggerName, kernel: true, kernelFlags: f}
}

// TraceName は Session を満たす。
func (s *RealTimeSession) TraceName() string { return s.name }

// Start はセッションを開始する。すでに開始済みなら何もしない。
//
// 同名のセッションが残っている場合 (ERROR_ALREADY_EXISTS) は、それを停止して
// から張り直す。ETW セッションはプロセスが死んでも OS 側に残るため、
// エージェントがクラッシュした後の再起動で必ずこれを踏む。ここで諦めると
// 「一度落ちたらもう二度と収集できない」エージェントになる。
func (s *RealTimeSession) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.startLocked()
}

func (s *RealTimeSession) startLocked() error {
	if s.started {
		return nil
	}

	h, err := s.startTrace()
	if err == windows.ERROR_ALREADY_EXISTS {
		// 残骸を掃除して 1 回だけ再試行する。
		_ = stopTraceByName(s.name)
		h, err = s.startTrace()
	}
	if err != nil {
		return fmt.Errorf("etw: StartTraceW(%s): %w", s.name, err)
	}

	s.handle = h
	s.started = true
	trackLive(s, h, s.name)

	for _, p := range s.pending {
		if err := s.enableLocked(p); err != nil {
			// 1 つでも有効化できないならセッションを残さない。
			// 残すと「セッションはあるがイベントが来ない」状態になり、
			// 次回起動時に ERROR_ALREADY_EXISTS だけが見える。
			_ = s.stopLocked()
			return err
		}
	}
	s.pending = nil
	return nil
}

// startTrace は StartTraceW を 1 回呼ぶ。
//
// EVENT_TRACE_PROPERTIES はセッション名を構造体の「後ろ」に連結した可変長
// バッファとして渡す約束になっている。LoggerNameOffset がその位置を指す。
func (s *RealTimeSession) startTrace() (uint64, error) {
	nameUTF16, err := windows.UTF16FromString(s.name)
	if err != nil {
		return 0, err
	}

	const propsSize = unsafe.Sizeof(eventTraceProperties{})
	total := int(propsSize) + len(nameUTF16)*2
	buf := make([]byte, total)
	props := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))

	props.Wnode.BufferSize = uint32(total)
	props.Wnode.Flags = wnodeFlagTracedGUID
	props.Wnode.ClientContext = 1 // QPC を時刻源にする
	props.LogFileMode = eventTraceRealTimeMode
	props.LoggerNameOffset = uint32(propsSize)

	// バッファは 64KB × 最大 64 枚。プロセス生成のような高頻度イベントで
	// 取りこぼさない程度に取る。FlushTimer を 1 秒にしないと、静かな時間帯に
	// バッファが埋まるまでイベントが届かない（リアルタイムのつもりで数分遅れる）。
	props.BufferSize = 64
	props.MinimumBuffers = 8
	props.MaximumBuffers = 64
	props.FlushTimer = 1

	if s.kernel {
		props.Wnode.GUID = systemTraceControlGUID
		props.EnableFlags = s.kernelFlags
	}

	// 名前を構造体の直後にコピーする。
	copy(buf[propsSize:], unsafe.Slice((*byte)(unsafe.Pointer(&nameUTF16[0])), len(nameUTF16)*2))

	var handle uint64
	r, _, _ := procStartTraceW.Call(
		uintptr(unsafe.Pointer(&handle)),
		uintptr(unsafe.Pointer(&nameUTF16[0])),
		uintptr(unsafe.Pointer(props)),
	)
	if r != 0 {
		return 0, windows.Errno(r)
	}
	return handle, nil
}

// EnableProvider はプロバイダを有効化する。セッションが未開始なら開始する。
//
// 呼び出し側は NewRealTimeSession の直後に EnableProvider を呼び、Start を
// 明示的には呼ばない。その形をそのまま動かすための遅延開始。
func (s *RealTimeSession) EnableProvider(p Provider) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.started {
		s.pending = append(s.pending, p)
		return s.startLocked()
	}
	return s.enableLocked(p)
}

func (s *RealTimeSession) enableLocked(p Provider) error {
	level := p.EnableLevel
	if level == 0 {
		level = traceLevelVerbose
	}

	params := enableTraceParameters{
		Version: 2, // ENABLE_TRACE_PARAMETERS_VERSION_2
	}
	guid := p.GUID

	r, _, _ := procEnableTraceEx2.Call(
		uintptr(s.handle),
		uintptr(unsafe.Pointer(&guid)),
		uintptr(eventControlCodeEnableProvider),
		uintptr(level),
		uintptr(p.MatchAnyKeyword),
		uintptr(p.MatchAllKeyword),
		0, // Timeout: 0 = 非同期
		uintptr(unsafe.Pointer(&params)),
	)
	if r != 0 {
		return fmt.Errorf("etw: EnableTraceEx2(%s): %w", guid.String(), windows.Errno(r))
	}
	return nil
}

// Stop はセッションを停止する。未開始でも安全に呼べる（呼び出し側は
// エラー経路で無条件に Stop している）。
func (s *RealTimeSession) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopLocked()
}

func (s *RealTimeSession) stopLocked() error {
	if !s.started {
		return nil
	}
	s.started = false
	h := s.handle
	s.handle = 0
	// 止める前に欠落の累計を読み、止めたセッションの分として移す。
	// 読まずに止めると、そのセッションで起きた欠落が数えた側から消える。
	retireLive(s)
	return controlTrace(h, s.name, eventTraceControlStop)
}

// stopTraceByName はハンドルを持っていないセッションを名前で停止する。
// 前回のプロセスが残していったセッションの掃除に使う。
func stopTraceByName(name string) error {
	return controlTrace(0, name, eventTraceControlStop)
}

func controlTrace(handle uint64, name string, code uint32) error {
	nameUTF16, err := windows.UTF16FromString(name)
	if err != nil {
		return err
	}

	// ControlTraceW も StartTraceW と同じ可変長バッファを要求する。
	// LoggerNameOffset を埋めないと ERROR_INVALID_PARAMETER になる。
	const propsSize = unsafe.Sizeof(eventTraceProperties{})
	total := int(propsSize) + len(nameUTF16)*2
	buf := make([]byte, total)
	props := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	props.Wnode.BufferSize = uint32(total)
	props.LoggerNameOffset = uint32(propsSize)
	copy(buf[propsSize:], unsafe.Slice((*byte)(unsafe.Pointer(&nameUTF16[0])), len(nameUTF16)*2))

	r, _, _ := procControlTraceW.Call(
		uintptr(handle),
		uintptr(unsafe.Pointer(&nameUTF16[0])),
		uintptr(unsafe.Pointer(props)),
		uintptr(code),
	)
	switch windows.Errno(r) {
	case 0:
		return nil
	case windows.ERROR_WMI_INSTANCE_NOT_FOUND:
		// もう無い。停止としては成功。
		return nil
	default:
		return fmt.Errorf("etw: ControlTraceW(%s): %w", name, windows.Errno(r))
	}
}
