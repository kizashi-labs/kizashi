//go:build windows

package etw

import (
	"strconv"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// decodeEvent は EVENT_RECORD を Event に変換する。
//
// プロパティのデコードは TDH (Trace Data Helper) に任せる。プロバイダごとの
// スキーマは OS が持っているので、こちらで型ごとの分解を書く必要はない。
// TdhFormatProperty は IPv4/IPv6・FILETIME・SID なども人が読める形にしてくれる。
func decodeEvent(r *eventRecord) *Event {
	e := &Event{EventData: map[string]string{}}

	h := &r.EventHeader
	e.System.Provider.GUID = h.ProviderID.String()
	e.System.EventID = h.Descriptor.ID
	e.System.Version = h.Descriptor.Version
	e.System.Level = h.Descriptor.Level
	e.System.Opcode.Value = h.Descriptor.Opcode
	e.System.Task = h.Descriptor.Task
	e.System.Keywords = h.Descriptor.Keyword
	e.System.Execution.ProcessID = h.ProcessID
	e.System.Execution.ThreadID = h.ThreadID
	e.System.TimeCreated.SystemTime = filetimeToTime(h.TimeStamp)

	// MOF ベースのカーネルイベント (classic header) は EventDescriptor.Id が
	// 常に 0 で、代わりに Opcode が意味を持つ。呼び出し側の
	// process_etw.go が Opcode で分岐しているのはそのため。ここでは補正しない。

	decodeProperties(r, e.EventData)
	return e
}

// filetimeToTime は EVENT_HEADER.TimeStamp (100ns 単位・1601-01-01 起点) を
// time.Time にする。セッションを QPC で開始しているが、EVENT_HEADER の
// TimeStamp は OS が FILETIME に正規化して渡してくる。
func filetimeToTime(ft int64) time.Time {
	const ticksPerSecond = 10_000_000
	const epochDiffSeconds = 11644473600 // 1601-01-01 から 1970-01-01 までの秒数
	sec := ft/ticksPerSecond - epochDiffSeconds
	nsec := (ft % ticksPerSecond) * 100
	return time.Unix(sec, nsec)
}

// decodeProperties は UserData を先頭から順に読み、プロパティ名 → 文字列 を埋める。
//
// TdhFormatProperty は「消費したバイト数」を返すので、それを足しながら前へ進む。
// 途中で 1 つでも解釈に失敗したら、そこで打ち切る。位置がずれた状態で読み進めると
// 以降のプロパティが全部でたらめな値になり、しかも見た目は正常なので、
// 「間違った値が入る」より「値が無い」方が呼び出し側にとって安全。
func decodeProperties(r *eventRecord, out map[string]string) {
	info, buf := getEventInformation(r)
	if info == nil {
		return
	}

	pointerSize := uint32(8)
	if r.EventHeader.Flags&eventHeaderFlag32BitHeader != 0 {
		pointerSize = 4
	}

	userData := r.UserData
	remaining := r.UserDataLength

	// 直前までにデコードした整数値。可変長プロパティの length/count が
	// 「別のプロパティの値」で与えられる場合の参照先になる。
	intValues := make([]uint32, info.TopLevelPropertyCount)

	props := propertyInfoArray(buf, info)

	for i := uint32(0); i < info.TopLevelPropertyCount; i++ {
		if remaining == 0 {
			return
		}
		p := &props[i]

		// 構造体プロパティは中身の分解が必要で、消費バイト数を自前で
		// 計算しないと後続がずれる。使っているプロバイダには出てこないので
		// 実装せず、出会ったら打ち切る（誤った値を作らない）。
		if p.Flags&propertyStruct != 0 {
			return
		}

		name := utf16AtOffset(buf, p.NameOffset)
		if name == "" {
			return
		}

		length, ok := resolveLength(p, props, intValues, pointerSize)
		if !ok {
			return
		}
		count, ok := resolveCount(p, props, intValues)
		if !ok {
			return
		}

		var value string
		for c := uint16(0); c < count; c++ {
			s, consumed, ok := formatProperty(buf, info, pointerSize, p, length, remaining, userData)
			if !ok {
				return
			}
			if consumed == 0 || consumed > remaining {
				// 進まない/行き過ぎ。無限ループと領域外読み出しを防ぐ。
				return
			}
			userData += uintptr(consumed)
			remaining -= consumed

			if c == 0 {
				value = s
			} else {
				value += "," + s
			}
			if remaining == 0 {
				break
			}
		}

		out[name] = value
		if v, err := strconv.ParseUint(value, 10, 32); err == nil {
			intValues[i] = uint32(v)
		}
	}
}

// resolveLength はプロパティのバイト長を決める。
// PropertyParamLength が立っている場合、長さは「別のプロパティの値」で与えられる。
func resolveLength(p *eventPropertyInfo, props []eventPropertyInfo, intValues []uint32, pointerSize uint32) (uint16, bool) {
	if p.Flags&propertyParamLength != 0 {
		idx := int(p.Length)
		if idx < 0 || idx >= len(intValues) {
			return 0, false
		}
		return uint16(intValues[idx]), true
	}
	// ポインタ型は宣言上の長さが 0 のことがある。実際の幅を入れる。
	if p.InType == tdhInTypePointer && p.Length == 0 {
		return uint16(pointerSize), true
	}
	return p.Length, true
}

// resolveCount は配列プロパティの要素数を決める。
func resolveCount(p *eventPropertyInfo, props []eventPropertyInfo, intValues []uint32) (uint16, bool) {
	if p.Flags&propertyParamCount != 0 {
		idx := int(p.Count)
		if idx < 0 || idx >= len(intValues) {
			return 0, false
		}
		n := intValues[idx]
		if n == 0 || n > 1024 {
			// 0 は「要素なし」、極端に大きい値は壊れたメタデータ。
			return 0, false
		}
		return uint16(n), true
	}
	if p.Count == 0 {
		return 1, true
	}
	return p.Count, true
}

// formatProperty は TdhFormatProperty を 1 回呼ぶ。
func formatProperty(buf []byte, info *traceEventInfo, pointerSize uint32,
	p *eventPropertyInfo, length, userDataLen uint16, userData uintptr) (string, uint16, bool) {

	out := make([]uint16, 256)
	size := uint32(len(out) * 2)
	var consumed uint16

	call := func() windows.Errno {
		r, _, _ := procTdhFormatPropert.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			0, // MapInfo: 値マップは引かない（数値のまま返る）
			uintptr(pointerSize),
			uintptr(p.InType),
			uintptr(p.OutType),
			uintptr(length),
			uintptr(userDataLen),
			userData,
			uintptr(unsafe.Pointer(&size)),
			uintptr(unsafe.Pointer(&out[0])),
			uintptr(unsafe.Pointer(&consumed)),
		)
		return windows.Errno(r)
	}

	if err := call(); err != 0 {
		if err != windows.ERROR_INSUFFICIENT_BUFFER {
			return "", 0, false
		}
		// size に必要バイト数が入って返ってくる。
		out = make([]uint16, size/2+1)
		if err := call(); err != 0 {
			return "", 0, false
		}
	}

	return windows.UTF16ToString(out), consumed, true
}

// getEventInformation は TdhGetEventInformation でイベントのスキーマを取る。
// 返り値の *traceEventInfo は buf の先頭を指す（buf を生かしておく必要がある）。
func getEventInformation(r *eventRecord) (*traceEventInfo, []byte) {
	var size uint32
	rr, _, _ := procTdhGetEventInfo.Call(
		uintptr(unsafe.Pointer(r)), 0, 0, 0,
		uintptr(unsafe.Pointer(&size)),
	)
	if windows.Errno(rr) != windows.ERROR_INSUFFICIENT_BUFFER || size == 0 {
		// スキーマが登録されていないプロバイダ（サードパーティの古い MOF など）。
		// ヘッダ由来の情報だけで返す。
		return nil, nil
	}

	buf := make([]byte, size)
	rr, _, _ = procTdhGetEventInfo.Call(
		uintptr(unsafe.Pointer(r)), 0, 0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if windows.Errno(rr) != 0 {
		return nil, nil
	}
	if uintptr(size) < unsafe.Sizeof(traceEventInfo{}) {
		return nil, nil
	}
	return (*traceEventInfo)(unsafe.Pointer(&buf[0])), buf
}

// propertyInfoArray は TRACE_EVENT_INFO 直後に並ぶ EVENT_PROPERTY_INFO 配列を
// スライスとして見る。境界を超える件数が入っていたら切り詰める（壊れた
// メタデータで領域外を読まないため）。
func propertyInfoArray(buf []byte, info *traceEventInfo) []eventPropertyInfo {
	const headerSize = unsafe.Sizeof(traceEventInfo{})
	const entrySize = unsafe.Sizeof(eventPropertyInfo{})

	n := uintptr(info.PropertyCount)
	if max := (uintptr(len(buf)) - headerSize) / entrySize; n > max {
		n = max
	}
	if n == 0 {
		return nil
	}
	base := unsafe.Pointer(&buf[headerSize])
	return unsafe.Slice((*eventPropertyInfo)(base), n)
}

// utf16AtOffset は TRACE_EVENT_INFO バッファ内のオフセットにある
// NUL 終端 UTF-16 文字列を読む。
func utf16AtOffset(buf []byte, off uint32) string {
	if off == 0 || uintptr(off)+2 > uintptr(len(buf)) {
		return ""
	}
	// 残りを uint16 列として見て、最初の NUL までを取る。
	n := (uintptr(len(buf)) - uintptr(off)) / 2
	if n == 0 {
		return ""
	}
	u := unsafe.Slice((*uint16)(unsafe.Pointer(&buf[off])), n)
	for i, c := range u {
		if c == 0 {
			return windows.UTF16ToString(u[:i])
		}
	}
	return windows.UTF16ToString(u)
}
