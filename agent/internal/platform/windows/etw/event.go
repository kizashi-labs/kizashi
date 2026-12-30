//go:build windows

package etw

import "time"

// Event はデコード済みの ETW イベント 1 件。
//
// フィールド構成は既存のコレクタが参照している形に合わせてある
// (e.System.EventID / e.System.Opcode.Value / e.System.Execution.ProcessID /
// e.EventData / e.GetPropertyString)。
type Event struct {
	System EventSystem

	// EventData はプロパティ名 → 文字列化した値。
	// TdhFormatProperty が返した表現をそのまま入れる（IPv4 なら "10.0.0.1"、
	// FILETIME なら日時表記）。プロパティを 1 つもデコードできなかった場合は
	// 空の map であり、nil にはしない。
	EventData map[string]string
}

// EventSystem は EVENT_HEADER 由来のメタデータ。
type EventSystem struct {
	Provider    EventProvider
	EventID     uint16
	Version     uint8
	Level       uint8
	Opcode      EventOpcode
	Task        uint16
	Keywords    uint64
	TimeCreated EventTimeCreated
	Execution   EventExecution
}

// EventProvider はイベントを出したプロバイダ。
type EventProvider struct {
	GUID string
}

// EventOpcode は EVENT_DESCRIPTOR.Opcode。
// カーネルプロバイダでは Start/End の区別がここに入る。
type EventOpcode struct {
	Value uint8
}

// EventTimeCreated はイベントのタイムスタンプ。
type EventTimeCreated struct {
	SystemTime time.Time
}

// EventExecution はイベントを発生させたプロセス/スレッド。
type EventExecution struct {
	ProcessID uint32
	ThreadID  uint32
}

// GetPropertyString は名前でプロパティを引く。
// 第 2 戻り値は「そのプロパティが存在したか」。値が空文字なのと、
// プロパティ自体が無いのを呼び出し側が区別できるようにしている。
func (e *Event) GetPropertyString(name string) (string, bool) {
	if e == nil || e.EventData == nil {
		return "", false
	}
	v, ok := e.EventData[name]
	return v, ok
}
