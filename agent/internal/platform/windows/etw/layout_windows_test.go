//go:build windows

package etw

import (
	"testing"
	"unsafe"
)

// Win32 構造体のレイアウト検証。
//
// このパッケージは OS に構造体を「バイト列として」渡す。1 フィールドでも
// サイズやオフセットがずれると、OS は隣のフィールドを読み書きする。症状は
// 「エラーは返らないがイベントが 1 件も来ない」「別プロセスの PID が入る」
// といった沈黙した誤りになり、実行時に気づけない。
//
// そのため、期待値は Microsoft の公開ヘッダ (evntrace.h / evntcons.h / tdh.h)
// に定義された x64 でのサイズであり、ここで固定する。値を「実測に合わせて」
// 書き換えてはいけない。合わないなら構造体定義の方が間違っている。
func TestStructSizes(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("64bit 前提のレイアウト検証")
	}

	cases := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"WNODE_HEADER", unsafe.Sizeof(wnodeHeader{}), 48},
		{"EVENT_TRACE_PROPERTIES", unsafe.Sizeof(eventTraceProperties{}), 120},
		{"ENABLE_TRACE_PARAMETERS", unsafe.Sizeof(enableTraceParameters{}), 48},
		{"EVENT_DESCRIPTOR", unsafe.Sizeof(eventDescriptor{}), 16},
		{"EVENT_HEADER", unsafe.Sizeof(eventHeader{}), 80},
		{"ETW_BUFFER_CONTEXT", unsafe.Sizeof(etwBufferContext{}), 4},
		{"EVENT_RECORD", unsafe.Sizeof(eventRecord{}), 112},
		{"EVENT_TRACE_HEADER", unsafe.Sizeof(eventTraceHeader{}), 48},
		{"EVENT_TRACE", unsafe.Sizeof(eventTrace{}), 88},
		{"TIME_ZONE_INFORMATION", unsafe.Sizeof(timeZoneInformation{}), 172},
		{"TRACE_LOGFILE_HEADER", unsafe.Sizeof(traceLogfileHeader{}), 280},
		{"EVENT_TRACE_LOGFILEW", unsafe.Sizeof(eventTraceLogfile{}), 448},
		{"TRACE_EVENT_INFO(header)", unsafe.Sizeof(traceEventInfo{}), 112},
		{"EVENT_PROPERTY_INFO", unsafe.Sizeof(eventPropertyInfo{}), 24},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("sizeof(%s) = %d, want %d", c.name, c.got, c.want)
		}
	}
}

// サイズが合っていても、途中のフィールドがずれていれば意味がない。
// OS がコールバックで書き込む/読み出す位置を個別に固定する。
func TestFieldOffsets(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("64bit 前提のレイアウト検証")
	}

	var props eventTraceProperties
	var rec eventRecord
	var logfile eventTraceLogfile
	var tei traceEventInfo

	cases := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		// StartTraceW が読む位置。オフセットは evntrace.h の宣言順から算出:
		// Wnode(48) → BufferSize 48 / MinimumBuffers 52 / MaximumBuffers 56 /
		// MaximumFileSize 60 / LogFileMode 64 / FlushTimer 68 / EnableFlags 72。
		{"EVENT_TRACE_PROPERTIES.LogFileMode", unsafe.Offsetof(props.LogFileMode), 64},
		{"EVENT_TRACE_PROPERTIES.EnableFlags", unsafe.Offsetof(props.EnableFlags), 72},
		{"EVENT_TRACE_PROPERTIES.LoggerNameOffset", unsafe.Offsetof(props.LoggerNameOffset), 116},

		// EventRecordCallback で読む位置
		{"EVENT_RECORD.EventHeader.ProcessID", unsafe.Offsetof(rec.EventHeader) + unsafe.Offsetof(rec.EventHeader.ProcessID), 12},
		{"EVENT_RECORD.EventHeader.Descriptor", unsafe.Offsetof(rec.EventHeader.Descriptor), 40},
		{"EVENT_RECORD.UserDataLength", unsafe.Offsetof(rec.UserDataLength), 86},
		{"EVENT_RECORD.UserData", unsafe.Offsetof(rec.UserData), 96},

		// OpenTraceW に渡す位置。ここがずれるとコールバックが呼ばれないか、
		// 呼ばれても別の関数ポインタに飛ぶ。
		{"EVENT_TRACE_LOGFILEW.ProcessTraceMode", unsafe.Offsetof(logfile.ProcessTraceMode), 28},
		{"EVENT_TRACE_LOGFILEW.LogfileHeader", unsafe.Offsetof(logfile.LogfileHeader), 120},
		{"EVENT_TRACE_LOGFILEW.BufferCallback", unsafe.Offsetof(logfile.BufferCallback), 400},
		{"EVENT_TRACE_LOGFILEW.EventRecordCallback", unsafe.Offsetof(logfile.EventRecordCallback), 424},
		{"EVENT_TRACE_LOGFILEW.Context", unsafe.Offsetof(logfile.Context), 440},

		// TdhGetEventInformation の戻り
		{"TRACE_EVENT_INFO.PropertyCount", unsafe.Offsetof(tei.PropertyCount), 100},
		{"TRACE_EVENT_INFO.TopLevelPropertyCount", unsafe.Offsetof(tei.TopLevelPropertyCount), 104},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("offsetof(%s) = %d, want %d", c.name, c.got, c.want)
		}
	}
}
