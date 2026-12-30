//go:build windows

package etw

import (
	"golang.org/x/sys/windows"
)

// ─── DLL / プロシージャ ────────────────────────────────────────
//
// いずれも OS 同梱の公開 API。LazyDLL なので、最初に呼ぶまで解決されない。

var (
	advapi32 = windows.NewLazySystemDLL("advapi32.dll")
	tdhDLL   = windows.NewLazySystemDLL("tdh.dll")

	procStartTraceW      = advapi32.NewProc("StartTraceW")
	procControlTraceW    = advapi32.NewProc("ControlTraceW")
	procEnableTraceEx2   = advapi32.NewProc("EnableTraceEx2")
	procOpenTraceW       = advapi32.NewProc("OpenTraceW")
	procProcessTrace     = advapi32.NewProc("ProcessTrace")
	procCloseTrace       = advapi32.NewProc("CloseTrace")
	procTdhGetEventInfo  = tdhDLL.NewProc("TdhGetEventInformation")
	procTdhFormatPropert = tdhDLL.NewProc("TdhFormatProperty")
)

// ─── 定数 ──────────────────────────────────────────────────────

const (
	// WNODE_HEADER.Flags
	wnodeFlagTracedGUID = 0x00020000

	// EVENT_TRACE_PROPERTIES.LogFileMode
	eventTraceRealTimeMode = 0x00000100

	// EVENT_TRACE_LOGFILEW.ProcessTraceMode
	processTraceModeRealTime    = 0x00000100
	processTraceModeEventRecord = 0x10000000

	// ControlTraceW の ControlCode
	eventTraceControlQuery = 0
	eventTraceControlStop  = 1

	// EnableTraceEx2 の ControlCode
	eventControlCodeEnableProvider  = 1
	eventControlCodeDisableProvider = 0

	// TRACE_LEVEL_*
	traceLevelVerbose = 5

	// EVENT_HEADER.Flags
	eventHeaderFlagStringOnly    = 0x0004
	eventHeaderFlag32BitHeader   = 0x0020
	eventHeaderFlag64BitHeader   = 0x0040
	eventHeaderFlagClassicHeader = 0x0100

	// ProcessTrace に渡せない不正ハンドル値（64bit）
	invalidProcessTraceHandle = ^uint64(0)

	// NT Kernel Logger。マシンに 1 つだけ存在できる特別なセッション。
	kernelLoggerName = "NT Kernel Logger"
)

// EVENT_TRACE_FLAG_* — NT Kernel Logger の EnableFlags。
// 呼び出し側が使っているのは PROCESS だけだが、意味が読み取れるよう周辺も置く。
const (
	EVENT_TRACE_FLAG_PROCESS       uint32 = 0x00000001
	EVENT_TRACE_FLAG_THREAD        uint32 = 0x00000002
	EVENT_TRACE_FLAG_IMAGE_LOAD    uint32 = 0x00000004
	EVENT_TRACE_FLAG_DISK_FILE_IO  uint32 = 0x00000200
	EVENT_TRACE_FLAG_NETWORK_TCPIP uint32 = 0x00010000
	EVENT_TRACE_FLAG_REGISTRY      uint32 = 0x00020000
)

// SystemTraceControlGuid — NT Kernel Logger セッションの GUID。
var systemTraceControlGUID = windows.GUID{
	Data1: 0x9e814aad,
	Data2: 0x3204,
	Data3: 0x11d2,
	Data4: [8]byte{0x9a, 0x82, 0x00, 0x60, 0x08, 0xa8, 0x69, 0x39},
}

// ─── 構造体 ────────────────────────────────────────────────────
//
// レイアウトは 64bit (amd64 / arm64) 前提。各フィールドのオフセットは
// layout_windows_test.go で実測している。union はもっとも都合のよい
// 1 メンバだけを持たせ、使わないメンバは名前に残さない。

// WNODE_HEADER
type wnodeHeader struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	GUID              windows.GUID
	ClientContext     uint32
	Flags             uint32
}

// EVENT_TRACE_PROPERTIES。x64 で 120 バイト。
// StartTraceW にはこの構造体の直後にセッション名 (UTF-16) を連結した
// 可変長バッファを渡す。LoggerNameOffset がその位置を指す。
type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      windows.Handle
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

// ENABLE_TRACE_PARAMETERS
type enableTraceParameters struct {
	Version          uint32
	EnableProperty   uint32
	ControlFlags     uint32
	SourceID         windows.GUID
	EnableFilterDesc uintptr
	FilterDescCount  uint32
	_                uint32 // 末尾パディング（8 バイト境界）
}

// EVENT_DESCRIPTOR。16 バイト。
type eventDescriptor struct {
	ID      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

// EVENT_HEADER。80 バイト。
type eventHeader struct {
	Size          uint16
	HeaderType    uint16
	Flags         uint16
	EventProperty uint16
	ThreadID      uint32
	ProcessID     uint32
	TimeStamp     int64
	ProviderID    windows.GUID
	Descriptor    eventDescriptor
	ProcessorTime uint64 // union: {KernelTime, UserTime} と共有
	ActivityID    windows.GUID
}

// ETW_BUFFER_CONTEXT
type etwBufferContext struct {
	ProcessorIndex uint16
	LoggerID       uint16
}

// EVENT_RECORD。EventRecordCallback にポインタで渡ってくる。
type eventRecord struct {
	EventHeader       eventHeader
	BufferContext     etwBufferContext
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          uintptr
	UserContext       uintptr
}

// EVENT_TRACE_HEADER。48 バイト。
type eventTraceHeader struct {
	Size           uint16
	FieldTypeFlags uint16
	Version        uint32
	ThreadID       uint32
	ProcessID      uint32
	TimeStamp      int64
	GUID           windows.GUID
	ProcessorTime  uint64
}

// EVENT_TRACE。88 バイト。EVENT_TRACE_LOGFILEW に埋め込まれる。
// 中身は使わないが、後続フィールドのオフセットを合わせるために必要。
type eventTrace struct {
	Header           eventTraceHeader
	InstanceID       uint32
	ParentInstanceID uint32
	ParentGUID       windows.GUID
	MofData          uintptr
	MofLength        uint32
	BufferContext    etwBufferContext
}

// TIME_ZONE_INFORMATION。172 バイト。
type timeZoneInformation struct {
	Bias         int32
	StandardName [32]uint16
	StandardDate [8]uint16 // SYSTEMTIME
	StandardBias int32
	DaylightName [32]uint16
	DaylightDate [8]uint16 // SYSTEMTIME
	DaylightBias int32
}

// TRACE_LOGFILE_HEADER。280 バイト。中身は使わない（オフセット合わせ）。
type traceLogfileHeader struct {
	BufferSize         uint32
	Version            uint32
	ProviderVersion    uint32
	NumberOfProcessors uint32
	EndTime            int64
	TimerResolution    uint32
	MaximumFileSize    uint32
	LogFileMode        uint32
	BuffersWritten     uint32
	LogInstanceGUID    windows.GUID
	LoggerName         uintptr
	LogFileName        uintptr
	TimeZone           timeZoneInformation
	BootTime           int64
	PerfFreq           int64
	StartTime          int64
	ReservedFlags      uint32
	BuffersLost        uint32
}

// EVENT_TRACE_LOGFILEW。448 バイト。
type eventTraceLogfile struct {
	LogFileName         *uint16
	LoggerName          *uint16
	CurrentTime         int64
	BuffersRead         uint32
	ProcessTraceMode    uint32
	CurrentEvent        eventTrace
	LogfileHeader       traceLogfileHeader
	BufferCallback      uintptr
	BufferSize          uint32
	Filled              uint32
	EventsLost          uint32
	EventRecordCallback uintptr
	IsKernelTrace       uint32
	Context             uintptr
}

// TRACE_EVENT_INFO。可変長。EventPropertyInfoArray は先頭 112 バイトの直後。
type traceEventInfo struct {
	ProviderGUID          windows.GUID
	EventGUID             windows.GUID
	EventDescriptor       eventDescriptor
	DecodingSource        uint32
	ProviderNameOffset    uint32
	LevelNameOffset       uint32
	ChannelNameOffset     uint32
	KeywordsNameOffset    uint32
	TaskNameOffset        uint32
	OpcodeNameOffset      uint32
	EventMessageOffset    uint32
	ProviderMessageOffset uint32
	BinaryXMLOffset       uint32
	BinaryXMLSize         uint32
	EventNameOffset       uint32
	EventAttributesOffset uint32
	PropertyCount         uint32
	TopLevelPropertyCount uint32
	Flags                 uint32
}

// EVENT_PROPERTY_INFO。24 バイト。
// union は非構造体プロパティの形（InType/OutType/MapNameOffset）で持つ。
// 構造体プロパティかどうかは Flags の PropertyStruct ビットで判定する。
type eventPropertyInfo struct {
	Flags         uint32
	NameOffset    uint32
	InType        uint16
	OutType       uint16
	MapNameOffset uint32
	Count         uint16
	Length        uint16
	Reserved      uint32
}

// PROPERTY_FLAGS
const (
	propertyStruct           = 0x1
	propertyParamLength      = 0x2
	propertyParamCount       = 0x4
	propertyParamFixedLength = 0x10
)

// TDH_INTYPE_* — 値の解釈に使う。TdhFormatProperty に渡すだけなので
// 個別のデコードは持たないが、長さの決定に必要なものだけ名前を付ける。
const (
	tdhInTypeNull          = 0
	tdhInTypeUnicodeString = 1
	tdhInTypeAnsiString    = 2
	tdhInTypePointer       = 16
	tdhInTypeSID           = 22
	tdhInTypeWbemSID       = 310
)
