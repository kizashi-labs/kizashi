package collector

import (
	"strings"
	"unicode/utf16"
)

// ETWCommandLineCap は、Windows のカーネルのプロセス開始イベント（ETW）が運ぶ
// コマンドラインの長さの上限（UTF-16 の単位で）。
//
// 実測 (2026-10-26、WIN-ENDPOINT-02): OS 上 1,247 文字のコマンドライン
// （Win32_Process.CommandLine）が、DB には 512 文字で入っていた。3 日で 1,766 件が
// ちょうど 512 文字で止まっていた。エージェントにもサーバにも 512 で切るコードは無く、
// ETW の値をそのまま使い、PEB（プロセス自身が持つ全文）を読みに行かないのが原因。
//
// **512 文字より後ろは、どの検知規則からも見えない。** 長い前置きの後ろに本体を
// 置くのは難読化の定番で、そこが盲点になっていた。
const ETWCommandLineCap = 512

// CompleteCommandLine は ETW から得たコマンドラインが上限で切れていそうなとき、
// プロセスの PEB から読んだ全文で置き換えるかを決める。
//
// 置き換えるのは、PEB の値が **ETW の値で始まり、それより長い** ときだけ。
// PEB はプロセスが起動後に書き換えられる（コマンドラインの偽装）。カーネルが
// 記録した先頭部分と食い違う PEB は信じず、ETW の値を残す。
func CompleteCommandLine(etw, peb string) string {
	if etw == "" {
		return peb
	}
	if !MayBeETWTruncated(etw) || peb == "" {
		return etw
	}
	if len(peb) > len(etw) && strings.HasPrefix(peb, etw) {
		return peb
	}
	return etw
}

// MayBeETWTruncated は、値が ETW の上限ちょうどまで埋まっているか（＝続きがあり得るか）。
func MayBeETWTruncated(etw string) bool {
	return len(utf16.Encode([]rune(etw))) >= ETWCommandLineCap
}
