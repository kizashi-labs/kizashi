//go:build windows

package etw

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
)

// Provider は有効化する ETW プロバイダ 1 つを表す。
//
// EnableLevel と MatchAnyKeyword は呼び出し側が ParseProvider の戻りに対して
// 直接代入する（既存のコレクタがその形で書かれている）。ゼロ値のままでも
// 動くよう、EnableProvider 側で既定値に落とす。
type Provider struct {
	GUID windows.GUID

	// MatchAnyKeyword が 0 でないとき、いずれかのビットが立つイベントだけを受ける。
	// 0 のときは「すべて」を意味する（EnableTraceEx2 の仕様）。
	MatchAnyKeyword uint64

	// MatchAllKeyword はさらに絞り込む。既存の呼び出し側は使っていない。
	MatchAllKeyword uint64

	// EnableLevel は TRACE_LEVEL_*。0 のときは VERBOSE として扱う。
	EnableLevel uint8
}

// ParseProvider は "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}" 形式の
// プロバイダ GUID を解釈する。波括弧は省略できる。
//
// golang-etw はプロバイダ名からの解決も持っていたが、呼び出し側は 8 箇所
// すべて GUID 直書きなので、名前解決は実装していない。名前で引きたくなったら
// TdhEnumerateProviders を足すことになる。
func ParseProvider(s string) (Provider, error) {
	t := strings.TrimSpace(s)
	if t == "" {
		return Provider{}, fmt.Errorf("etw: プロバイダ GUID が空です")
	}
	if !strings.HasPrefix(t, "{") {
		t = "{" + t + "}"
	}
	guid, err := windows.GUIDFromString(t)
	if err != nil {
		return Provider{}, fmt.Errorf("etw: プロバイダ GUID %q を解釈できません: %w", s, err)
	}
	return Provider{GUID: guid, EnableLevel: traceLevelVerbose}, nil
}
