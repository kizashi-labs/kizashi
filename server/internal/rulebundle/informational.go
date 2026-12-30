package rulebundle

import (
	"regexp"
	"strings"
)

// informationalTags は、ルールの作者が「情報用」と印を付けたもの。
//
//   - PECheck: PE の性質の判定（IsPE64・IsConsole・HasOverlay・HasDebugData …）。
//     Yara-Rules/rules の packers/packer_compiler_signatures.yar
//   - PEiD:    コンパイラ・パッカーの識別（Microsoft_Visual_Cpp_80_DLL …）。
//     同 packers/peid.yar（約 7,600 本）
//   - AntiDebug: 解析妨害・VM 検知の**技法**の検出（DebuggerPattern__RDTSC・
//     DebuggerTiming__Ticks …）。同 antidebug_antivm/antidebug_antivm.yar。
//     RDTSC・CPUID・QueryPerformanceCounter・UnhandledExceptionFilter は正規の
//     実行ファイルの大半が使う
//   - informational: 運用者の側（同期）が付ける印。作者が見出しに印を付けて
//     いない情報用のルールに、取り込み元の場所で付ける（InformationalPath）
//
// どれも**本物の YARA でも正規のバイナリの大半に一致する**（走査器の誤りでは
// なく、条件どおり）。端末へ配ると、手動スキャンの結果が正規のバイナリで埋まる。
//
// 実測（PR #2265）: 公開ルールの 7 ディレクトリを全部読み込み、Git for Windows の
// usr/bin の PE 60 本に当てると 46 本に一致した。一致の大半が PECheck・PEiD だった。
//
// 実測（2026-12-09、台帳 P4-21「正規ファイルに当たるルール」）: 公開中の一式
// 4b092f95 を正規ファイルに当てた一致の大半が antidebug_antivm の 55 本だった。
// 印（AntiDebug）が付いているのはそのうち 22 本だけなので、場所でも判定する。
var informationalTags = map[string]bool{
	"pecheck":        true,
	"peid":           true,
	"antidebug":      true,
	InformationalTag: true,
}

// InformationalTag は、同期が情報用の場所から取り込んだルールに付ける印。
const InformationalTag = "informational"

// informationalPaths は、ファイル全体が「技法・性質の検出」で、悪性を意味しない
// 公開ルールの場所（Yara-Rules/rules の上からのパス）。
//
//   - antidebug_antivm/: 解析妨害・VM 検知・サンドボックス検知の技法
//     （Check_VmTools・anti_dbg・win_hook・disable_dep …）。作者の README も
//     「Anti-debug and anti-VM techniques」と書く
//   - malware/MALW_Sqlite.yar: with_sqlite の 1 本だけのファイル。作者の説明は
//     「Rule to detect the presence of SQLite data in raw image」で、SQLite の
//     ファイルの先頭 16 バイト（"SQLite format 3\0"）を探す。libsqlite3 にも一致する
//   - malware/MALW_CAP_HookExKeylogger.yar: 名前のとおり能力（CAP_）の検出。
//     SetWindowsHookEx と WH_KEYBOARD の 2 語で、Windows の System32 の 3 本に一致
//   - malware/MALW_Pyinstaller_OSX.yar: PyInstaller で作ったかの識別（PEiD と同じ種類）。
//     説明は Mach-O だが形式を見ないので、Windows の PyInstaller の実行ファイルにも一致
//
// 件数は 2026-12-09 の実測（noisy.go の noisyImports と同じ測り方）。
var informationalPaths = []string{
	"antidebug_antivm/",
	"malware/MALW_Sqlite.yar",
	"malware/MALW_CAP_HookExKeylogger.yar",
	"malware/MALW_Pyinstaller_OSX.yar",
}

// InformationalPath は、その場所から取り込んだルールが情報用かどうかを返す。
func InformationalPath(filePath string) bool {
	for _, p := range informationalPaths {
		if strings.HasPrefix(filePath, p) {
			return true
		}
	}
	return false
}

var (
	reBlockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	reLineComment  = regexp.MustCompile(`(?m)//.*$`)
	// 最初のルールの見出し。印は「:」から「{」までの語。
	reRuleHeader = regexp.MustCompile(`(?m)^\s*(?:(?:private|global)\s+)*rule\s+\w+\s*(?::\s*([\w\s]*?))?\s*\{`)
)

// headerTags は本文の先頭のルールの見出しから印を読む。
//
// **DB の tags だけを見ない。** 同期（internal/sync/yarahq.go）は見出しの印を
// 拾えていない（extractYARATags に「rule 名前」と次の 1 文字しか渡していない）。
// 2026-12-07、検証 EC2 の有効な 1,227 本のうち tags が空でないのは 1 本だけだった。
// 本文の見出しは取り込んだときのまま残っている。
func headerTags(content string) []string {
	// 見出しより前の注記に「rule y : PECheck {」と書かれていても拾わない。
	// 注記を外すのは先頭の見出しを探すためだけで、本文は変えない。
	// 見つけるのは最初の見出しだけなので、後ろの文字列の中の「rule y : PECheck {」も拾わない。
	head := reBlockComment.ReplaceAllString(content, "")
	head = reLineComment.ReplaceAllString(head, "")
	m := reRuleHeader.FindStringSubmatch(head)
	if len(m) < 2 {
		return nil
	}
	return strings.Fields(m[1])
}

// Informational は、端末へ配らない情報用のルールかどうかを返す。
// DB の tags と本文の見出しの印のどちらかに informationalTags の印があれば真。
func Informational(r Rule) bool {
	for _, t := range r.Tags {
		if informationalTags[strings.ToLower(t)] {
			return true
		}
	}
	for _, t := range headerTags(r.Content) {
		if informationalTags[strings.ToLower(t)] {
			return true
		}
	}
	return false
}

// DropUndistributed は端末へ配らないルール（情報用・誤検知が多い。Undistributed）を
// 外す。外した名前も返す（数えて報告するため。黙って減らさない）。渡した配列は
// 書き換えない。
func DropUndistributed(rules []Rule) (kept []Rule, dropped []string) {
	kept = make([]Rule, 0, len(rules))
	for _, r := range rules {
		if Undistributed(r) {
			dropped = append(dropped, r.Name)
			continue
		}
		kept = append(kept, r)
	}
	return kept, dropped
}
