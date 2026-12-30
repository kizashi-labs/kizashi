package agentcontract

// **ETW のキーワード定数が、そのプロバイダが定義している値であること。**
//
// 2026-11-16 に、1 桁足りない定数で 3 か月半テレメトリが止まっていたのを
// 見つけた（台帳 P1-22）:
//
//	thread_etw.go   keywordThread uint64 = 0x2   // WINEVENT_KEYWORD_THREAD
//	OS の定義        0x20 = WINEVENT_KEYWORD_THREAD（**0x2 は表に無い**）
//
// `MatchAnyKeyword` は `(イベントの keyword & マスク) != 0` で配送を決めるので、
// ThreadStart（`0x20`）に対してマスク `0x2` は `0x20 & 0x2 = 0` となり
// **1 件も配送されない。**
//
// ★**この失敗は外から健全に見える。** 実測（検証端末、agent 稼働 4.5 日）:
//
//	EDR-Agent-RemoteThread   Status=Running   Buffers Written=0        KeywordsAny=0x2
//	EDR-Agent-ImageLoad      Status=Running   Buffers Written=34,730   KeywordsAny=0x40
//
// セッションは Running、エラーも無く、端末のログにも何も出ない。サーバ側で
// 「その種別が 1 件も来ていない」と数えるまで分からなかった。
//
// この検査の限界: 見ているのは **`// WINEVENT_KEYWORD_<名前>` という注記が
// 付いた定数**だけで、注記の無い値や、ビット和で組み立てた式は見ない。
// 対応表も**人が OS から写したもの**で、別のプロバイダの値は見ていない
// （Kernel-File 側の `pipe_etw.go` は注記の形が違うので対象外）。

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Microsoft-Windows-Kernel-Process が定義しているキーワード。
//
//	logman query providers "Microsoft-Windows-Kernel-Process"
//	（検証端末 WIN-ENDPOINT-01 で 2026-11-16 に実行して写した）
var kernelProcessKeywords = map[string]uint64{
	"WINEVENT_KEYWORD_PROCESS":                          0x10,
	"WINEVENT_KEYWORD_THREAD":                           0x20,
	"WINEVENT_KEYWORD_IMAGE":                            0x40,
	"WINEVENT_KEYWORD_CPU_PRIORITY":                     0x80,
	"WINEVENT_KEYWORD_OTHER_PRIORITY":                   0x100,
	"WINEVENT_KEYWORD_PROCESS_FREEZE":                   0x200,
	"WINEVENT_KEYWORD_JOB":                              0x400,
	"WINEVENT_KEYWORD_ENABLE_PROCESS_TRACING_CALLBACKS": 0x800,
	"WINEVENT_KEYWORD_JOB_IO":                           0x1000,
	"WINEVENT_KEYWORD_WORK_ON_BEHALF":                   0x2000,
	"WINEVENT_KEYWORD_JOB_SILO":                         0x4000,
}

// `keywordX uint64 = 0x40 // WINEVENT_KEYWORD_IMAGE` の形。
var reKeywordConst = regexp.MustCompile(
	`(?m)^\s*(\w+)\s+uint64\s*=\s*(0[xX][0-9a-fA-F]+)\s*//\s*(WINEVENT_KEYWORD_\w+)`)

// 走査が壊れたときに 0 件を「全部正しい」と読まないための下限。
// 実測 2026-11-16: Kernel-Process を使うファイルは 2 本（thread / imageload）。
const kernelProcessKeywordFloor = 2

func TestETWKeywordConstantsAreDefinedByTheProvider(t *testing.T) {
	dir := filepath.Join(agentRoot, "internal", "platform", "windows")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("%s を読めません: %v", dir, err)
	}

	checked := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") ||
			strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("%s を読めません: %v", e.Name(), err)
		}
		src := string(raw)
		// このプロバイダを使っているファイルだけを見る。
		if !strings.Contains(src, "Kernel-Process") {
			continue
		}
		for _, m := range reKeywordConst.FindAllStringSubmatch(src, -1) {
			constName, hex, kwName := m[1], m[2], m[3]
			want, ok := kernelProcessKeywords[kwName]
			if !ok {
				t.Errorf("%s: %s の注記 %s は Kernel-Process の表にありません"+
					"（注記か対応表のどちらかが間違っています）", e.Name(), constName, kwName)
				continue
			}
			got, err := strconv.ParseUint(strings.TrimPrefix(
				strings.TrimPrefix(hex, "0x"), "0X"), 16, 64)
			if err != nil {
				t.Errorf("%s: %s の値 %s を読めません: %v", e.Name(), constName, hex, err)
				continue
			}
			checked++
			if got != want {
				t.Errorf("%s: %s = %s ですが、%s は 0x%x です。\n\n"+
					"  MatchAnyKeyword は (イベントの keyword & マスク) != 0 で配送を\n"+
					"  決めるので、この値では **1 件も配送されません**。セッションは\n"+
					"  Running のまま Buffers Written が 0 のままで、ログにも何も出ません\n"+
					"  （台帳 P1-22。0x2 と書いて 3 か月半止まっていた）。",
					e.Name(), constName, hex, kwName, want)
			}
		}
	}

	if checked < kernelProcessKeywordFloor {
		t.Fatalf("Kernel-Process のキーワード定数を %d 件しか見ていません"+
			"（下限 %d、実測 2 件）。**走査が壊れています** —— "+
			"この状態の 0 件は「全部正しい」ではありません", checked, kernelProcessKeywordFloor)
	}
	fmt.Printf("Kernel-Process のキーワード定数 %d 件を確かめました\n", checked)
}
