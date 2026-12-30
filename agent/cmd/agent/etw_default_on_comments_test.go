package main

// ETW のセンサーは**既定 ON** である（`etwSensorsEnabled()` は
// `EDR_AGENT_ETW_SENSORS` が `0/false/no/off` のときだけ false を返す）。
// それなのに `main.go` の注記は長いあいだ「opt-in via EDR_AGENT_ETW」と言っていた。
//
// ★**これは 1 度直して 4 件残った、再発する型である。**
//
//	2026-11-16  remoteThread の 1 件を直した（記録は main.go の該当ブロック）
//	2026-12-08  image_load / script / ps_module / pipe_created の 4 件が残っていた
//
// 直す側が「同じ型が他にもある」と思い至らないと、残りはそのまま残る。注記が
// 逆のことを言っていると、**読んだ人は「有効にするには環境変数が要る」と思って
// 入力ゼロの原因を別の所に探す** —— ps_module がまさにそれで、実際の原因は
// Windows 側の方針キーの不在だった（`docs/ATT&CK検知率測定計画.md` §3.1.2）。
//
// ★**この検査はソースを素のまま読む。** 注記を落としてから走査する
// （server 側の `srcscan` の作法）のが普通だが、**ここでは注記そのものが検査対象**
// なので落としたら何も残らない。

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// 主張の形。**歴史の記録（「opt-in via EDR_AGENT_ETW」と鍵括弧で引く形）とは
// 区別する** —— 直した経緯は残したいので、引用は通して主張だけを落とす。
var etwOptInClaims = []string{
	", opt-in via EDR_AGENT_ETW",
	"ETW, opt-in",
}

// ETW のセンサーと、`main.go` で**起こす**ブロックの目印。
//
// ★**構築の行（`x := newPlatform...()`）ではなく `Start` の `if` を見る。**
// 注記は起こす所に書くもので、構築の行には書かない。識別子だけで探すと
// 構築の行を先に拾い、「注記が無い」と誤って赤になる（最初にそれで踏んだ）。
var etwSensorsInMain = map[string]string{
	"image_load":    "if imageLoadCollector != nil {",
	"script":        "if scriptCollector != nil {",
	"remote_thread": "if remoteThreadCollector := newPlatformRemoteThreadCollector();",
	"ps_module":     "if psModuleCollector := newPlatformPSModuleCollector();",
	"wmi_activity":  "if wmiCollector := newPlatformWMIActivityCollector();",
	"pipe_created":  "if namedPipeCollector := newPlatformNamedPipeCollector();",
}

// `etwSensorsEnabled()` で門を張る windows の実装ファイルの本数。
//
// **増えたらこの検査を更新させるための錠。** 上の一覧は手で書いているので、
// 7 本目のセンサーが増えても気づけない。本数が合わなくなったら、
// `etwSensorsInMain` にそのセンサーを足してから数を直すこと。
const etwGatedWindowsFiles = 7

func TestETWSensorCommentsSayDefaultOnNotOptIn(t *testing.T) {
	// #nosec G304 -- 走査対象はこのリポジトリ内の固定パス（検査から呼ぶ）
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("main.go を読めません: %v", err)
	}
	src := string(b)

	// 1. 主張の形が残っていないこと。
	for _, claim := range etwOptInClaims {
		if idx := strings.Index(src, claim); idx >= 0 {
			line := 1 + strings.Count(src[:idx], "\n")
			t.Errorf("main.go:%d に %q が残っています。**ETW のセンサーは既定 ON です** "+
				"（etwSensorsEnabled は EDR_AGENT_ETW_SENSORS が 0/false/no/off の"+
				"ときだけ false）。注記が逆を言うと、読んだ人は「有効にするには環境変数が"+
				"要る」と思い、入力ゼロの原因を別の所に探します。\n"+
				"直すなら「**Default ON**, opt-out via EDR_AGENT_ETW_SENSORS=0」の形に。"+
				"経緯を書くときは鍵括弧で引用してください（この検査は引用を通します）",
				line, claim)
		}
	}

	// 2. 各センサーのブロックに、本当の切り方（opt-out）が書いてあること。
	//
	// **「主張が無い」だけでは足りない。** 何も書かなければ主張は消えるが、
	// 読む人は切り方を知る術が無くなる。
	lines := strings.Split(src, "\n")
	for sensor, ident := range etwSensorsInMain {
		at := -1
		for i, l := range lines {
			if strings.Contains(l, ident) {
				at = i
				break
			}
		}
		if at < 0 {
			t.Errorf("%s のセンサーを起こす所（%q）が main.go に見つかりません。"+
				"配線を変えたなら、この検査の一覧も直してください —— "+
				"**見つからないことを「書いてある」と読ませない**ために赤にしています",
				sensor, ident)
			continue
		}
		// ★**直上の注記ブロックだけを見る。** 行数で窓を切ると、**隣の
		// センサーの注記にはみ出して、そこの記載で満たされる**。実測
		// (2026-12-08): 20 行の窓にしたとき、pipe_created から
		// `EDR_AGENT_ETW_SENSORS=0` を消しても緑のままだった —— 手前にある
		// WMI の注記が同じ文字列を持っていたため。注記でない行に当たったら
		// そこで止める。
		block := strings.Join(contiguousCommentBlockAbove(lines, at), "\n")
		if !strings.Contains(block, "EDR_AGENT_ETW_SENSORS=0") {
			t.Errorf("%s（main.go:%d の %s）の**直上の注記**に "+
				"EDR_AGENT_ETW_SENSORS=0 の記載がありません。**切り方を書いてください** "+
				"—— このセンサーは既定 ON で、止めるのはこの環境変数です。"+
				"（隣のブロックの注記では満たせません。行数の窓にすると"+
				"はみ出して満たされます）",
				sensor, at+1, ident)
		}
	}

	// 3. 一覧が実装に追随していること（錠）。
	gated, err := countETWGatedFiles()
	if err != nil {
		t.Fatalf("windows の実装を数えられません: %v", err)
	}
	if gated != etwGatedWindowsFiles {
		t.Errorf("etwSensorsEnabled() で門を張る windows のファイルが %d 本です"+
			"（留めているのは %d）。**増えたなら etwSensorsInMain にそのセンサーを"+
			"足してから数を直してください** —— 足さずに数だけ直すと、新しい"+
			"センサーの注記は誰にも見張られません", gated, etwGatedWindowsFiles)
	}
}

// contiguousCommentBlockAbove は、at 行の直上にある**連続した注記の行**だけを
// 返す（空行や注記でない行に当たったら止める）。隣のブロックへ漏れない。
func contiguousCommentBlockAbove(lines []string, at int) []string {
	var out []string
	for i := at - 1; i >= 0; i-- {
		t := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(t, "//") {
			break
		}
		out = append([]string{lines[i]}, out...)
	}
	return out
}

func countETWGatedFiles() (int, error) {
	ents, err := os.ReadDir("../../internal/platform/windows")
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		// #nosec G304 -- 固定のディレクトリ配下の .go だけ
		b, err := os.ReadFile("../../internal/platform/windows/" + name)
		if err != nil {
			return 0, fmt.Errorf("%s: %w", name, err)
		}
		if strings.Contains(string(b), "etwSensorsEnabled()") {
			n++
		}
	}
	return n, nil
}
