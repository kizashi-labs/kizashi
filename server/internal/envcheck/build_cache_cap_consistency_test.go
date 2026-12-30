package envcheck

// ビルドキャッシュの上限（`MAX_USED_SPACE`）は **6 か所に書かれている** ——
// unit の `Environment=`、本体の既定、警報の文面 4 つ。2026-12-08 に 20GB → 12GB へ
// 下げたとき、**そのすべてを手で直した**。
//
// ★**数字が食い違っても、何も落ちない。** 警報の文面は promtool の試験が固定して
// いるが、固定しているのは「ルールと試験が一致すること」だけで、**unit の実値とは
// 突き合わせていない**。だから次に上限を変える人が unit だけ直すと、
//
//	鳴ったときの文面   「上限 12GB が守れていません」
//	実際に効いている値  7GB
//
// となり、**対応する人が見る数字と、道具が使う数字が別**になる。上限を超えたか
// どうかの判断そのものが文面で説明されているので、これは誤解のもとになる。
//
// この検査は 6 か所が同じ値を言っていることだけを見る。**値そのものは留めない**
// （配備ごとに変えてよいもので、既定の値は `scripts/tests/build-cache-prune.sh`
// の 6d が測っている）。

import (
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// unit の実値。コメントの「20GB 以上できた」（配布の焼き込みの実測）には当たらない。
var capInUnit = regexp.MustCompile(`(?m)^Environment=MAX_USED_SPACE=([0-9.]+[KMGT]?B)\s*$`)

// 本体の既定。
var capInScript = regexp.MustCompile(`(?m)^MAX_USED_SPACE="\$\{MAX_USED_SPACE:-([0-9.]+[KMGT]?B)\}"`)

// 警報の文面に出る上限。**「48 時間以内に 20GB 以上を作る」のような実測の記述には
// 当たらない形にする** —— 「上限」の直後（または直前）に来るものだけを拾う。
var capInAlertText = []*regexp.Regexp{
	regexp.MustCompile(`上限（([0-9.]+[KMGT]?B)）を超えれば`),
	regexp.MustCompile(`上限 ([0-9.]+[KMGT]?B) が守れていません`),
	regexp.MustCompile(`第 2 段は上限\s+([0-9.]+[KMGT]?B) を超えていれば`),
	regexp.MustCompile(`上限 ([0-9.]+[KMGT]?B) を下回りません`),
}

func TestBuildCacheCapIsTheSameEverywhere(t *testing.T) {
	// 注記を落として読む（CLAUDE.md の走査ゲートの作法）。unit と yml の `#` の
	// 注記にも「20GB」が出るので、落とさないと**注記だけで満たされる／誤って
	// 赤になる**。
	unit, err := srcscan.ReadCode("../../../deploy/build-cache-prune/edr-build-cache-prune.service")
	if err != nil {
		t.Fatalf("unit を読めません: %v", err)
	}
	script, err := srcscan.ReadCode("../../../scripts/build-cache-prune.sh")
	if err != nil {
		t.Fatalf("本体を読めません: %v", err)
	}
	rules, err := srcscan.ReadCode("../../../deploy/prometheus/rules/edr-infra-alerts.yml")
	if err != nil {
		t.Fatalf("警報のルールを読めません: %v", err)
	}

	want := firstGroup(t, capInUnit, unit, "unit の Environment=MAX_USED_SPACE")
	got := firstGroup(t, capInScript, script, "本体の既定 MAX_USED_SPACE")
	if got != want {
		t.Errorf("上限が食い違います: unit=%s／本体の既定=%s。\n"+
			"**タイマーは unit の値で走り、手打ちは本体の既定で走ります。**"+
			"両方を同じにしてください（配備ごとに変えるなら unit の側で）", want, got)
	}

	// 警報の文面 4 つ。
	found := 0
	for _, re := range capInAlertText {
		m := re.FindAllStringSubmatch(rules, -1)
		if len(m) == 0 {
			t.Errorf("警報の文面に %q が見つかりません。文面を書き換えたなら、"+
				"この検査の正規表現も直してください —— **見つからないことを"+
				"「一致している」と読ませない**ために赤にしています", re.String())
			continue
		}
		for _, hit := range m {
			found++
			if hit[1] != want {
				t.Errorf("警報の文面の上限が %s で、実際に効いている値 %s と違います"+
					"（%q）。\n**鳴ったときに対応する人が見る数字です** —— "+
					"上限を超えたかどうかの判断そのものを説明しているので、"+
					"食い違うと誤解のもとになります", hit[1], want, re.String())
			}
		}
	}
	if found < len(capInAlertText) {
		t.Errorf("警報の文面で突き合わせられたのが %d か所です（%d を期待）",
			found, len(capInAlertText))
	}

	// ★**床より低い上限を置かせない。** 第 2 段の床は 1 時間で、そこに焼きたてが
	// 載る（2026-12-08 の実測で 6.55 GB）。7GB 未満にすると「下回れない」が常態に
	// なり、歯止めとして意味を失う。ここは値の下限だけを見る（上は見ない）。
	if strings.HasSuffix(want, "GB") {
		var n float64
		if _, err := fmt.Sscanf(strings.TrimSuffix(want, "GB"), "%g", &n); err == nil && n < 7 {
			t.Errorf("上限が %s です。**第 2 段の床（1 時間）に焼きたてが載るので"+
				"（2026-12-08 の実測で 6.55 GB）、7GB 未満にすると毎回「床まで"+
				"下げても下回りませんでした」になります** —— 歯止めとして"+
				"意味を失うので、下げるなら床の実測を取り直してからにしてください", want)
		}
	}
}

func firstGroup(t *testing.T, re *regexp.Regexp, src, what string) string {
	t.Helper()
	m := re.FindStringSubmatch(src)
	if m == nil {
		t.Fatalf("%s が見つかりません（配線を変えたなら、この検査も直してください）", what)
	}
	return m[1]
}
