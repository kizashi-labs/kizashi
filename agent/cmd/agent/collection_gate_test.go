package main

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/agent/internal/config"
)

// 切り替えが**いまの値**で効くこと。
//
// 以前は `[collection]` の切り替えを読む所が**起動時の 1 か所きり**で、
// `apply_policy` で切っても走っている収集は止まらなかった（次の再起動から）。
func TestTheTogglesDecidePerEventNotOnlyAtStartUp(t *testing.T) {
	cfg := &config.Config{}
	cfg.Collection.ProcessMonitoring = true
	cfg.Collection.NetworkMonitoring = true

	g := newCollectionGate(func() *config.Config { return cfg })

	if !g.reports(kindProcess) || !g.reports(kindNetwork) {
		t.Fatal("入っている切り替えで送られていません")
	}

	// ★ サーバの指示を受けた後と同じ形で、同じ Manager が別の Config を返す。
	next := *cfg
	next.Collection.NetworkMonitoring = false
	cfg = &next

	if !g.reports(kindProcess) {
		t.Error("切っていない種別まで止まりました")
	}
	if g.reports(kindNetwork) {
		t.Error("切ったのに送っています（再起動を待たずに効くこと）")
	}
	if got := g.droppedCount(kindNetwork); got != 1 {
		t.Errorf("送らなかった件数 = %d, want 1", got)
	}

	// 入れ直すと再び送る。
	back := next
	back.Collection.NetworkMonitoring = true
	cfg = &back
	if !g.reports(kindNetwork) {
		t.Error("入れ直したのに送っていません")
	}
	if got := g.droppedCount(kindNetwork); got != 0 {
		t.Errorf("入れ直したら件数は 0 に戻ること: %d", got)
	}
}

// ★ 読めないときは送る（fail-open）。読めないことを「切られている」と読むと、
// 設定が一瞬読めないだけでテレメトリが止まる（P5-40 と同じ規則）。
func TestAnUnreadableConfigDoesNotSilenceTelemetry(t *testing.T) {
	for _, tc := range []struct {
		name string
		get  func() *config.Config
	}{
		{"nil を返す", func() *config.Config { return nil }},
		{"読み手が無い", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := newCollectionGate(tc.get)
			for _, k := range []eventKind{kindProcess, kindFile, kindNetwork, kindDNS, kindRegistry, kindAuth} {
				if !g.reports(k) {
					t.Errorf("%s が止まりました。読めないことは「切られている」ではありません", k)
				}
			}
		})
	}
	// gate そのものが無い場合も同じ（配線を忘れた木で全部止まらないこと）。
	var none *collectionGate
	if !none.reports(kindProcess) {
		t.Error("gate が無いだけで収集が止まりました")
	}
}

// ★ 切り替えの無い種別を落とさないこと。`image_load` と `script` には
// `[collection]` の対応する鍵が無い。既定で落とすと、鍵が無いせいで
// センサーが黙る。
func TestKindsWithoutAToggleAreNotDropped(t *testing.T) {
	cfg := &config.Config{} // 全部 false（＝「無い」と区別できない形）
	g := newCollectionGate(func() *config.Config { return cfg })
	for _, k := range []eventKind{"image_load", "script", "なにか新しい種別"} {
		if !g.reports(k) {
			t.Errorf("%s を落としました。切り替えの無い種別は送ること", k)
		}
	}
}

// ★★ プロセスのイベントは、落とす前に親の対応表を埋めること。
//
// `parents.EnrichProcess` は `ParentResolver.Fill` を呼び、pid → 親・名前の
// 対応表を埋める（「a process event acquires a parent」の単一の場所）。
// 判定を Enrich より**前**に置くと、プロセスを切った端末で
// **ネットワークとファイルの親が引けなくなる** —— pid の使い回しで別プロセスを
// 親と名乗る事故（2026-10-28 の WmiPrvSE.exe、重大度 8 の誤報）が戻る。
//
// **順序はコンパイラが守ってくれない**ので、ここで走査して留める。
func TestProcessEventsAreEnrichedBeforeTheyCanBeDropped(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("main.go を読めません: %v", err)
	}
	body := stripLineComments(string(src))

	i := strings.Index(body, "case evt := <-processChan:")
	if i < 0 {
		t.Fatal("processChan の case が見つかりません。走査が届いていません")
	}
	// case の中だけを見る（次の case までを切り出す）。
	rest := body[i+len("case evt := <-processChan:"):]
	if j := strings.Index(rest, "case evt := <-"); j >= 0 {
		rest = rest[:j]
	}
	enrich := strings.Index(rest, "EnrichProcess")
	drop := strings.Index(rest, "gate.reports(kindProcess)")
	switch {
	case enrich < 0:
		t.Error("EnrichProcess の呼び出しが case の中にありません")
	case drop < 0:
		t.Error("プロセスの判定が case の中にありません（切っても送り続けます）")
	case drop < enrich:
		t.Error("判定が EnrichProcess より前にあります。" +
			"**親の対応表が埋まらなくなり、他の種別の親が引けません**")
	}
}

// stripLineComments は `//` から行末までを落とす。注記に書いた語で走査が
// 満たされないようにする（この repo の作法）。
func stripLineComments(s string) string {
	re := regexp.MustCompile(`(?m)//.*$`)
	return re.ReplaceAllString(s, "")
}

// 6 つの種別すべてに判定が入っていること。1 つ忘れると、その種別だけが
// 切っても送り続ける（そしてそれは画面からは見えない）。
func TestEveryToggledKindIsGatedInTheAggregator(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("main.go を読めません: %v", err)
	}
	body := stripLineComments(string(src))
	for _, k := range []eventKind{kindProcess, kindFile, kindNetwork, kindDNS, kindRegistry, kindAuth} {
		want := "gate.reports(kind" + strings.ToUpper(string(k)[:1]) + string(k)[1:] + ")"
		if k == kindDNS {
			want = "gate.reports(kindDNS)"
		}
		if !strings.Contains(body, want) {
			t.Errorf("%s の判定が集約点にありません（期待した形: %s）", k, want)
		}
	}
}
