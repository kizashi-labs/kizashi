package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// 自動修復の画面が「読めなかった」を「無かった」に変えないことを固定します。
//
// 4本の読み取りが `.catch(() => [])` で失敗を空配列にしており、
// `retry: false` も付いているので**一度失敗したらそのまま空**でした。
//
//	ルール        「自動修復ルール 0 件」   実際は設定済みで読めていない
//	実行履歴      「実行履歴なし」          実際は実行されている
//	除外設定      「除外設定なし」          ★**除外したはずの端末に自動修復がかかる**
//	承認待ち      「承認待ち 0 件」        ★**承認待ちの処理が放置される**
//
// ★**成功率が 0% と出ていました。** 分母に `Math.max(logs.length, 1)` を
// 使っていたので、履歴を1件も読めていないときに「一度も成功していない」
// と読める数字が出ます。**実際は何も分かっていません。**
//
// 宛先はすべて実在します（`routes_noncore.go` に10本、gap 台帳にも
// 載っていない）。**繋がっていないのではなく、失敗を隠していました。**

const autoRemediationPage = "../../../frontend/app/admin/auto-remediation/page.tsx"

func readAutoRemediationPage(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.FromSlash(autoRemediationPage))
	if err != nil {
		t.Skipf("画面を読めません: %v", err)
	}
	return stripPageComments(srcscan.Code(data))
}

// ★**読み取りの失敗を空に変えないこと。**
func TestAutoRemediationDoesNotSwallowReadFailures(t *testing.T) {
	src := readAutoRemediationPage(t)
	for _, bad := range []string{
		"catch(() => [])",
		"catch(() => null)",
		"catch(() => ({}))",
	} {
		if strings.Contains(src, bad) {
			t.Errorf("%q があります。**「読めなかった」を「無かった」にしないでください** —— "+
				"除外設定が見えないと、除外したはずの端末に自動修復がかかります", bad)
		}
	}
}

// ★**読めなかったことを画面に出すこと。**
//
// `.catch` を外しただけでは、react-query の `error` が立っても誰も見ません。
func TestAutoRemediationSurfacesReadFailures(t *testing.T) {
	src := readAutoRemediationPage(t)
	if !strings.Contains(src, "DataUnavailable") {
		t.Error("DataUnavailable がありません。読めなかったことが画面に出ません")
	}
	for _, want := range []string{"rulesError", "logsError", "exclusionsError", "pendingError"} {
		if !strings.Contains(src, want) {
			t.Errorf("%s を拾っていません。その読み取りの失敗は誰にも見えません", want)
		}
	}
}

// ★**分母が 0 のときに割合を作らないこと。**
//
// `Math.max(logs.length, 1)` は「0 件のとき 1 で割る」ので、**読めて
// いないときに 0% が出ます。** 0% と「分からない」は別の答えです。
func TestAutoRemediationDoesNotDivideByAFabricatedDenominator(t *testing.T) {
	src := readAutoRemediationPage(t)
	// 分母は「安全弁で止まった実行（suppressed）を除いた実行」= decided（台帳 P5-48）。
	// 分母の変数を変えたら、ここも一緒に変えること —— 古い名前を探し続けると、
	// 新しい分母の底上げを誰も見なくなる。
	for _, denom := range []string{"logs.length", "decided.length"} {
		if strings.Contains(src, "Math.max("+denom+", 1)") {
			t.Errorf("分母 %s を 1 に底上げしています。**0%% と「分からない」が同じ顔になります**", denom)
		}
	}
	if !strings.Contains(src, "decided.length > 0") {
		t.Error("成功率の分母（decided）を確かめていません")
	}
}

// stripPageComments removes // and /* */ lines so a note quoting the old
// code is not counted as the code itself.
func stripPageComments(src string) string {
	var b strings.Builder
	inBlock := false
	for _, line := range strings.Split(src, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case inBlock:
			if strings.Contains(t, "*/") {
				inBlock = false
			}
			continue
		case strings.HasPrefix(t, "/*"), strings.HasPrefix(t, "{/*"):
			if !strings.Contains(t, "*/") {
				inBlock = true
			}
			continue
		case strings.HasPrefix(t, "*"), strings.HasPrefix(t, "//"):
			continue
		}
		if k := strings.Index(line, "//"); k >= 0 {
			line = line[:k]
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}
