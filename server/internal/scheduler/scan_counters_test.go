package scheduler

// **スキャンの「待ち」を 1 つの数に潰さないこと。**
//
// 2026-09-14 の実測で、`照会待ち` が 226 → 241 と**増えた**。減るはずの数が
// 増えたので滞留を疑ったが、実際は正常だった —— 1 つの名前が 2 つの別の待ちを
// 数えていたため:
//
//	CPE 照会待ち   CPEMatcher がまだそのソフトを照会していない
//	CVE 台帳待ち   CVE は見つかったが cve_catalog がまだ引いていない
//
// CPE 照合が進むほど新しい CVE が見つかり、台帳待ちが増える。**進んでいるのに
// 増える**ので、合計だけ見ても滞留と区別が付かない。
//
// この検査はソースを読む。ログの中身までは見られないが、**2 つのカウンタが
// 別々に存在し、別々にログへ出ていること**は固定できる。

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

func scannerSource(t *testing.T) string {
	t.Helper()
	// 注記を落として返す（srcscan）。注記に同じ文字列があっても満たされないように（台帳 P4-22）。
	code, err := srcscan.ReadCode(filepath.Join("vulnerability_scanner.go"))
	if err != nil {
		t.Fatalf("vulnerability_scanner.go を読めません: %v", err)
	}
	return code
}

// 2 つのカウンタが別々に増えること。同じ変数を 2 か所で増やしていたら落ちる。
func TestScanCountsTheTwoWaitsSeparately(t *testing.T) {
	src := scannerSource(t)

	for _, name := range []string{"pendingCPE", "pendingCatalog"} {
		if !strings.Contains(src, name+"++") {
			t.Errorf("%s を増やしている箇所がありません。"+
				"**2 つの待ちを 1 つの数に潰すと、進んでいるのに増えて見えます**"+
				"（実測: 226 → 241）", name)
		}
	}

	// **潰し直されていないこと。** 片方を消してもう片方に寄せると、
	// 上のループは通ってしまう（両方の名前が残っていれば）。増やす箇所の
	// 合計が 2 であることまで見る。
	inc := regexp.MustCompile(`pending(CPE|Catalog)\+\+`)
	if n := len(inc.FindAllString(src, -1)); n != 2 {
		t.Errorf("待ちを増やしている箇所が %d か所です（want 2）。"+
			"**増えたなら、それがどちらの待ちなのかを確かめてください** —— "+
			"新しい待ちなら 3 つ目のカウンタが要るかもしれません", n)
	}
}

// ログに別々の項目として出ること。数えても出さなければ外から見えない。
func TestScanLogsTheTwoWaitsUnderDistinctKeys(t *testing.T) {
	src := scannerSource(t)

	for _, key := range []string{`"CPE照会待ち"`, `"CVE台帳待ち"`} {
		if !strings.Contains(src, key) {
			t.Errorf("ログに %s がありません。"+
				"**数えていても出さなければ、外からは滞留と区別が付きません**", key)
		}
	}

	// 古い名前が残っていないこと。残っていると、読む人が合計だと誤解する。
	if strings.Contains(src, `"照会待ち"`) {
		t.Error(`ログに "照会待ち" が残っています。` +
			`**この名前が 2 つの待ちを潰していました** —— ` +
			`"CPE照会待ち" と "CVE台帳待ち" に分けてください`)
	}
}

// 打ち切り・除外・削除の件数も出し続けること。
//
// **どれも黙ると「全部処理した」と同じ顔になる。** 正規化できずに除外した
// ソフト、CPE に否定されて消した記録、そして 2 つの待ち。
func TestScanKeepsReportingWhatItDidNotDo(t *testing.T) {
	src := scannerSource(t)

	for _, key := range []string{
		`"正規化できず除外"`,   // 当てずっぽうで引かずに飛ばしたぶん
		`"CPEで否定され削除"`, // バージョン照合で消したぶん
		`"CPE照会待ち"`,
		`"CVE台帳待ち"`,
	} {
		if !strings.Contains(src, key) {
			t.Errorf("スキャン完了のログに %s がありません。"+
				"**処理できなかったぶんを黙ると、完走したのと見分けが付きません**", key)
		}
	}
}
