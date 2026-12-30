package envcheck

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// **`QueryRow(...).Scan()` の失敗を捨てないこと。**
//
// 捨てると、**読めなかったことと、本当に 0 件だったことが区別できない**。
// `errcheck` は `_ =` を明示的に許すので、**lint では永久に出ない。**
//
// 2026-11-09 に走査して **26 件**あった。向きは 3 つ:
//
//	重複排除の照会（scheduler の大半）  読めないと existing=0 →「重複して
//	                                    いない」と判断し、**同じ通知をもう一度
//	                                    出す**（鳴らないのではなく鳴りすぎる）
//	表示用の集計（chaos / cloudruntime） 読めないと画面に **0** が出る
//	付随情報（watchlist.Remove）         キャッシュが消えないだけ
//
// **「鳴らなくなる」形は無かった。** 懸念した向きとは逆だったので、
// 一度に直すのではなく上限で止めて段階的に下げる
// （`answered_with_a_value_test.go` が continue 364 箇所でやっているのと同じ）。
//
// 台帳は docs/debt/P4.md の P4-23。**上限を上げないこと** —— 上げると、この
// 検査は「増えていないこと」を言わなくなる。
//
// 2026-12-04 に残り 9 件を直して 0 になった。0 件は「走査が壊れて何も
// 拾えない」と区別できないので、型そのものは
// `TestTheSwallowedScanPatternRecognisesTheRealThing` が試料で確かめる。
const swallowedScanCeiling = 0

// `_ = <何か>.QueryRow(` の形。`Scan` は行をまたぐので、ここでは呼び出しの
// 先頭だけを見る。
var swallowedScan = regexp.MustCompile(`^\s+_ = [A-Za-z_][A-Za-z0-9_.]*\.QueryRow\(`)

func TestScanErrorsAreNotSwallowed(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("server/ の根が見つからない: %v", err)
	}

	var sites []string
	var scanned int
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".claude", "node_modules", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		b, readErr := os.ReadFile(path) // #nosec G304 -- 走査対象はこのリポジトリの Go ファイル
		if readErr != nil {
			return nil
		}
		scanned++
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		// 注記の中の例を数えない（P4-22 の形）。
		for _, line := range srcscan.CodeLines(b) {
			if swallowedScan.MatchString(line.Text) {
				sites = append(sites, fmt.Sprintf("%s:%d", rel, line.No))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査できない: %v", err)
	}
	if scanned == 0 {
		t.Fatal("1 ファイルも走査していない。走査範囲が壊れている（0 件は緑ではない）")
	}
	t.Logf("走査した Go ファイル: %d / Scan の失敗を捨てている箇所: %d（上限 %d）",
		scanned, len(sites), swallowedScanCeiling)

	if len(sites) > swallowedScanCeiling {
		show := sites
		if len(show) > 10 {
			show = show[len(show)-10:]
		}
		t.Errorf("Scan の失敗を捨てている箇所が %d に増えています（上限 %d）。\n"+
			"  読めなかったことと、本当に 0 件だったことが区別できません。\n"+
			"  **`errcheck` は `_ =` を許すので lint では出ません。**\n"+
			"  err を受けて、せめて記録してください。\n  %s",
			len(sites), swallowedScanCeiling, strings.Join(show, "\n  "))
	}
	// 下がったら上限も下げる。下げ忘れると、次に増えても気づけない。
	if len(sites) < swallowedScanCeiling {
		t.Errorf("%d 件に減りました。上限を %d へ下げてください"+
			"（下げないと、次に増えても気づけません）。", len(sites), len(sites))
	}
}

// 上限が 0 になったので、**型が実物を拾えること**は試料で見る（P4-23）。
// 実物の件数では「直したから 0」と「型が壊れて 0」が区別できない。
func TestTheSwallowedScanPatternRecognisesTheRealThing(t *testing.T) {
	for _, line := range []string{
		"	_ = h.pool.QueryRow(ctx, `SELECT 1`).Scan(&n)",
		"		_ = pool.QueryRow(ctx,",
		"	_ = s.pool.QueryRow(ctx, q).Scan(&id)",
	} {
		if !swallowedScan.MatchString(line) {
			t.Errorf("捨てている形 %q を拾えません。**上限 0 のまま、増えても気づけません**", line)
		}
	}
	for _, line := range []string{
		"	if err := h.pool.QueryRow(ctx, q).Scan(&n); err != nil {",
		"	err := pool.QueryRow(ctx, q).Scan(&id)",
	} {
		if swallowedScan.MatchString(line) {
			t.Errorf("error を受けている形 %q を、捨てていると数えています", line)
		}
	}
}
