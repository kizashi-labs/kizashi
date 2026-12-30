package envcheck

// `events_raw` の GIN 索引（`raw_data jsonb_path_ops`）は migration 554 で落とした。
// **`@>` を使う問い合わせを足すと、索引の無い全走査になる。**
//
// ── なぜ落としたか（2026-11-18 実測、検証 EC2）────────────────────────
//
//	events_raw_data_idx  gin (raw_data jsonb_path_ops)  1,449 MB  走査 0 回
//	表 10 GB / 索引 7,193 MB / 6,726 万行 / 挿入 6,189 万行
//
// 0 回は統計の起点（リセットされていない）から一度も。**統計だけではなく、
// コードの形でも使えなかった** —— `jsonb_path_ops` が支えるのは `@>` だけで、
// `raw_data` に対して出しているのは `->>`（ハンティング・UEBA）と
// `?`（cloudruntime / memforensics。`jsonb_path_ops` は支えない）だけだった。
//
// ── この検査が守るもの ──────────────────────────────────────────────
//
// `@>` を `raw_data` に対して書いた人に、**索引がもう無いことを気づかせる。**
// 速さが要るなら migration 554 のヘッダにある 1 行で戻せる（`?` を使うなら
// `jsonb_path_ops` ではなく既定の `jsonb_ops` が必要、という違いも書いてある）。
//
// **この検査は `@>` を禁じていない。** 索引なしで良いと判断したなら、
// 下の許可リストに理由を添えて足す。黙って通る道を作らないことが目的である。
//
// ★**ソースは `srcscan.ReadCode` で読む。** 全文で文字列の有無を見る検査は
// 注記に同じ文字列があれば満たされるので、注記を落とした中身を見る
// （台帳 P4-22。`internal/srcscan` の上限ゲートが新しい素の走査を止める）。

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// `raw_data` に対する封じ込め演算子。`e.raw_data @>` / `raw_data@>` の両方を拾う。
var rawDataContainment = regexp.MustCompile(`raw_data\s*@>`)

// 索引なしで `@>` を使うと決めた箇所。**空であること**が既定。
// 足すときは「なぜ索引が要らないのか」を書く（行数の上限があるか、
// 1 日 1 回のバッチか、など）。
var containmentWithoutIndex = map[string]string{}

func TestNoRawDataContainmentWithoutTheGinIndex(t *testing.T) {
	root := repoRootForDSNScan(t)
	var scanned, found int

	err := filepath.WalkDir(filepath.Join(root, "server"), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "node_modules", "migrations":
				// migrations は履歴。554 のヘッダ自身が `@>` を書いている。
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		code, readErr := srcscan.ReadCode(path)
		if readErr != nil {
			return nil
		}
		scanned++
		if !rawDataContainment.MatchString(code) {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if why, ok := containmentWithoutIndex[rel]; ok {
			t.Logf("参考: %s は索引なしで @> を使う（%s）", rel, why)
			return nil
		}
		found++
		t.Errorf("%s が raw_data に対して @> を使っています。\n"+
			"  **GIN 索引（raw_data jsonb_path_ops）は migration 554 で落ちています** ——\n"+
			"  0 回しか使われず 1,449 MB を占めていて、当時のコードはどの経路からも\n"+
			"  使えませんでした（`->>` と `?` だけ。`?` は jsonb_path_ops が支えない）。\n"+
			"  速さが要るなら 554 のヘッダの 1 行で戻してから、この検査の許可リストに\n"+
			"  足してください。索引なしで良いなら、その理由を許可リストに書いてください。", rel)
		return nil
	})
	if err != nil {
		t.Fatalf("走査できません: %v", err)
	}
	if scanned == 0 {
		t.Fatal("1 本も走査していません。走査範囲が壊れています（0 件は緑ではありません）")
	}
	t.Logf("走査した Go ファイル: %d / @> を使う箇所: %d / 許可: %d",
		scanned, found, len(containmentWithoutIndex))
}
