package envcheck

// migration 555 で落とした 2 本の索引を、使える形の問い合わせが戻ってきたときに
// 気づかせる。**どちらも禁止ではない** —— 索引なしで良いと判断したなら、
// 下の許可リストに理由を添えて足す。黙って全走査になる道を作らないことが目的。
//
// ── 何を落としたか（2026-11-18 実測、検証 EC2。走査 0 回・統計の起点は空）──
//
//	idx_alerts_enrichment  GIN (enrichment) WHERE enrichment IS NOT NULL  107 MB
//	idx_ioc_last_seen      btree (last_seen DESC) on ioc_entries           53 MB
//
// 統計だけではなく**コードの形**でも使えなかった。`jsonb_ops` が支えるのは
// `@>` `?` `?|` `?&` `@?` `@@` だけで、`enrichment` に出ていたのは `->>` と
// `IS NULL`（部分索引の述語の外側）のみ。`ioc_entries.last_seen` は
// `ORDER BY severity DESC, last_seen DESC` の **2 番目の鍵**にしか出ておらず、
// 単独索引ではその順序を作れない（述語・結合には 1 件も無い）。
//
// ── なぜ 2 つに分けて測るか ────────────────────────────────────────
//
// GIN は**演算子の種類**で使えるかが決まるので、演算子を探せば足りる。
// btree は**列が述語か並びの先頭に出るか**で決まるので、SQL の文字列を
// 取り出して、その中の位置を見る必要がある。
//
// ★**ソースは srcscan.ReadCode で読む。** 全文で文字列の有無を見る検査は
// 注記に同じ文字列があれば満たされる（台帳 P4-22）。

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// GIN（jsonb_ops）が支える述語。`enrichment` に対してこれが出たら、
// 索引が無いので全走査になる。
var enrichmentContainment = regexp.MustCompile(`enrichment\s*(@>|\?\||\?&|\?|@\?|@@)`)

// SQL の文字列（Go の raw string）。pgx の問い合わせはすべてこの形で書かれている。
var rawStringLiteral = regexp.MustCompile("(?s)`[^`]*`")

// `last_seen` が **述語** か **並びの先頭** に出る形。2 番目の鍵
// （`ORDER BY severity DESC, last_seen DESC`）は単独索引では使えないので、
// ここでは拾わない。
var lastSeenLeading = regexp.MustCompile(`(?i)(WHERE|AND|OR|ORDER\s+BY)\s+last_seen\b`)

// 索引なしで良いと決めた箇所。**空であること**が既定。
// 鍵は "<リポジトリ相対パス>: <理由>"。
var (
	enrichmentWithoutIndex = map[string]string{}
	lastSeenWithoutIndex   = map[string]string{}
)

func TestNoQueriesThatNeedTheDroppedIndexes(t *testing.T) {
	root := repoRootForDSNScan(t)
	var scanned, ginHits, btreeHits int

	err := filepath.WalkDir(filepath.Join(root, "server"), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "vendor", "node_modules", "migrations":
				// migrations は履歴。555 のヘッダ自身が演算子を書いている。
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
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)

		if enrichmentContainment.MatchString(code) {
			if why, ok := enrichmentWithoutIndex[rel]; ok {
				t.Logf("参考: %s は索引なしで enrichment の封じ込めを使う（%s）", rel, why)
			} else {
				ginHits++
				t.Errorf("%s が alerts.enrichment に GIN の述語（@> ? など）を使っています。\n"+
					"  **GIN 索引 idx_alerts_enrichment は migration 555 で落ちています** ——\n"+
					"  107 MB を占めて走査 0 回で、当時のコードは `->>` と `IS NULL` だけ\n"+
					"  （どちらもこの索引では使えない形）でした。速さが要るなら 555 の\n"+
					"  ヘッダの 1 行で戻し、この検査の許可リストに足してください。", rel)
			}
		}

		// btree の方は SQL の文字列ごとに見る。ioc_entries を触る問い合わせだけが対象。
		for _, lit := range rawStringLiteral.FindAllString(code, -1) {
			if !strings.Contains(lit, "ioc_entries") {
				continue
			}
			if !lastSeenLeading.MatchString(lit) {
				continue
			}
			if why, ok := lastSeenWithoutIndex[rel]; ok {
				t.Logf("参考: %s は索引なしで last_seen を使う（%s）", rel, why)
				continue
			}
			btreeHits++
			t.Errorf("%s の ioc_entries の問い合わせが last_seen を述語か並びの先頭に\n"+
				"  使っています。**btree 索引 idx_ioc_last_seen は migration 555 で\n"+
				"  落ちています** —— 53 MB を占めて走査 0 回で、当時 last_seen は\n"+
				"  `ORDER BY severity DESC, last_seen DESC` の 2 番目の鍵にしか出て\n"+
				"  いませんでした（単独索引では作れない順序）。速さが要るなら 555 の\n"+
				"  ヘッダの 1 行で戻し、この検査の許可リストに足してください。", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査できません: %v", err)
	}
	if scanned == 0 {
		t.Fatal("1 本も走査していません。走査範囲が壊れています（0 件は緑ではありません）")
	}
	t.Logf("走査した Go ファイル: %d / enrichment の封じ込め: %d / last_seen の先頭使用: %d / 許可: %d+%d",
		scanned, ginHits, btreeHits, len(enrichmentWithoutIndex), len(lastSeenWithoutIndex))
}
