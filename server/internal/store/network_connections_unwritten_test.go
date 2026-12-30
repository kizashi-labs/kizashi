package store

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// network_connections（migration 002 の hypertable、470 でビュー）には
// **書き手がありません。** Go のコードで INSERT しているのは試験の
// フィクスチャだけで、取り込み（internal/ingestion）は接続を events の
// network に書きます。検証 EC2 で 0 行（2026-09-06 と 2026-12-08 に測定）。
//
// それでも読む口が 8 か所ありました（NTA のフロー分析、ネットワークマップの
// 辺と横展開、行動ベースラインの宛先、保存済み検索の network、ネットワーク
// 異常検知の 3 規則）。表は在って 0 行なので、**どれも誤りには見えず**、
// 「通信が無かった」と読まれていました（台帳 P3-7）。
//
// この検査は、本番のコードが再びこの表を読み書きし始めたら落ちます。
// 書き手を作るなら（取り込みで表へ書く）、この検査を外すのと同じ変更で
// 書き手を入れてください —— 読み手だけが先に戻ると、同じ沈黙に戻ります。
func TestNoProductionCodeReadsUnwrittenNetworkConnections(t *testing.T) {
	root := filepath.Join("..", "..")
	re := regexp.MustCompile(`(?i)\b(from|join|into|update)\s+network_connections\b`)

	var hits []string
	scanned := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "migrations", "vendor", "testdata", ".git":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		code, err := srcscan.ReadCode(path)
		if err != nil {
			return err
		}
		scanned++
		if loc := re.FindStringIndex(code); loc != nil {
			hits = append(hits, filepath.ToSlash(path)+": "+code[loc[0]:loc[1]])
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査できませんでした: %v", err)
	}
	// 走査が届いていないのに緑、を避ける（handlers だけで数百ファイルある）。
	if scanned < 300 {
		t.Fatalf("走査した .go が %d 本しかありません。走査の起点がずれています", scanned)
	}
	for _, h := range hits {
		t.Errorf("書き手の無い network_connections を読み書きしています: %s\n"+
			"接続は events の event_type='network' にあります"+
			"（手本は network_forensics_store.go / nta_handler.go の GetFlowAnalysis）", h)
	}
}
