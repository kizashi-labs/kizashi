package store

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// ★**ハートビートごとの全件走査を留めます。**
//
// #1187 が二重登録の検出を `UpdateLastSeen` の upsert と同じ文に入れた。
// 検出は正しいが、`agents.hostname` に索引が無いのでこの JOIN は毎回
// seq scan になる。ハートビートは端末ごとに分のオーダーで来るので、
// 端末数 × 頻度の回数だけ全件走査が走る。
//
// 実測 (PostgreSQL 16.13、agents 50,000 行、EXPLAIN (ANALYZE, BUFFERS)):
//
//	索引なし    Seq Scan 49,485 行 / cost 1428.62 / shared buffers 630
//	索引あり    Index Scan        / cost    8.31 / shared buffers  14
//
// **消えても何も赤くなりません。** 遅くなるだけで、それは監視の外側にある。
// なので索引の存在をここで留める。

var hostnameIndexRe = regexp.MustCompile(`(?is)CREATE\s+INDEX[^;]*?\bON\s+agents\s*\(\s*hostname`)

func TestHostnameIndexExistsForTheDuplicateJoin(t *testing.T) {
	dir := filepath.Join("..", "..", "migrations")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("migrations を読めません: %v", err)
	}
	found := ""
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- repo 内の固定パス
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		// コメント行は除く（この索引の説明に同じ文が出てくる）。
		var body []string
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "--") {
				continue
			}
			body = append(body, line)
		}
		if hostnameIndexRe.MatchString(strings.Join(body, "\n")) {
			found = e.Name()
			break
		}
	}
	if found == "" {
		t.Fatal("agents(hostname) の索引を作る migration がありません。" +
			"UpdateLastSeen の二重登録検出 JOIN が、ハートビートごとに全件走査になります")
	}

	// 前提: その JOIN が今もあること。**JOIN が消えたなら索引も要らない** ——
	// 索引だけ残して「効いている」と思い込まないため、両方を同じ検査で見る。
	src, err := os.ReadFile("agents.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(srcscan.Code(src), "ON dup.hostname = up.hostname") {
		t.Fatalf("premise broken: %s が索引を作っている相手の JOIN が見つかりません。"+
			"JOIN を消したなら、この検査と索引も一緒に片付けること", found)
	}
}
