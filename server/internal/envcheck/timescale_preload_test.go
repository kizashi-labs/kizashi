package envcheck

import (
	"regexp"
	"strings"
	"testing"
)

// compose の `command` で `shared_preload_libraries` を渡すなら、`timescaledb`
// を落としてはならない。
//
// `-c` は image の postgresql.conf（`shared_preload_libraries='timescaledb'`）を
// **置き換える**。`pg_stat_statements` だけを書くと TimescaleDB が読み込まれず、
// hypertable（events_raw など）を持つこの DB は起動はしても使えなくなる。
// 足したつもりで消す形なので、レビューで見落としやすい。
var preloadFlag = regexp.MustCompile(`"shared_preload_libraries=([^"]*)"`)

func TestPreloadOverrideKeepsTimescaleDB(t *testing.T) {
	root := repoRootFromEnvcheck(t)
	composes := composesStartingTimescale(t, root)
	if len(composes) == 0 {
		t.Fatal("TimescaleDB を起動する compose が 1 本も見つかりません。走査が壊れています")
	}
	for rel, body := range composes {
		for _, m := range preloadFlag.FindAllStringSubmatch(body, -1) {
			libs := strings.Split(m[1], ",")
			if strings.TrimSpace(libs[0]) != "timescaledb" {
				t.Errorf("%s: shared_preload_libraries=%s の先頭が timescaledb ではありません。"+
					"-c は image の設定を置き換えるので、timescaledb を先頭に残してください", rel, m[1])
			}
		}
	}
}

// 検証 EC2 が使う docker-compose.yml は pg_stat_statements を読み込むこと
// （台帳 P4-39）。外すと「どのクエリが重いか」を事後に取れない状態へ黙って戻る。
func TestRootComposePreloadsPgStatStatements(t *testing.T) {
	root := repoRootFromEnvcheck(t)
	body, ok := composesStartingTimescale(t, root)["docker-compose.yml"]
	if !ok {
		t.Fatal("docker-compose.yml が TimescaleDB を起動する compose として見つかりません")
	}
	m := preloadFlag.FindStringSubmatch(body)
	if m == nil || !strings.Contains(m[1], "pg_stat_statements") {
		t.Error("docker-compose.yml の postgres が pg_stat_statements を読み込んでいません。" +
			`command に "-c", "shared_preload_libraries=timescaledb,pg_stat_statements" を置いてください`)
	}
}
