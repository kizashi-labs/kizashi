package main

import (
	"os"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// pprof は既定で開いていないこと。
//
// **プロファイル取得は CPU を食い、goroutine ダンプは内部構造を晒します。**
// 監視ポート (8081) は運用上ループバック外に出ていることがあるので、既定で
// 開くと「調査のために足したもの」が常設の露出になります。
//
// 2026-09-10 に detection へ pprof を足しました。api には元からあり
// (internal/api/router.go)、**同じ `ENABLE_PPROF=true` の規約に揃えて**います。
// ここで固定するのは「規約に揃っていること」で、具体的には
//
//	os.Getenv("ENABLE_PPROF") == "true"
//
// という**厳密比較**であること。`!= ""` や `strconv.ParseBool` に緩めると、
// `ENABLE_PPROF=0` や `false` でも開いてしまいます。**空文字を「未設定」と
// 読む形にすると、compose の `${ENABLE_PPROF:-false}` が空を渡した瞬間に
// 開きます。**
func TestPprofIsGatedByExactTrue(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("main.go: %v", err)
	}
	s := srcscan.Code(src)

	if !strings.Contains(s, `os.Getenv("ENABLE_PPROF") == "true"`) {
		t.Error(`pprof は os.Getenv("ENABLE_PPROF") == "true" で厳密に閉じること` +
			`（api と同じ規約。緩めると 0/false でも開きます）`)
	}
	if !strings.Contains(s, "nethttppprof.Index") {
		t.Error("pprof のハンドラが登録されていません")
	}

	// **ゲートの中にあること。** import しただけの net/http/pprof は
	// DefaultServeMux に登録されますが、ここは独自の mux なので露出しません。
	// 逆に言うと、mux への登録がゲートの外に出ると常時開きます。
	gate := strings.Index(s, `os.Getenv("ENABLE_PPROF") == "true"`)
	idx := strings.Index(s, "nethttppprof.Index")
	if gate < 0 || idx < 0 || idx < gate {
		t.Error("pprof の登録が ENABLE_PPROF のゲートより前にあります（常時開きます）")
	}
}
