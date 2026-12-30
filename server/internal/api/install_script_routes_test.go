package api

import (
	"context"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/srcscan"
	"github.com/edr-platform/server/internal/store"
)

var installerAPIPath = regexp.MustCompile(`/api/v1/[A-Za-z0-9_./-]*[A-Za-z0-9_]`)

// 端末の導入スクリプト（deploy/install）が呼ぶ API は、すべて登録されていること。
//
// CA を受け取る `/agents/bootstrap/cert/ca` は、登録も配線も公開版でスタブに
// 差し替わるファイルにあり、公開版のインストーラは CA の取得で止まる状態だった
// （2026-12-29 の起動試験で気づいた）。この試験は公開版でも走る。
func TestInstallScriptsOnlyCallRegisteredRoutes(t *testing.T) {
	var scripts []string
	for _, pat := range []string{"*.sh", "*.ps1"} {
		m, err := filepath.Glob(filepath.Join("..", "..", "..", "deploy", "install", pat))
		if err != nil {
			t.Fatal(err)
		}
		scripts = append(scripts, m...)
	}
	if len(scripts) == 0 {
		t.Fatal("deploy/install のスクリプトが 1 本も見つかりません")
	}

	used := map[string]string{}
	for _, f := range scripts {
		code, err := srcscan.ReadCodeOf(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range installerAPIPath.FindAllString(code, -1) {
			used[p] = filepath.Base(f)
		}
	}
	// 走査が空振りしていないこと。無くなれば、この試験は何も見ていない。
	if _, ok := used["/api/v1/agents/bootstrap/cert/ca"]; !ok {
		t.Fatalf("CA を受け取る URL がスクリプトに見当たりません（見つけた物: %v）", used)
	}

	// 経路の登録だけを見るので、DB には繋がない。
	pool, err := pgxpool.New(context.Background(), "postgres://none@127.0.0.1:1/none")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	srv := newTestServerWith(pool, &store.DB{})

	for p, f := range used {
		found := false
		for _, r := range srv.router.Routes() {
			if r.Method == "GET" && routeMatches(r.Path, p) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s が呼ぶ GET %s は登録されていません", f, p)
		}
	}
}

// routeMatches は gin の経路（`:id` は 1 区切りに当たる）が path に当たるかを返す。
func routeMatches(route, path string) bool {
	r, p := strings.Split(route, "/"), strings.Split(path, "/")
	if len(r) != len(p) {
		return false
	}
	for i := range r {
		if r[i] != p[i] && !strings.HasPrefix(r[i], ":") {
			return false
		}
	}
	return true
}
