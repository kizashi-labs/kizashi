package api

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// 認証（authMiddleware）が gin の文脈に入れる役割の鍵は "user_role" だけ。
// 誰も入れない "role" を読む判定は、**型検査も build も通り、試験も緑のまま**
// 一度も効かない（台帳 P5-34）。CSPM の作業で 2 度、残りの 3 か所でも同じ形が
// 見つかった:
//
//	cloud_scan / cspm-enhanced / 所見の取り込み   閲覧専用を弾く判定が死んでいた（#2288・#2307）
//	アラートのコメント削除・ナレッジベース・WebSocket  管理者の権限が狭まっていた
//
// 試験の側も同じ鍵を入れていたので、試験は「誰も入れない鍵」と「誰も入れない鍵」を
// 突き合わせて緑になっていた。だから試験ファイルも走査する。
//
// 受け手が `cmd.Flags()` のような呼び出しの結果（`).GetString("role")`）は
// 文脈ではないので当てない。受け手が識別子のものだけを見る。
var ginRoleKey = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*\.(Get|GetString|MustGet|Set)\("role"`)

func TestNoHandlerReadsTheRoleKeyAuthNeverSets(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("server/ の根が見つからない: %v", err)
	}

	// 前提: 認証が入れる鍵が "user_role" であること。こちらが変わったら、
	// 下の走査は別の鍵を探さなければならない。
	router, err := srcscan.ReadCode("router.go")
	if err != nil {
		t.Fatalf("router.go を読めません: %v", err)
	}
	if !strings.Contains(router, `c.Set("user_role", role)`) {
		t.Fatalf(`router.go の認証が c.Set("user_role", role) を入れていません。鍵が変わったならこの検査も直すこと`)
	}

	var hits []string
	scanned := 0
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".claude", "node_modules", "vendor", "migrations":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if rel == "internal/api/role_context_key_test.go" {
			return nil
		}
		code, err := srcscan.ReadCode(path)
		if err != nil {
			return err
		}
		scanned++
		for _, l := range strings.Split(code, "\n") {
			if ginRoleKey.MatchString(l) {
				hits = append(hits, rel+": "+strings.TrimSpace(l))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査に失敗しました: %v", err)
	}
	if scanned < 500 {
		t.Fatalf("走査したファイルが %d 本しかありません（server/ 全体を見ていない）", scanned)
	}
	for _, h := range hits {
		t.Errorf(`認証が入れない鍵 "role" を読み書きしています（入れるのは "user_role"）: %s`, h)
	}
}
