package store

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// LIKE のパターンにバックスラッシュを裸で書かないこと。
//
// **PostgreSQL の LIKE ではバックスラッシュがエスケープ文字です。**
//
//	content LIKE '%config\SYSTEM%'
//
// この `\S` は「リテラルの S」と解釈され、パターンから `\` が消えます。
// つまり実際に探しているのは `%configSYSTEM%` で、`config\SYSTEM` には
// **一致しません。**
//
// 壊れ方が静かです。migration は成功して終わり、`schema_migrations` に記録され、
// **適用したように見えて 1 行も更新していません。** 実際にやりました
// (migration 460)。検証EC2 で「migration は適用済み、ルールの中身は未修正」と
// いう実測が出るまで気づけませんでした。
//
// 直し方は 3 つ:
//
//	position('...' in col) > 0    部分文字列を探す。エスケープの解釈が入らない
//	LIKE '%config\\SYSTEM%'       パターン側でエスケープする
//	LIKE '%config\SYSTEM%' ESCAPE ''   エスケープ文字を無効にする
//
// **既存の migration は書き換えません。** 適用済みのものを直しても
// `schema_migrations` に記録されている以上 再実行されないので、直すなら
// 新しい番号でやり直す必要があります（461 がまさにそれ）。ここが留めるのは
// 「これから足すもの」です。
func TestMigrationsDoNotUseBareBackslashInLikePattern(t *testing.T) {
	dir := filepath.Join("..", "..", "migrations")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("migrations を読めません: %v", err)
	}

	// LIKE '...' / NOT LIKE '...' のパターン部分を取る。
	likeRe := regexp.MustCompile(`(?i)\bLIKE\s+'([^']*)'`)

	checked := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		// 460 はこの罠を踏んだ当人。**直さずに残してあります** ——
		// 適用済みなので書き換えても再実行されず、書き換えると
		// 「なぜ 461 があるのか」が読めなくなります。
		if strings.HasPrefix(e.Name(), "460_") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatalf("%s を読めません: %v", e.Name(), err)
		}
		// **SQL のコメントは除きます。** 説明のために過去の誤りを引用する
		// ことがあり（461 が 460 の LIKE を引いている）、それを違反として
		// 数えると、直した記録を残せなくなります。
		src := stripSQLComments(srcscan.Code(b))
		for _, m := range likeRe.FindAllStringSubmatch(src, -1) {
			pattern := m[1]
			checked++
			if !strings.Contains(pattern, `\`) {
				continue
			}
			// `\\` に見えるなら既にエスケープ済み。
			if strings.Contains(pattern, `\\`) {
				continue
			}
			// ESCAPE '' が続いていれば無効化されている。
			idx := strings.Index(src, m[0])
			tail := ""
			if idx >= 0 && idx+len(m[0]) < len(src) {
				tail = src[idx+len(m[0]) : min(idx+len(m[0])+30, len(src))]
			}
			if regexp.MustCompile(`(?i)^\s*ESCAPE\s+''`).MatchString(tail) {
				continue
			}
			t.Errorf("%s: LIKE のパターンに裸のバックスラッシュがあります: %q\n"+
				"  **PostgreSQL の LIKE では `\\` はエスケープ文字**なので、この `\\` はパターンから消えます。\n"+
				"  一致せず、UPDATE は 0 行のまま成功します（migration 460 が実際にそうなりました）。\n"+
				"  position(... in col) > 0 を使うか、`\\\\` にエスケープしてください",
				e.Name(), pattern)
		}
	}

	// **1 つも見ていないなら、それは緑ではありません。**
	if checked == 0 {
		t.Fatal("LIKE のパターンを 1 つも見つけられませんでした。走査が届いていません")
	}
	t.Logf("LIKE のパターンを %d 件検査しました", checked)
}

// stripSQLComments removes `-- …` line comments so quoted examples inside them
// are not mistaken for live SQL.
func stripSQLComments(src string) string {
	var b strings.Builder
	for _, line := range strings.Split(src, "\n") {
		if i := strings.Index(line, "--"); i >= 0 {
			line = line[:i]
		}
		b.WriteString(line)
		b.WriteString("\n")
	}
	return b.String()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
