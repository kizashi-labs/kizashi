package agentdist

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// CI がサーバの配布ディレクトリへ直接ファイルを送らないこと。
//
// **置くこと自体が配布を止めます。** エージェントは署名済みマニフェストの
// SHA-256 と実体を突き合わせるので、CI が新しいバイナリを配布ディレクトリへ
// 置いた瞬間にハッシュが食い違い、**全端末の更新が止まります。** 署名は
// オフラインの鍵でしか付けられず、CI にはできません（鍵を CI に置くと、
// ビルド環境の侵害がそのまま正規署名の偽造になります）。
//
// 加えて #920 以降、配布ディレクトリの正本は api イメージです。api は起動時に
// 自分が焼いた配布物を展開するので、**CI が置いたものは次の起動で上書き
// されます** —— 置いた直後だけ新しく見え、やがて消える形でした。
//
// 2026-09-01 の CI 復旧後、この経路は毎回 Permission denied で失敗し
// （api が root で書いた配布物を ubuntu が上書きできない）、部分的に成功した分
// だけが古い配布物として残り、署名のたびに手で退けていました。
//
// 配布は「api イメージを作り直す」→「鍵のある機械で署名する」の 2 段です。
func TestCIDoesNotPushIntoTheServingDirectory(t *testing.T) {
	dir := filepath.Join("..", "..", "..", ".github", "workflows")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("workflows を読めません: %v", err)
	}

	// 配布ディレクトリへ「送る」動きだけを禁じます。パスに触れるだけの記述
	// （コメントや説明）は対象外です。
	send := regexp.MustCompile(`(scp|rsync)[^\n]*/srv/downloads|docker cp[^\n]*:/srv/downloads`)

	checked := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yml") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Errorf("%s を読めません: %v", e.Name(), err)
			continue
		}
		checked++
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue // 説明は禁じません
			}
			if send.MatchString(line) {
				t.Errorf("%s が配布ディレクトリへ直接送っています:\n  %s\n"+
					"  **置いた瞬間に署名済みマニフェストと食い違い、全端末の更新が止まります**\n"+
					"  配布は「api イメージを作り直す」→「鍵のある機械で署名する」の 2 段です",
					e.Name(), strings.TrimSpace(line))
			}
		}
	}
	// **1 つも見ていないなら緑ではありません。**
	if checked < 3 {
		t.Fatalf("workflow を %d 本しか走査できませんでした。走査が届いていません", checked)
	}
}
