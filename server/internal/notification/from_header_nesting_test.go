package notification

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// TestFromHeaderIsNotBuiltByWrapping は From ヘッダの入れ子を止める。
//
// 2026-09-17〜09-23、検証 EC2 で日次ダイジェストが 7 日連続で配送に
// 失敗していた。`SMTP_FROM` に表示名つきの値が入っていたため:
//
//	SMTP_FROM = Kizashi <soc@example.com>
//
// エンベロープ（MAIL FROM）は裸のアドレスしか受け取らないので
// `555 5.5.2 Syntax error` になる。**同時に、ヘッダ側も壊れていた**:
//
//	fmt.Sprintf("From: EDR Platform <%s>", from)
//	→ From: EDR Platform <Kizashi <soc@example.com>>
//
// こちらは MAIL FROM が先に落ちるので**一度も表に出ていなかった**。
// エンベロープだけ直すと、症状が「届かない」から「届くが From が
// 壊れている」に変わる。後者のほうが気付けない。
//
// **この形は 6 file に同時にあった。**1 箇所直しても、次に誰かが
// `"From: 〜 <%s>"` と書けば同じことが起きる。書式そのものを止める。
//
// 正しい組み立ては mailhdr.From("既定の表示名", 設定値)。設定側に
// 表示名があればそれを使い、無ければ既定を付ける。
func TestFromHeaderIsNotBuiltByWrapping(t *testing.T) {
	root := repoRootFromNotificationPkg(t)
	serverDir := filepath.Join(root, "server")

	var offenders []string
	scanned := 0

	for _, sub := range []string{"internal", "cmd"} {
		err := filepath.Walk(filepath.Join(serverDir, sub), func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			scanned++
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, relErr := filepath.Rel(serverDir, path)
			if relErr != nil {
				return relErr
			}
			// **区切りは `/` に正規化する。** Windows だけ別の答えを出す形は
			// この repo で何度も作っている（CI は Linux なので永久に緑になる）。
			rel = filepath.ToSlash(rel)

			for _, ln := range srcscan.CodeLines(b) {
				line := ln.Text
				if !strings.Contains(line, `"From: `) {
					continue
				}
				// **コメントは除外する。** この走査を書いた直後、
				// mailhdr/address.go の「壊れる例」を説明したコメントが
				// 自分の違反として数えられ、**変異なしの基準が赤になった**。
				// 壊れ方を文章で説明できないゲートは、直す人に理由を
				// 渡せない。
				if strings.HasPrefix(strings.TrimSpace(line), "//") {
					continue
				}
				// 山括弧に書式指定子を入れて包む形だけを見る。
				// `"From: %s"`（値をそのまま置く）は正しいので通す。
				if !strings.Contains(line, "<%s>") && !strings.Contains(line, "<%v>") {
					continue
				}
				offenders = append(offenders,
					rel+":"+strconv.Itoa(ln.No)+"  "+strings.TrimSpace(line))
			}
			return nil
		})
		if err != nil {
			t.Fatalf("走査に失敗 (%s): %v", sub, err)
		}
	}

	// **「違反 0 件」と「何も読んでいない」は同じ形をしている。**
	// 走査が壊れたときに緑を返さないよう、読めた file 数に下限を置く。
	if scanned < 200 {
		t.Fatalf("走査できた go file が %d 件しかない。走査が壊れている疑い", scanned)
	}

	if len(offenders) > 0 {
		sort.Strings(offenders)
		t.Errorf(`From ヘッダをアドレスの包み直しで組んでいる箇所が %d 件あります。

設定値に表示名が入っていると入れ子になります:
  From: EDR Platform <Kizashi <soc@example.com>>

mailhdr.From("既定の表示名", 設定値) を使ってください。

%s`, len(offenders), strings.Join(offenders, "\n"))
	}
}
