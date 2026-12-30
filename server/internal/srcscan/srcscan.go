// Package srcscan は、走査型のゲートが**注記に当たって緑になる**のを防ぎます。
//
// このリポジトリには「この呼び出しが在ること」をソースの全文で確かめる検査が
// 多数あります（2026-11-06 の走査で **101 本**）。その多くは
// `strings.Contains(string(b), "…")` で全文を見ており、**注記に同じ文字列が
// あれば満たされてしまいます。**
//
// **実証 (2026-11-06)**: `agentdist.TestComposeMountsThePersistentDownloadDir` は
// `docker-compose.yml` に `:/downloads` があることだけを見ていた。本物の
// マウント行を消し、注記に文字列だけ残したところ **緑のまま**だった。消えると
// 「署名しても次のデプロイで自動更新が 404 に戻る」と、その検査自身の注記が
// 書いている箇所である。
//
// 同じ日に、新しく書いたゲートでも 2 回踏んだ:
//
//   - `envFrom` があれば「パスワードを渡している」と数えた。**指摘された
//     壊れ方そのものが `envFrom` を持っていた**ので、取り込みを外しても緑
//   - 全文を `strings.Contains` で見た。**その変更が足した注記自身が
//     `PGPASSWORD` と書いていた**ので、やはり緑
//
// どちらも**変異を当てるまで気づけなかった**。指摘は本物でも、「出ないこと」は
// 証拠にならない。
package srcscan

import (
	"os"
	"strings"
)

// Code は、注記を落とした行だけを連結して返します。走査型のゲートは
// `string(b)` ではなくこれを見てください。
//
// 落とすのは**行頭が注記の行**だけです（空白を除いた先頭が `//` `#` `--`
// `;` `*` のいずれか）。行末の注記は落としません —— 落とすには言語ごとの
// 文字列リテラルの規則が要り、`"http://x"` の `//` を注記と誤って切ります。
// 行頭だけでも、今日実証した 3 件はすべて捕まります（いずれも注記だけの行）。
//
// ★**ブロック注記の終わり（`*/`）は残します。** `*` で始まる行を落とすと、
// `*/` だけの行も消えます。後段で `/* … */` を自分で落とす照合は、終わりが
// 見えないとブロックの中に居続け、**以降のコードを全部捨てます**（緑になる）。
// 注記の行が `*/` を含むときは、その行を `*/` だけに置き換えます（#2348 の
// レビュー指摘）。
func Code(data []byte) string {
	lines := strings.Split(string(data), "\n")
	kept := make([]string, 0, len(lines))
	for _, l := range lines {
		if IsCommentLine(l) {
			if blockEnd(l) {
				kept = append(kept, "*/")
			}
			continue
		}
		kept = append(kept, l)
	}
	return strings.Join(kept, "\n")
}

// blockEnd は、落とす注記の行がブロック注記を閉じているかを返します。
func blockEnd(l string) bool {
	return strings.HasPrefix(strings.TrimSpace(l), "*") && strings.Contains(l, "*/")
}

// CodeLines は Code と同じ選別で、行ごとに返します。行番号を報告したい
// ゲート向けに、元の行番号（1 始まり）を添えます。
func CodeLines(data []byte) []Line {
	var out []Line
	for i, l := range strings.Split(string(data), "\n") {
		if IsCommentLine(l) {
			if blockEnd(l) {
				out = append(out, Line{No: i + 1, Text: "*/"})
			}
			continue
		}
		out = append(out, Line{No: i + 1, Text: l})
	}
	return out
}

// Line は元の行番号付きの 1 行です。
type Line struct {
	No   int
	Text string
}

// IsCommentLine は、その行が注記だけの行かを返します。
func IsCommentLine(l string) bool {
	t := strings.TrimSpace(l)
	if t == "" {
		return false // 空行は注記ではない。落としても害は無いが、行数を保つ
	}
	for _, p := range []string{"//", "#", "--", ";", "*"} {
		if strings.HasPrefix(t, p) {
			return true
		}
	}
	return false
}

// ReadCode はファイルを読み、注記を落とした中身を返します。
//
// **読めなければエラーを返します。** 読めないことを「指摘なし」と混ぜない
// ためです（このリポジトリの走査ゲートのうち 28 本は、読めないと `t.Skip` して
// ok を返します。それは「検査していない」であって緑ではありません）。
func ReadCode(path string) (string, error) {
	// #nosec G304 -- 走査対象はこのリポジトリ内の固定パス（検査から呼ぶ）
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return Code(b), nil
}
