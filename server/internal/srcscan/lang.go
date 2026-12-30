package srcscan

import (
	"os"
	"path/filepath"
	"strings"
)

// 言語ごとの注記の落とし方（台帳 P4-22）。
//
// `Code` は行頭が `//` `#` `--` `;` `*` の行を、言語を見ずに落とします。Go や
// TypeScript にはこれで足りますが、ほかの形式では**本物の中身まで落とします**:
//
//	Markdown        `#` の見出しと `*` の箇条が消える（注記は `<!-- … -->`）
//	YAML・シェル    `--flag` で始まる継続行が消える（注記は `#` だけ）
//	PowerShell      `#Requires` が消える（それ自体が構文）
//
// そのため、これらを読む走査ゲートは `srcscan` に移せずに残っていました
// （2026-12-09 時点で 21 件のうちの多く）。ここではファイル名で注記の記号を
// 選びます。**既存の `Code` / `ReadCode` の挙動は変えません**（Go のソースを
// 読む 100 本以上の照合が頼っているため）。

// lang は注記の記号の組です。
type lang int

const (
	langDefault  lang = iota // Code と同じ
	langMarkdown             // <!-- … --> だけ
	langHash                 // 行頭の # だけ（YAML・シェル・Dockerfile・.env など）
	langPS                   // 行頭の # と <# … #>。#Requires は残す
	langSQL                  // 行頭の -- だけ
	langNone                 // 何も落とさない（Markdown のフェンスで言語が分からないとき）
)

func langOf(name string) lang {
	base := strings.ToLower(filepath.Base(name))
	switch {
	case base == "dockerfile" || strings.HasSuffix(base, ".dockerfile") ||
		strings.HasPrefix(base, ".env") || strings.HasPrefix(base, "dockerfile."):
		return langHash
	}
	switch filepath.Ext(base) {
	case ".md", ".markdown":
		return langMarkdown
	case ".yml", ".yaml", ".sh", ".bash", ".toml", ".service", ".conf", ".ini", ".cfg", ".rules", ".timer":
		return langHash
	case ".ps1", ".psm1", ".psd1":
		return langPS
	case ".sql":
		return langSQL
	}
	return langDefault
}

// CodeOf は、name の拡張子に合わせて注記を落とした中身を返します。
// 拡張子が分からないものは Code と同じに扱います。
func CodeOf(name string, data []byte) string {
	if langOf(name) == langDefault {
		return Code(data)
	}
	ls := CodeLinesOf(name, data)
	out := make([]string, len(ls))
	for i, l := range ls {
		out[i] = l.Text
	}
	return strings.Join(out, "\n")
}

// CodeLinesOf は CodeOf を行ごとに、元の行番号（1 始まり）を添えて返します。
func CodeLinesOf(name string, data []byte) []Line {
	lg := langOf(name)
	if lg == langDefault {
		return CodeLines(data)
	}
	var out []Line
	inBlock := false      // Markdown の <!-- と PowerShell の <#
	fence := ""           // Markdown のフェンスを開いた記号の並び（``` や ~~~~）。空なら外
	fenceLang := langNone // フェンスの言語（```bash なら langHash）。分からなければ何も落とさない
	fencePS := false      // フェンスの中の PowerShell の <# … #> の中
	for i, l := range strings.Split(string(data), "\n") {
		t := strings.TrimSpace(l)
		switch lg {
		case langMarkdown:
			// フェンスの中はコードなので注記として扱わない。閉じるのは、開いたのと
			// 同じ記号で同じ長さ以上の並びだけの行（4 つの ` の中の 3 つの ` は中身）。
			if fence != "" {
				if run := fenceRun(t); run != "" && run[0] == fence[0] &&
					len(run) >= len(fence) && strings.TrimSpace(t[len(run):]) == "" {
					fence = ""
					break
				}
				// フェンスの中は、その言語の注記の行だけを落とす（```bash の `# …`）。
				// 言語が書かれていない・分からないフェンスは何も落とさない。
				if dropInFence(fenceLang, t, &fencePS) {
					continue
				}
				break
			}
			if !inBlock {
				if run := fenceRun(t); run != "" {
					fence = run
					fenceLang = fenceLangOf(t[len(run):])
					fencePS = false
					break // フェンスを開く行そのものも残す
				}
			}
			text, still := stripHTMLComments(l, inBlock)
			had := inBlock || strings.Contains(l, "<!--")
			inBlock = still
			if had && strings.TrimSpace(text) == "" && t != "" {
				continue // 注記だけの行
			}
			l = text
		case langPS:
			if inBlock {
				if strings.Contains(t, "#>") {
					inBlock = false
				}
				continue
			}
			if strings.HasPrefix(t, "<#") {
				inBlock = !strings.Contains(t[2:], "#>")
				continue
			}
			if strings.HasPrefix(t, "#") && !strings.HasPrefix(strings.ToLower(t), "#requires") {
				continue
			}
		case langHash:
			if strings.HasPrefix(t, "#") {
				continue
			}
		case langSQL:
			if strings.HasPrefix(t, "--") {
				continue
			}
		}
		out = append(out, Line{No: i + 1, Text: l})
	}
	return out
}

// ReadCodeOf はファイルを読み、拡張子に合わせて注記を落とした中身を返します。
// 読めなければエラーを返します（ReadCode と同じ）。
func ReadCodeOf(path string) (string, error) {
	// #nosec G304 -- 走査対象はこのリポジトリ内の固定パス（検査から呼ぶ）
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return CodeOf(path, b), nil
}

// stripHTMLComments は 1 行から <!-- … --> を除きます。inBlock は行頭で
// 注記の中にいるか、戻り値の 2 つ目は行末で注記の中にいるかです。
func stripHTMLComments(l string, inBlock bool) (string, bool) {
	var b strings.Builder
	for l != "" {
		if inBlock {
			j := strings.Index(l, "-->")
			if j < 0 {
				return b.String(), true
			}
			l = l[j+3:]
			inBlock = false
			continue
		}
		j := indexOutsideCodeSpan(l, "<!--")
		if j < 0 {
			b.WriteString(l)
			break
		}
		b.WriteString(l[:j])
		l = l[j+4:]
		inBlock = true
	}
	return b.String(), inBlock
}

// fenceLangOf は、フェンスの開きの後ろ（```bash の bash）から言語を選びます。
// 書かれていない・知らない名前は langNone（何も落とさない）です。`console` や
// `text` の `#` はプロンプトや中身なので落としません。
func fenceLangOf(info string) lang {
	f := strings.Fields(strings.ToLower(info))
	if len(f) == 0 {
		return langNone
	}
	name := strings.Trim(f[0], "{}.")
	switch name {
	case "bash", "sh", "shell", "zsh", "yaml", "yml", "dockerfile", "toml", "ini", "conf",
		"env", "dotenv", "systemd", "make", "makefile", "python", "py", "ruby", "rb":
		return langHash
	case "powershell", "ps1", "pwsh", "ps":
		return langPS
	case "sql", "postgresql", "psql", "postgres":
		return langSQL
	case "go", "golang", "ts", "typescript", "tsx", "js", "javascript", "jsx", "c", "cpp", "java", "rust", "rs":
		return langDefault
	}
	return langNone
}

// dropInFence は、フェンスの中の 1 行がその言語の注記の行なら true を返します。
func dropInFence(lg lang, t string, psBlock *bool) bool {
	switch lg {
	case langHash:
		return strings.HasPrefix(t, "#")
	case langSQL:
		return strings.HasPrefix(t, "--")
	case langPS:
		if *psBlock {
			if strings.Contains(t, "#>") {
				*psBlock = false
			}
			return true
		}
		if strings.HasPrefix(t, "<#") {
			*psBlock = !strings.Contains(t[2:], "#>")
			return true
		}
		return strings.HasPrefix(t, "#") && !strings.HasPrefix(strings.ToLower(t), "#requires")
	case langDefault:
		return IsCommentLine(t)
	}
	return false
}

// fenceRun は、行頭の ``` か ~~~（3 つ以上）の並びを返します。無ければ空です。
func fenceRun(t string) string {
	if t == "" || (t[0] != '`' && t[0] != '~') {
		return ""
	}
	n := 0
	for n < len(t) && t[n] == t[0] {
		n++
	}
	if n < 3 {
		return ""
	}
	return t[:n]
}

// indexOutsideCodeSpan は、行内コードの外にある sub の位置を返します。
// 文書が `<!-- -->` という書き方そのものを説明している行を、注記と読まないためです。
//
// 行内コードは n 個の ` で開き、**ちょうど n 個**の ` の並びで閉じます
// （<!-- を ` 2 個ずつで囲む書き方がある）。閉じる並びが無ければ、
// 開いた ` はただの文字です。
func indexOutsideCodeSpan(l, sub string) int {
	for i := 0; i < len(l); {
		if l[i] == '`' {
			n := runLen(l, i)
			if end := closingRun(l, i+n, n); end >= 0 {
				i = end + n
				continue
			}
			i += n
			continue
		}
		if strings.HasPrefix(l[i:], sub) {
			return i
		}
		i++
	}
	return -1
}

func runLen(l string, i int) int {
	n := 0
	for i+n < len(l) && l[i+n] == '`' {
		n++
	}
	return n
}

// closingRun は from 以降で、ちょうど n 個の ` の並びの位置を返します。無ければ -1 です。
func closingRun(l string, from, n int) int {
	for j := from; j < len(l); {
		if l[j] != '`' {
			j++
			continue
		}
		m := runLen(l, j)
		if m == n {
			return j
		}
		j += m
	}
	return -1
}
