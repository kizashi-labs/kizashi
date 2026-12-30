package srcscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 言語ごとに、本物の中身を残して注記だけを落とすこと。
func TestCodeOfKeepsWhatCodeWouldDrop(t *testing.T) {
	cases := []struct {
		name       string
		src        string
		keep, drop []string
	}{
		{
			name: "docs/a.md",
			src: "# 見出し\n" +
				"* 箇条 停止せず\n" +
				"<!-- 古い条項: 翌月に精算 -->\n" +
				"本文 <!-- 行中の注記 --> 続き\n" +
				"<!--\n複数行の注記: 古い語\n-->\n" +
				"-- 区切り\n",
			keep: []string{"# 見出し", "* 箇条 停止せず", "本文", "続き", "-- 区切り"},
			drop: []string{"翌月に精算", "行中の注記", "古い語"},
		},
		{
			name: ".github/workflows/release.yml",
			src: "run: |\n" +
				"  gh release upload \\\n" +
				"    --clobber dist/x\n" +
				"  # 古い手順: git add downloads\n",
			keep: []string{"--clobber dist/x", "gh release upload"},
			drop: []string{"古い手順"},
		},
		{
			name: "scripts/a.sh",
			src:  "git worktree list \\\n  --porcelain\n# awk '{print $2}' は使わない\n",
			keep: []string{"--porcelain"},
			drop: []string{"awk"},
		},
		{
			name: "deploy/install.ps1",
			src: "#Requires -Version 5.1\n" +
				"# 古い: Set-Content x\n" +
				"<#\n.SYNOPSIS 説明\n#>\n" +
				"Write-Host ok\n",
			keep: []string{"#Requires -Version 5.1", "Write-Host ok"},
			drop: []string{"古い", "説明"},
		},
		{
			name: "server/Dockerfile",
			src:  "# RUN go build -ldflags old\nRUN go build \\\n  -ldflags \"-X main.commit=${GIT_COMMIT}\"\n",
			keep: []string{"-X main.commit=${GIT_COMMIT}"},
			drop: []string{"ldflags old"},
		},
		{
			name: "migrations/001.sql",
			src:  "-- UPDATE rules SET content\nCREATE INDEX x ON agents(hostname);\n",
			keep: []string{"CREATE INDEX"},
			drop: []string{"UPDATE rules"},
		},
	}
	for _, tc := range cases {
		got := CodeOf(tc.name, []byte(tc.src))
		for _, k := range tc.keep {
			if !strings.Contains(got, k) {
				t.Errorf("%s: 本物の中身 %q を落としています:\n%s", tc.name, k, got)
			}
		}
		for _, d := range tc.drop {
			if strings.Contains(got, d) {
				t.Errorf("%s: 注記 %q が残っています:\n%s", tc.name, d, got)
			}
		}
	}
}

// 拡張子が分からないもの（Go・TypeScript を含む）は Code と同じであること。
// 既存の 100 本以上の照合が Code に頼っているので、ここを変えると黙って変わる。
func TestCodeOfFallsBackToCode(t *testing.T) {
	src := []byte("// 注記\n * 継続\n */\nreal()\n")
	for _, name := range []string{"a.go", "page.tsx", "x"} {
		if got, want := CodeOf(name, src), Code(src); got != want {
			t.Errorf("%s: CodeOf = %q, Code = %q", name, got, want)
		}
	}
}

// 行番号は元のまま返すこと。
func TestCodeLinesOfKeepsTheOriginalNumbers(t *testing.T) {
	got := CodeLinesOf("a.yml", []byte("a: 1\n# 注記\n  --flag\n"))
	if len(got) != 3 || got[1].No != 3 || strings.TrimSpace(got[1].Text) != "--flag" {
		t.Errorf("行番号か中身がずれています: %+v", got)
	}
}

// 読めないことを緑にしないこと（ReadCode と同じ）。
func TestReadCodeOfReportsAnUnreadableFile(t *testing.T) {
	if _, err := ReadCodeOf(filepath.Join(t.TempDir(), "居ない.md")); err == nil {
		t.Error("読めないのにエラーを返しませんでした")
	}
	p := filepath.Join(t.TempDir(), "a.md")
	if err := os.WriteFile(p, []byte("# 見出し\n<!-- 注記 -->\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadCodeOf(p)
	if err != nil || !strings.Contains(got, "# 見出し") || strings.Contains(got, "注記") {
		t.Errorf("ReadCodeOf = %q, %v", got, err)
	}
}

// 落としすぎないこと: 行の途中の `#` や `//`、文字列の中の記号は中身である。
// 行頭が記号でも、その言語の注記でなければ残す。
func TestCodeOfDoesNotDropMarkersInsideContent(t *testing.T) {
	cases := []struct{ name, src string }{
		{"a.yml", `url: "http://example.com/#frag"  # 行末の注記は行ごと残る（行頭でないので）`},
		{"a.yml", `cmd: echo "# not a comment"`},
		{"a.yml", `- --flag=//x`},
		{"a.sh", `grep -c '#Requires' "$f" // 2>/dev/null`},
		{"a.sql", `SELECT '-- not a comment', 'a#b' FROM t;`},
		{"a.sql", `# 行頭の # は SQL の注記ではない`},
		{"a.ps1", `$u = "http://x/#y"; Write-Host '# no'`},
		{"a.md", "本文の `<!-- 書き方の説明 -->` は注記ではない"},
		{"a.md", "// 行頭の // は Markdown の注記ではない"},
		{"a.md", "; 行頭の ; も"},
		{"Dockerfile", `RUN echo "#!/bin/sh" > /x`},
	}
	for _, tc := range cases {
		got := CodeOf(tc.name, []byte(tc.src))
		if got != tc.src {
			t.Errorf("%s: 中身を変えました:\n 元 %q\n 後 %q", tc.name, tc.src, got)
		}
	}
}

// Markdown のフェンスの中はコードなので、`<!--` も `#` もそのまま残す。
// フェンスの中の `<!--` で注記に入ると、以降の文書を全部落として緑になる。
func TestCodeOfMarkdownKeepsFencedCode(t *testing.T) {
	src := "```html\n<!-- 例の注記 -->\n# シェルの例\n```\n本文 停止せず\n<!-- 本物の注記 -->\n"
	got := CodeOf("a.md", []byte(src))
	for _, k := range []string{"<!-- 例の注記 -->", "# シェルの例", "本文 停止せず"} {
		if !strings.Contains(got, k) {
			t.Errorf("%q を落としています:\n%s", k, got)
		}
	}
	if strings.Contains(got, "本物の注記") {
		t.Errorf("フェンスの外の注記が残っています:\n%s", got)
	}
	// 行内コードの `<!--` で注記に入って以降を落とさないこと
	src = "`<!--` の書き方\n本文 続き\n"
	if got := CodeOf("a.md", []byte(src)); !strings.Contains(got, "本文 続き") {
		t.Errorf("行内コードの <!-- で注記に入りました:\n%s", got)
	}
}

// 2 個以上の ` で囲んだ行内コードの中の <!-- を注記と読まないこと（#2350 のレビュー指摘）。
// 1 個ずつ数えると、開きの ` 2 個だけで開いて閉じたように見え、<!-- で注記に入って以降を全部落とす。
func TestCodeOfMarkdownMatchesBacktickRuns(t *testing.T) {
	src := "``<!--`` is a literal marker\n次の段落 停止せず\n<!-- 本物 -->\n"
	got := CodeOf("a.md", []byte(src))
	if !strings.Contains(got, "is a literal marker") || !strings.Contains(got, "次の段落 停止せず") {
		t.Errorf("行内コードの <!-- で注記に入りました:\n%s", got)
	}
	if strings.Contains(got, "本物") {
		t.Errorf("本物の注記が残っています:\n%s", got)
	}
	// 閉じない ` はただの文字。後ろの <!-- は注記
	if got := CodeOf("a.md", []byte("a ` b <!-- 注 --> c\n")); strings.Contains(got, "注") || !strings.Contains(got, "c") {
		t.Errorf("閉じない ` の扱いが違います: %q", got)
	}
}

// 4 つの ` のフェンスの中の 3 つの ` はフェンスを閉じないこと（#2350 のレビュー指摘）。
func TestCodeOfMarkdownClosesFencesOnlyWithAMatchingRun(t *testing.T) {
	src := "````markdown\n```html\n<!-- 例 -->\n```\n<!-- まだ中身 -->\n````\n本文 停止せず\n<!-- 本物 -->\n~~~\n```\n<!-- チルダの中 -->\n~~~\n"
	got := CodeOf("a.md", []byte(src))
	for _, k := range []string{"<!-- 例 -->", "<!-- まだ中身 -->", "本文 停止せず", "<!-- チルダの中 -->"} {
		if !strings.Contains(got, k) {
			t.Errorf("%q を落としています:\n%s", k, got)
		}
	}
	if strings.Contains(got, "本物") {
		t.Errorf("フェンスの外の注記が残っています:\n%s", got)
	}
}

// フェンスの中は、その言語の注記の行だけを落とすこと。言語が書かれていない・
// 分からないフェンス（console・text など）は何も落とさない。
func TestCodeOfMarkdownDropsCommentsByFenceLanguage(t *testing.T) {
	cases := []struct {
		fence      string
		body       string
		keep, drop []string
	}{
		{"```bash", "# 古い: --build-arg GIT_COMMIT=x\ndocker build \\\n  --build-arg GIT_COMMIT=$(git rev-parse HEAD) .\necho \"# not\"",
			[]string{"--build-arg GIT_COMMIT=$(git", `echo "# not"`}, []string{"古い"}},
		{"```sh", "  # 字下げした注記\nls # 行末", []string{"ls # 行末"}, []string{"字下げした注記"}},
		{"```yaml", "# 注記: image: old\nimage: new", []string{"image: new"}, []string{"image: old"}},
		{"```powershell", "#Requires -Version 5.1\n# 古い\n<#\n説明\n#>\nWrite-Host ok", []string{"#Requires -Version 5.1", "Write-Host ok"}, []string{"古い", "説明"}},
		{"```sql", "-- UPDATE old\nSELECT '-- not', 'a#b';", []string{"SELECT '-- not', 'a#b';"}, []string{"UPDATE old"}},
		{"```go", "// 古い: Foo()\nBar() // 行末\nx := \"// not\"", []string{"Bar() // 行末", `x := "// not"`}, []string{"古い"}},
		{"```console", "# whoami\nroot", []string{"# whoami", "root"}, nil},
		{"```", "# 言語なし\nx", []string{"# 言語なし"}, nil},
		{"```text", "# 中身", []string{"# 中身"}, nil},
		{"~~~bash", "# 注記\nmake", []string{"make"}, []string{"注記"}},
	}
	for _, tc := range cases {
		end := tc.fence[:3]
		src := "前\n" + tc.fence + "\n" + tc.body + "\n" + end + "\n# 見出し 後\n"
		got := CodeOf("a.md", []byte(src))
		for _, k := range append(tc.keep, "# 見出し 後", tc.fence) {
			if !strings.Contains(got, k) {
				t.Errorf("%s: %q を落としています:\n%s", tc.fence, k, got)
			}
		}
		for _, d := range tc.drop {
			if strings.Contains(got, d) {
				t.Errorf("%s: 注記 %q が残っています:\n%s", tc.fence, d, got)
			}
		}
	}
}
