package srcscan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// **今日実際に緑を作った 3 件を写す。** 作り話の入力では、同じ罠をまた通す。
func TestTheCasesThatActuallyWentGreen(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string // この文字列が「在る」と判定されてはいけない
	}{
		{
			// agentdist の実測。本物のマウントを消し、注記に文字列だけ残した。
			name: "compose のマウントを注記に退避した",
			src: "services:\n" +
				"  api:\n" +
				"    volumes:\n" +
				"      # 退避: - ${EDR_DOWNLOAD_DIR_HOST:-/srv/downloads}:/downloads\n",
			want: ":/downloads",
		},
		{
			// #1785 で自分が書いたゲート。注記が PGPASSWORD と書いていた。
			name: "注記が PGPASSWORD と書いている",
			src: "            # PGPASSWORD も渡すこと（理由は api の注記）。\n" +
				"            - name: DATABASE_URL\n",
			want: "PGPASSWORD",
		},
		{
			// Go の走査ゲート。呼び出しを消しても注記に名前が残る。
			name: "Go の注記に関数名が残っている",
			src: "func f() {\n" +
				"\t// CheckParsedHost を呼ぶのをやめた（別経路へ移した）\n" +
				"\treturn\n" +
				"}\n",
			want: "CheckParsedHost",
		},
	}
	for _, tc := range cases {
		if !strings.Contains(tc.src, tc.want) {
			t.Fatalf("%s: 前提が崩れている（素の全文に %q が無い）", tc.name, tc.want)
		}
		if strings.Contains(Code([]byte(tc.src)), tc.want) {
			t.Errorf("%s: 注記を落としきれていない。%q が残っています", tc.name, tc.want)
		}
	}
}

// **注記でない行は落とさないこと。** 落とすと、本物の呼び出しを見失って
// 偽の赤になる（それは「緑を作る」より気づきやすいが、信用を失う）。
func TestItKeepsRealCode(t *testing.T) {
	src := "url := \"http://example.com/a\"\n" +
		"x := a / b // 行末の注記\n" +
		"\n" +
		"  - name: PGPASSWORD\n"
	got := Code([]byte(src))
	for _, want := range []string{"http://example.com/a", "a / b", "name: PGPASSWORD"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q が落ちています:\n%s", want, got)
		}
	}
	// 行末の注記は落とさない（落とすには言語ごとの文字列リテラルの規則が要る）。
	if !strings.Contains(got, "行末の注記") {
		t.Error("行末の注記まで落としています。`\"http://x\"` の `//` を切る実装になります")
	}
}

// ブロック注記の終わりは残すこと。`*` で始まる行を丸ごと落とすと `*/` も消え、
// `/* … */` を自分で落とす後段がブロックから抜けられず、以降のコードを
// 全部捨てる（#2348 のレビュー指摘。fabricated_success の stripTSComments）。
func TestItKeepsTheBlockCommentTerminator(t *testing.T) {
	src := "/*\n" +
		" * 古い実装: setLocalRequests(fake)\n" +
		" */\n" +
		"setLocalRequests(fake)\n"
	got := Code([]byte(src))
	if strings.Contains(got, "古い実装") {
		t.Errorf("注記の中身が残っています:\n%s", got)
	}
	// 後段の素朴なブロック落とし（stripTSComments と同じ形）を通しても、
	// 本物のコードが残ること。
	var kept []string
	inBlock := false
	for _, l := range strings.Split(got, "\n") {
		tl := strings.TrimSpace(l)
		switch {
		case inBlock:
			if strings.Contains(tl, "*/") {
				inBlock = false
			}
			continue
		case strings.HasPrefix(tl, "/*"):
			inBlock = !strings.Contains(tl, "*/")
			continue
		}
		kept = append(kept, l)
	}
	if !strings.Contains(strings.Join(kept, "\n"), "setLocalRequests(fake)") {
		t.Errorf("ブロックの終わりが消え、後段が本物のコードまで捨てています:\n%s", got)
	}
	// 行番号つきでも同じ（終わりの行は元の行番号で残る）。
	lines := CodeLines([]byte(src))
	if len(lines) < 3 || lines[1].Text != "*/" || lines[1].No != 3 {
		t.Errorf("CodeLines がブロックの終わりを元の 3 行目として残していません: %+v", lines)
	}
}

// 行番号は元のまま返すこと（報告が 1 行ずれると、読む人が別の行を見る）。
func TestLineNumbersStayTheOriginalOnes(t *testing.T) {
	src := "a\n# 注記\nb\n"
	got := CodeLines([]byte(src))
	if len(got) != 3 {
		t.Fatalf("行数 = %d, want 3（空行は残す）: %+v", len(got), got)
	}
	if got[0].No != 1 || got[0].Text != "a" {
		t.Errorf("1 行目 = %+v", got[0])
	}
	if got[1].No != 3 || got[1].Text != "b" {
		t.Errorf("2 番目は元の 3 行目であるべき = %+v", got[1])
	}
}

// **読めないことを緑にしないこと。**
func TestAnUnreadableFileIsAnError(t *testing.T) {
	if _, err := ReadCode(filepath.Join(t.TempDir(), "居ない.yml")); err == nil {
		t.Error("読めないのにエラーを返しませんでした")
	}
	p := filepath.Join(t.TempDir(), "a.yml")
	if err := os.WriteFile(p, []byte("# 注記\nreal: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadCode(p)
	if err != nil {
		t.Fatalf("読めるのにエラー: %v", err)
	}
	if strings.Contains(got, "注記") || !strings.Contains(got, "real: 1") {
		t.Errorf("選別がおかしい: %q", got)
	}
}
