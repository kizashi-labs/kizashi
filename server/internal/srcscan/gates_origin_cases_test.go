package srcscan

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// ラチェットの数え方そのものを、**出るべき形・出てはいけない形を食わせて**
// 確かめます（走査ゲートは「出ないこと」を証拠にできない）。
//
// 前の数え方（名前の正規表現）で測った 3 つの変異と、ヘルパを辿るようにした
// ことで要る 4 つ目を、ここで常に回します:
//
//	1. 既存ファイルへの 2 本目は増える（ファイル単位で数えない）
//	2. 直し方どおりの新規（srcscan を通す）は数えない
//	3. srcscan を通さない新規は数える
//	4. srcscan を通さない**ヘルパ**を作り、その戻り値で照合する形は数える
//
// 3 と 4 が数えられないと、上限の検査は増えたことに気づけない（赤にならない）。

func countIn(t *testing.T, srcs map[string]string) int {
	t.Helper()
	fset := token.NewFileSet()
	var files []*ast.File
	for name, src := range srcs {
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatalf("%s を parse できません: %v", name, err)
		}
		files = append(files, f)
	}
	a := newOriginAnalysis(fset, files)
	n := 0
	for _, f := range files {
		n += len(a.unsafeGates(fset, f))
	}
	return n
}

const caseHeader = `package p

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

var _ = httptest.NewRecorder
var _ = srcscan.Code
`

const oneRawGate = `
func TestOne(t *testing.T) {
	b, err := os.ReadFile("x.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "Call(") {
		t.Error("無い")
	}
}
`

func TestOriginCountsTheFourMutations(t *testing.T) {
	cases := []struct {
		name string
		srcs map[string]string
		want int
	}{
		{"基準: 生のゲート 1 本", map[string]string{"a_test.go": caseHeader + oneRawGate}, 1},
		{
			"1. 既存ファイルへの 2 本目は増える",
			map[string]string{"a_test.go": caseHeader + oneRawGate + `
func TestTwo(t *testing.T) {
	raw, _ := os.ReadFile("y.go")
	text := string(raw)
	if !strings.Contains(text, "Other(") {
		t.Error("無い")
	}
}
`},
			2,
		},
		{
			"2. 直し方どおりの新規は数えない",
			map[string]string{"a_test.go": caseHeader + `
func TestFixed(t *testing.T) {
	src, err := srcscan.ReadCode("x.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(src, "Call(") {
		t.Error("無い")
	}
	b, _ := os.ReadFile("y.go")
	fn := srcscan.Code(b[10:])
	if !strings.Contains(fn, "Other(") {
		t.Error("無い")
	}
}
`},
			0,
		},
		{
			"3. srcscan を通さない新規は数える",
			map[string]string{"a_test.go": caseHeader + oneRawGate},
			1,
		},
		{
			// ヘルパが別のファイルにあっても辿ること
			"4. srcscan を通さないヘルパの戻り値で照合すると数える",
			map[string]string{
				"helper_test.go": caseHeader + `
func readAll(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	sb.Write(b)
	return sb.String()
}
`,
				"use_test.go": caseHeader + `
func TestUse(t *testing.T) {
	src := readAll(t, "x.go")
	if !strings.Contains(src, "Call(") {
		t.Error("無い")
	}
}
`,
			},
			1,
		},
		{
			"4 の裏: srcscan を通すヘルパの戻り値は数えない",
			map[string]string{
				"helper_test.go": caseHeader + `
func readAll(t *testing.T, p string) string {
	t.Helper()
	code, err := srcscan.ReadCode(p)
	if err != nil {
		t.Fatal(err)
	}
	return code
}
`,
				"use_test.go": caseHeader + `
func TestUse(t *testing.T) {
	src := readAll(t, "x.go")
	if !strings.Contains(src, "Call(") {
		t.Error("無い")
	}
}
`,
			},
			0,
		},
		{
			"生を受けた引数で照合するヘルパは数える",
			map[string]string{"a_test.go": caseHeader + `
func missing(body, want string) bool {
	if !strings.Contains(body, want) {
		return true
	}
	return false
}

func TestMissing(t *testing.T) {
	b, _ := os.ReadFile("x.go")
	if missing(string(b), "Call(") {
		t.Error("無い")
	}
}
`},
			1,
		},
		{
			"ソースを読んでいないもの（HTTP 応答・一時ファイル）は数えない",
			map[string]string{"a_test.go": caseHeader + `
func TestNotSource(t *testing.T) {
	w := httptest.NewRecorder()
	body := w.Body.String()
	if !strings.Contains(body, "ok") {
		t.Error("無い")
	}
	dir := t.TempDir()
	got, _ := os.ReadFile(dir + "/.env")
	if !strings.Contains(string(got), "# KEEP=comment") {
		t.Error("無い")
	}
}
`},
			0,
		},
		{
			// #2340 のレビュー指摘。入れ物の中へ書いた生は、読み出した先でも生のまま。
			"生を map・スライス・構造体の項目へ入れて読み出した照合は数える（3 件）",
			map[string]string{"a_test.go": caseHeader + `
type holder struct{ body string }

func TestContainers(t *testing.T) {
	b, _ := os.ReadFile("x.go")
	texts := map[string]string{}
	texts["x"] = string(b)
	body := texts["x"]
	if !strings.Contains(body, "Call(") {
		t.Error("無い")
	}
	list := make([]string, 1)
	list[0] = string(b)
	if !strings.Contains(list[0], "Call(") {
		t.Error("無い")
	}
	var h holder
	h.body = string(b)
	if !strings.Contains(h.body, "Call(") {
		t.Error("無い")
	}
}
`},
			3,
		},
		{
			// #2340 のレビュー指摘。名前つきの戻り値を裸の return で返すヘルパ
			"名前つきの戻り値を裸の return で返す生のヘルパは数える",
			map[string]string{
				"a_test.go": caseHeader + `
func readSource() (body string) {
	b, _ := os.ReadFile("x.go")
	body = string(b)
	return
}
`,
				"b_test.go": caseHeader + `
func TestNamed(t *testing.T) {
	body := readSource()
	if !strings.Contains(body, "Call(") {
		t.Error("無い")
	}
}
`},
			1,
		},
		{
			// #2340 のレビュー指摘。読み込みをパッケージ変数に置いた形
			"パッケージ変数で読んだ生の照合は数える",
			map[string]string{"a_test.go": caseHeader + `
var pkgSrc, _ = os.ReadFile("x.go")

func TestPkgVar(t *testing.T) {
	body := string(pkgSrc)
	if !strings.Contains(body, "Call(") {
		t.Error("無い")
	}
}
`},
			1,
		},
		{
			// #2340 のレビュー指摘。変数に束ねた関数リテラルで読む形
			"関数リテラルのヘルパが返す生の照合は数える（srcscan を通す方は数えない）",
			map[string]string{"a_test.go": caseHeader + `
func TestClosure(t *testing.T) {
	read := func() string {
		b, _ := os.ReadFile("x.go")
		return string(b)
	}
	body := read()
	if !strings.Contains(body, "Call(") {
		t.Error("無い")
	}
	clean := func() string {
		code, _ := srcscan.ReadCode("x.go")
		return code
	}
	if !strings.Contains(clean(), "Call(") {
		t.Error("無い")
	}
}
`},
			1,
		},
		{
			// #2340 のレビュー指摘。生が 2 番目の戻り値にあり、`return read()` で中継する形
			"生が後ろの戻り値にあるヘルパを中継しても数える",
			map[string]string{"a_test.go": caseHeader + `
func reader() (int, string) {
	b, _ := os.ReadFile("x.go")
	return 0, string(b)
}

func relay() (int, string) {
	return reader()
}

func TestRelay(t *testing.T) {
	_, body := relay()
	if !strings.Contains(body, "Call(") {
		t.Error("無い")
	}
}
`},
			1,
		},
		{
			// #2340 のレビュー指摘（0a49c66e0 で入れた退行）。外側の引数を捕まえた照合
			"束ねたリテラルが外側のヘルパの引数を捕まえて照合しても数える",
			map[string]string{"a_test.go": caseHeader + `
func check(body string) {
	checkIt := func() {
		if !strings.Contains(body, "Call(") {
			panic("missing")
		}
	}
	checkIt()
}

func TestCaptured(t *testing.T) {
	b, _ := os.ReadFile("x.go")
	check(string(b))
}
`},
			1,
		},
		{
			// #2340 のレビュー指摘（c609ca0d3 で入れた数え過ぎ）。リテラル自身の引数と
			// 捕まえた外側の引数を取り違えない
			"リテラルの引数に srcscan を通した値を渡す照合は数えない",
			map[string]string{"a_test.go": caseHeader + `
func check(body string) {
	checkIt := func(clean string) {
		if !strings.Contains(clean, "Call(") {
			panic("missing")
		}
	}
	checkIt(srcscan.Code([]byte(body)))
}

func TestSanitized(t *testing.T) {
	b, _ := os.ReadFile("x.go")
	check(string(b))
}
`},
			0,
		},
		{
			"入れ物へ入れても srcscan を通したものは数えない",
			map[string]string{"a_test.go": caseHeader + `
func TestContainersClean(t *testing.T) {
	code, _ := srcscan.ReadCode("x.go")
	texts := map[string]string{}
	texts["x"] = code
	if !strings.Contains(texts["x"], "Call(") {
		t.Error("無い")
	}
}
`},
			0,
		},
	}
	for _, tc := range cases {
		if got := countIn(t, tc.srcs); got != tc.want {
			t.Errorf("%s: %d 件と数えました（期待 %d）", tc.name, got, tc.want)
		}
	}
}
