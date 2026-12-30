package safego

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// 素の `go` 文が増えないことを固定するゲート（台帳 P4-19）。
//
// **文字列ではなく構文木で数えます。** `go func()` を `strings.Contains` で
// 探すと、注記に書いた `go func()` でも数え、逆に `go x.Run(ctx)` の形を
// 取りこぼします（srcscan の注意書きと同じ罠）。go/parser の `*ast.GoStmt` は
// 注記を含まないので、注記ではこの検査を満たせません。
//
// 対象は背景 goroutine を起動しうる本番コード全部:
//
//	cmd/api, cmd/detection, cmd/ingestion, cmd/updater, internal/
//
// （`_test.go` と、この package 自身は除く）

// rawGoAllowed は、素の `go` 文を**意図して**残しているファイルと本数。
//
// どれも「回復すると悪化する」箇所です。HTTP/gRPC の待ち受けを回復して
// 戻ると、**プロセスは生きているのに口が閉じた**状態になり、
// `restart: unless-stopped` も働きません。落ちてコンテナごと戻る方が正しい。
var rawGoAllowed = map[string]struct {
	n   int
	why string
}{
	"cmd/api/casigner.go":                      {1, "CA 署名口の ListenAndServe。回復して戻ると口だけが閉じる（crash-fast）"},
	"cmd/detection/main.go":                    {1, "/metrics・/readyz の待ち受け。回復すると死活監視が嘘をつく（crash-fast）"},
	"cmd/ingestion/main.go":                    {1, "/metrics・/readyz の待ち受け（crash-fast）"},
	"internal/graceful/serve_until_drained.go": {2, "本体の Serve と、WaitGroup を待って閉じるだけの 1 行。前者は crash-fast"},
	"internal/ingestion/handler.go":            {2, "gRPC の停止経路（ctx 終了→GracefulStop）。停止中の panic は落ちてよい"},
}

const scanRoot = "../.."

var scanDirs = []string{"cmd/api", "cmd/detection", "cmd/ingestion", "internal"}

func countRawGo(t *testing.T) (map[string]int, int) {
	t.Helper()
	got := map[string]int{}
	files := 0
	for _, d := range scanDirs {
		err := filepath.WalkDir(filepath.Join(scanRoot, d), func(p string, de os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if de.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(scanRoot, p)
			rel = filepath.ToSlash(rel)
			if strings.HasPrefix(rel, "internal/safego/") {
				return nil
			}
			n, err := rawGoStmts(p, nil)
			if err != nil {
				return fmt.Errorf("%s: %w", rel, err)
			}
			files++
			if n > 0 {
				got[rel] = n
			}
			return nil
		})
		if err != nil {
			t.Fatalf("走査できない（読めないことを「素の go 文なし」と混ぜない）: %v", err)
		}
	}
	return got, files
}

// rawGoStmts はファイルの `go` 文を数えます。src が nil ならファイルを読みます。
func rawGoStmts(path string, src any) (int, error) {
	f, err := parser.ParseFile(token.NewFileSet(), path, src, parser.SkipObjectResolution)
	if err != nil {
		return 0, err
	}
	n := 0
	ast.Inspect(f, func(x ast.Node) bool {
		if _, ok := x.(*ast.GoStmt); ok {
			n++
		}
		return true
	})
	return n, nil
}

func TestNoNewRawGoStatements(t *testing.T) {
	got, files := countRawGo(t)
	if files < 300 {
		t.Fatalf("走査したファイルが %d 本しかない。場所を見失っている", files)
	}
	var bad []string
	for f, n := range got {
		a, ok := rawGoAllowed[f]
		switch {
		case !ok:
			bad = append(bad, fmt.Sprintf("%s: 素の go 文が %d 本", f, n))
		case n > a.n:
			bad = append(bad, fmt.Sprintf("%s: 素の go 文が %d 本（許可は %d 本: %s）", f, n, a.n, a.why))
		}
	}
	for f, a := range rawGoAllowed {
		if got[f] < a.n {
			bad = append(bad, fmt.Sprintf("%s: 許可 %d 本に対し実物は %d 本。表を実物に合わせて下げること", f, a.n, got[f]))
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		t.Fatalf("背景 goroutine は safego.Go（一度きり）か safego.Loop（長寿命）で起動してください。\n"+
			"素の go 文の中で panic するとプロセスごと落ちます（台帳 P4-19）。\n"+
			"回復すると悪化する箇所（待ち受け等）だけ、理由付きで rawGoAllowed に載せます。\n  %s",
			strings.Join(bad, "\n  "))
	}
}

// ゲート自身の確認: 注記の `go func()` は数えず、`go x.Run(ctx)` の形は数える。
func TestRawGoCounterIgnoresCommentsAndSeesCallForm(t *testing.T) {
	src := `package p

// go func() { panic("注記") }()
func f(x interface{ Run() }) {
	/* go func() {}() */
	go x.Run()
	go func() {}()
}
`
	n, err := rawGoStmts("p.go", src)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("n=%d、2 を期待（注記 2 つは数えず、呼び出し形と関数リテラル形を数える）", n)
	}
}

// NATS のコールバックが safego.Callback で包まれていることを固定するゲート。
//
// nats.go はコールバックを**自分の goroutine で**呼ぶので、`go` 文を数える
// 上のゲートには出ません。見るのは 2 つの形:
//
//   - 引数 1 つで型が `*X.Msg` / `X.Msg` の関数リテラル（nats.Msg・
//     jetstream.Msg）。`safego.Callback(…)` の直接の引数でなければ落とす
//   - `Subscribe(subj, cb, …)` / `QueueSubscribe(subj, q, cb, …)` の cb が
//     `safego.Callback(…)` でない（メソッド値 `h.handle` を渡す形を拾う）
func TestNATSCallbacksAreRecovered(t *testing.T) {
	var bad []string
	files := 0
	for _, d := range scanDirs {
		err := filepath.WalkDir(filepath.Join(scanRoot, d), func(p string, de os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if de.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(scanRoot, p)
			rel = filepath.ToSlash(rel)
			found, err := unwrappedCallbacks(p, nil)
			if err != nil {
				return fmt.Errorf("%s: %w", rel, err)
			}
			files++
			for _, l := range found {
				bad = append(bad, fmt.Sprintf("%s:%d", rel, l))
			}
			return nil
		})
		if err != nil {
			t.Fatalf("走査できない: %v", err)
		}
	}
	if files < 300 {
		t.Fatalf("走査したファイルが %d 本しかない。場所を見失っている", files)
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		t.Fatalf("NATS のコールバックは safego.Callback で包んでください。"+
			"nats.go の goroutine で panic するとプロセスごと落ちます（台帳 P4-19）。\n  %s",
			strings.Join(bad, "\n  "))
	}
}

func isSafegoCallback(e ast.Expr) bool {
	c, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	var fun ast.Expr = c.Fun
	if ix, ok := fun.(*ast.IndexExpr); ok { // safego.Callback[T](…)
		fun = ix.X
	}
	sel, ok := fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	x, ok := sel.X.(*ast.Ident)
	return ok && x.Name == "safego" && sel.Sel.Name == "Callback"
}

func isMsgParam(lit *ast.FuncLit) bool {
	ps := lit.Type.Params.List
	if len(ps) != 1 || len(ps[0].Names) > 1 {
		return false
	}
	t := ps[0].Type
	if st, ok := t.(*ast.StarExpr); ok {
		t = st.X
	}
	sel, ok := t.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "Msg"
}

// unwrappedCallbacks は包まれていないコールバックの行番号を返します。
func unwrappedCallbacks(path string, src any) ([]int, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	wrapped := map[ast.Node]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok && isSafegoCallback(c) {
			for _, a := range c.Args {
				wrapped[a] = true
			}
		}
		return true
	})
	var lines []int
	ast.Inspect(f, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.FuncLit:
			if isMsgParam(v) && !wrapped[v] {
				lines = append(lines, fset.Position(v.Pos()).Line)
			}
		case *ast.CallExpr:
			sel, ok := v.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			idx := map[string]int{"Subscribe": 1, "QueueSubscribe": 2}[sel.Sel.Name]
			if idx == 0 || len(v.Args) <= idx {
				return true
			}
			cb := v.Args[idx]
			if _, lit := cb.(*ast.FuncLit); lit {
				return true // 上の FuncLit の検査が見る
			}
			switch cb.(type) {
			case *ast.Ident, *ast.SelectorExpr:
				lines = append(lines, fset.Position(cb.Pos()).Line)
			}
		}
		return true
	})
	return lines, nil
}

// ゲート自身の確認: 包んでいない 3 つの形を拾い、包んだものと注記は拾わない。
func TestCallbackGateSeesTheUnwrappedForms(t *testing.T) {
	src := `package p

// nc.Subscribe("x", func(m *nats.Msg) {})
func f(nc *nats.Conn, h handler, c jetstream.Consumer) {
	nc.Subscribe("a", func(m *nats.Msg) {})
	nc.Subscribe("b", h.handle)
	c.Consume(func(m jetstream.Msg) {})
	nc.Subscribe("c", safego.Callback("p.c", func(m *nats.Msg) {}))
	nc.QueueSubscribe("d", "q", safego.Callback("p.d", h.handle))
	c.Consume(safego.Callback("p.e", func(m jetstream.Msg) {}))
}
`
	got, err := unwrappedCallbacks("p.go", src)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got) != "[5 6 7]" {
		t.Fatalf("got=%v、[5 6 7] を期待", got)
	}
}
