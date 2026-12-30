package tick_test

import (
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// **`tick.Register` した名前と、`trackRun` / `tick.Run` の名前が一致すること。**
//
// 名前が 2 か所に分かれるので、片方だけ直すと走査が空を掴みます。
// `edr_scheduler_registered` は `edr_scheduler_runs_total` と
// `unless on (…, scheduler)` で突き合わせるため、**ラベルが 1 文字違えば
// 「登録したのに回っていない」が永久に成立します** —— 健全な状態が
// warning として鳴り続ける形です。
//
// 実測 (2026-09-15): 登録は 13 本。回る側は 76 本。登録側が部分集合で
// あることは要件ですが、**その名前が回る側に無いのは誤りです。**

// registerScanRoot は server/ を指します。**既存の workerRoot (server/internal)
// では足りません** —— session_cleanup は cmd/api/main.go にあります。
const registerScanRoot = "../.."

// registeredFloor は登録の下限です。**上限ではありません。**
//
// 0 まで落ちても走査は「全部一致」と言えてしまうので、**空の集合を
// 検査して緑になる**のを防ぎます。増える方向は歓迎なので縛りません。
const registeredFloor = 13

type site struct{ file, name string }

func collect(t *testing.T) (reg, run []site, nonLiteral []string) {
	t.Helper()
	fset := token.NewFileSet()
	consts := map[string]string{}

	walk := func(fn func(path string, f *ast.File)) {
		err := filepath.Walk(registerScanRoot, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, readErr := os.ReadFile(filepath.Clean(path))
			if readErr != nil {
				return nil
			}
			f, parseErr := parser.ParseFile(fset, path, src, 0)
			if parseErr != nil {
				// **握りつぶしません。** ここで nil を返すと、その file は
				// 走査から消え、中に何が書いてあっても 0 件になります。
				return parseErr
			}
			fn(filepath.ToSlash(path), f)
			return nil
		})
		if err != nil {
			t.Fatalf("走査できません: %v", err)
		}
	}

	// 1 周目: const で定義された名前を集める（リテラル以外の唯一の形）
	walk(func(path string, f *ast.File) {
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, sp := range gd.Specs {
				vs, ok := sp.(*ast.ValueSpec)
				if !ok || len(vs.Names) != 1 || len(vs.Values) != 1 {
					continue
				}
				if lit, ok := vs.Values[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					consts[vs.Names[0].Name] = strings.Trim(lit.Value, `"`)
				}
			}
		}
	})

	// 2 周目: 呼び出しを集める
	walk(func(path string, f *ast.File) {
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			var fname string
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				fname = fn.Name
			case *ast.SelectorExpr:
				if pkg, ok := fn.X.(*ast.Ident); ok && pkg.Name == "tick" {
					fname = "tick." + fn.Sel.Name
				}
			}

			var argIdx int
			var isReg bool
			switch fname {
			case "register", "tick.Register":
				argIdx, isReg = 0, true
			case "trackRun", "tick.Run":
				argIdx, isReg = 1, false
			default:
				return true
			}
			if len(call.Args) <= argIdx {
				return true
			}

			name, ok := resolve(call.Args[argIdx], consts)
			if !ok {
				// **黙って見逃しません。** いま 0 件でも、増えた瞬間に
				// 走査が対象を取りこぼしたまま緑を返すのを防ぎます。
				nonLiteral = append(nonLiteral, path+": "+fname)
				return true
			}
			if isReg {
				if name == "" {
					return true // register/Register の実装そのもの（name の転送）
				}
				reg = append(reg, site{path, name})
			} else if name != "" {
				run = append(run, site{path, name})
			}
			return true
		})
	})
	return
}

// resolve は引数から worker 名を取り出します。リテラルか、文字列 const だけ。
func resolve(e ast.Expr, consts map[string]string) (string, bool) {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind == token.STRING {
			return strings.Trim(v.Value, `"`), true
		}
	case *ast.Ident:
		// trackRun / Register の実装そのもの（引数 name の転送）は対象外。
		if v.Name == "name" {
			return "", true
		}
		if s, ok := consts[v.Name]; ok {
			return s, true
		}
	}
	return "", false
}

func TestRegisteredNamesMatchTheRunningOnes(t *testing.T) {
	reg, run, nonLiteral := collect(t)

	for _, s := range nonLiteral {
		t.Errorf("%s の worker 名がリテラルでも const でもありません。"+
			"**走査がその 1 本を取りこぼしたまま緑を返します** —— "+
			"名前を const にするか、走査を拡張してください", s)
	}

	running := map[string]bool{}
	for _, s := range run {
		running[s.name] = true
	}
	registered := map[string]bool{}
	for _, s := range reg {
		registered[s.name] = true
		if !running[s.name] {
			t.Errorf("%s が %q を登録していますが、その名前で回るワーカーが"+
				"いません。**`unless on (…, scheduler)` が一致しないので、"+
				"健全でも EDRSchedulerRegisteredButNeverRan が鳴り続けます**",
				s.file, s.name)
		}
	}

	if n := len(registered); n < registeredFloor {
		names := make([]string, 0, n)
		for k := range registered {
			names = append(names, k)
		}
		sort.Strings(names)
		t.Errorf("登録しているワーカーが %d 本です（下限 %d）。"+
			"**減らすなら下限も下げてください** —— 空の集合を検査すると"+
			"「全部一致」で緑になります: %v", n, registeredFloor, names)
	}
}

// 下限そのものが効いていること（TestTheTrackedWorkerNameFloorNoticesAnEmptyWalk と同じ形）。
// 登録は常に何本かあるので、下限を 0 に落としても上の検査は緑のままです ——
// **走査が空振りした日に初めて、下限が無かったことが分かります。**
func TestTheRegisteredFloorNoticesAnEmptyWalk(t *testing.T) {
	if registeredFloor < 1 {
		t.Fatal("下限が 0 以下です。**登録を 1 本も見つけなくても、" +
			"名前の突き合わせは「全部一致」と言います**")
	}
}

// **登録は設定のゲートより後に置くこと。**
//
// 前に置くと「止めたのに登録済み」になり、この指標が区別しようとしている
// 2 つの状態（設定で止めた／結線が外れた）が、また 1 つに潰れます。
// ゲートを持つ関数だけを見ます。
func TestRegisterComesAfterTheConfigGate(t *testing.T) {
	fset := token.NewFileSet()
	err := filepath.Walk(registerScanRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() ||
			!strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, readErr := os.ReadFile(filepath.Clean(path))
		// **小文字の `register(` も見ます。** `internal/scheduler` は
		// `trackRun` と対になる薄い包みを使うので、`Register(` だけで
		// 絞ると **28 本のワーカーを抱える package が丸ごと対象外**に
		// なります（変異で実際に素通りしました）。
		body := srcscan.Code(src)
		if readErr != nil ||
			(!strings.Contains(body, "tick.Register(") && !strings.Contains(body, "	register(")) {
			return nil
		}
		f, parseErr := parser.ParseFile(fset, path, src, 0)
		if parseErr != nil {
			return parseErr // 握りつぶさない（理由は上と同じ）
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			regAt, gateAt := -1, -1
			for i, st := range fn.Body.List {
				if regAt < 0 && stmtCalls(st, "register", "tick.Register") {
					regAt = i
				}
				if gateAt < 0 && isEarlyReturnGate(st) {
					gateAt = i
				}
			}
			if regAt >= 0 && gateAt >= 0 && regAt < gateAt {
				t.Errorf("%s:%s が設定ゲートより前に登録しています。"+
					"**止めたワーカーが registered=1 になり、区別が消えます**",
					filepath.ToSlash(path), fn.Name.Name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査できません: %v", err)
	}
}

func stmtCalls(st ast.Stmt, names ...string) bool {
	found := false
	ast.Inspect(st, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		var got string
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			got = fn.Name
		case *ast.SelectorExpr:
			if pkg, ok := fn.X.(*ast.Ident); ok {
				got = pkg.Name + "." + fn.Sel.Name
			}
		}
		for _, want := range names {
			if got == want {
				found = true
			}
		}
		return true
	})
	return found
}

// isEarlyReturnGate — `if <cond> { … return }` の形か。
func isEarlyReturnGate(st ast.Stmt) bool {
	ifs, ok := st.(*ast.IfStmt)
	if !ok || ifs.Else != nil || len(ifs.Body.List) == 0 {
		return false
	}
	last := ifs.Body.List[len(ifs.Body.List)-1]
	ret, ok := last.(*ast.ReturnStmt)
	return ok && len(ret.Results) == 0
}

// ── 申告した周期が、実際に回している周期と同じであること ────────────────
//
// `Register(name, interval)` の interval は
// `EDRSchedulerRegisteredButNeverRan` の閾値そのものです。**ずれても、
// 誰も落ちません。** 型は合い、ビルドは通り、指標も 1 本出ます。出た値が
// 嘘なだけです。壊れ方は 2 方向あります:
//
//	申告 < 実際  → 周期の 2 倍を過ぎても回っていないので、健全なのに鳴る
//	              （0 を渡すと常にこれ。`0 * 2 < 稼働時間` は常に真）
//	申告 > 実際  → 本当に止まっていても、その分だけ黙る
//
// 前者は `for: 6h` 時代に実際に起きたことそのもの（実測 2026-09-24:
// 稼働 19.5h の 24h 周期ワーカー 2 本が warning）で、今回の修正が
// 直したはずのものです。**同じ形に戻れる経路を塞ぎます。**
//
// 同じ関数の中に `time.NewTicker(X)` があるなら、Register の interval は
// X と同じ式でなければなりません。式の文字列で比べるので、定数を 1 つ
// 作って両方に渡す書き方だけが通ります —— 同じ数字を 2 か所に書く形は、
// 片方だけが古くなる形なので、ここで落とします。
func TestRegisteredIntervalMatchesTheTicker(t *testing.T) {
	type probe struct{ file, worker, declared, ticker string }
	var mismatched, zeroed []probe
	var checked int

	fset := token.NewFileSet()
	walkGoFiles := func(fn func(path string, f *ast.File)) {
		err := filepath.Walk(registerScanRoot, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			src, readErr := os.ReadFile(filepath.Clean(path))
			if readErr != nil {
				return nil
			}
			f, parseErr := parser.ParseFile(fset, path, src, 0)
			if parseErr != nil {
				return parseErr
			}
			fn(filepath.ToSlash(path), f)
			return nil
		})
		if err != nil {
			t.Fatalf("走査できません: %v", err)
		}
	}

	walkGoFiles(func(path string, file *ast.File) {
		ast.Inspect(file, func(n ast.Node) bool {
			fn, ok := n.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				return true
			}
			// この関数の中の Register 呼び出しと NewTicker の引数を集めます。
			var regs []struct{ worker, interval string }
			var tickers []string
			ast.Inspect(fn.Body, func(m ast.Node) bool {
				call, ok := m.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch f := call.Fun.(type) {
				case *ast.Ident:
					if f.Name == "register" && len(call.Args) == 2 {
						w, ok := resolve(call.Args[0], nil)
						if ok && w != "" {
							regs = append(regs, struct{ worker, interval string }{w, exprText(fset, call.Args[1])})
						}
					}
				case *ast.SelectorExpr:
					pkg, _ := f.X.(*ast.Ident)
					if pkg == nil {
						return true
					}
					if pkg.Name == "tick" && f.Sel.Name == "Register" && len(call.Args) == 2 {
						w, ok := resolve(call.Args[0], nil)
						if ok && w != "" {
							regs = append(regs, struct{ worker, interval string }{w, exprText(fset, call.Args[1])})
						}
					}
					if pkg.Name == "time" && f.Sel.Name == "NewTicker" && len(call.Args) == 1 {
						tickers = append(tickers, exprText(fset, call.Args[0]))
					}
				}
				return true
			})
			for _, r := range regs {
				if r.interval == "0" {
					zeroed = append(zeroed, probe{path, r.worker, r.interval, ""})
					continue
				}
				if len(tickers) == 0 {
					// `time.After(time.Until(next))` で待つ形（日次ワーカー）。
					// 比べる相手がソースに無いので、ここでは判定しません。
					continue
				}
				checked++
				var hit bool
				for _, tk := range tickers {
					if tk == r.interval {
						hit = true
						break
					}
				}
				if !hit {
					if _, skip := multiCadenceWorkers[r.worker]; skip {
						continue
					}
					mismatched = append(mismatched, probe{path, r.worker, r.interval, strings.Join(tickers, " / ")})
				}
			}
			return true
		})
	})

	for _, p := range zeroed {
		t.Errorf("%s: %s が周期 0 で登録されています。"+
			"`edr_scheduler_interval_seconds` が 0 になると "+
			"`0 * 2 < 稼働時間` が常に真になり、**健全でも "+
			"EDRSchedulerRegisteredButNeverRan が鳴り続けます**", p.file, p.worker)
	}
	for _, p := range mismatched {
		t.Errorf("%s: %s は周期 %s と申告していますが、同じ関数の "+
			"time.NewTicker は %s です。**定数を 1 つ作って両方に渡してください** "+
			"—— 同じ数字を 2 か所に書くと、片方だけが古くなります",
			p.file, p.worker, p.declared, p.ticker)
	}

	// **0 件で緑になる形を許しません。** 走査が対象を 1 つも見つけて
	// いなければ、上のループはどちらも回らず、この検査は何も見ずに
	// 緑を返します（`registeredFloor` を置いてあるのと同じ理由です）。
	if checked < registeredIntervalFloor {
		t.Errorf("周期を突き合わせられた登録が %d 件しかありません（下限 %d）。"+
			"走査が対象を取りこぼすと、この検査は何も見ずに緑を返します",
			checked, registeredIntervalFloor)
	}
}

// multiCadenceWorkers は周期を 2 つ以上持つワーカーです。**理由を書いた
// ものだけがここに入ります。** 空の除外表は、除外の理由が消えた後も
// 残り続けるので置きません。
//
// 申告するのは「次に回るまでの最悪の待ち時間」です。短い方を申告すると、
// そちらが生きている限りアラートは早く鳴る側に倒れますが、長い方だけが
// 壊れている状態は runs_total が進み続けるのでどのみち見えません。
// **短く申告して得られるものが無く、誤検知の余地だけが増えます。**
var multiCadenceWorkers = map[string]string{
	"darkweb_scheduler": "日次ループ (24h) と ransomware.live の 6h ティッカーを" +
		"1 つの Run が回します。申告は最悪の待ち時間である 24h です。",
}

// registeredIntervalFloor は「Register と NewTicker が同じ関数にある」
// 登録の下限です。実測 (2026-09-24, origin/main + 本 PR): 8 件。
const registeredIntervalFloor = 8

// exprText は式をソースの文字列に戻します。式が同じ「形」かどうかを
// 見たいので、値ではなく書かれ方で比べます。
func exprText(fset *token.FileSet, e ast.Expr) string {
	var b strings.Builder
	if err := printer.Fprint(&b, fset, e); err != nil {
		return ""
	}
	return b.String()
}
