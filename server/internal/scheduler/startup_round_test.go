package scheduler

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 判定の下限。検証EC2 の再配備間隔は実測で平均 14.4 時間（30 日で 50 回）
// なので、これより長い周期は「次の tick に届く前に入れ替わる」側に入ります。
const startupRoundMinInterval = 12 * time.Hour

// registeredWorker は走査で見つけた「登録しているワーカー」1 件です。
type registeredWorker struct {
	name       string
	file       string
	intervalOK bool
	interval   time.Duration
	startup    bool
	wallClock  bool
}

// **周期が長いワーカーは、起動直後に 1 回まわすか、壁時計で待つこと。**
//
// time.NewTicker(24h) だけのループは、最初の tick が起動から 24 時間後です。
// 配備のほうが頻繁な環境では、そこへ届く前にプロセスが入れ替わり、
// **その仕事は一度も走りません。** しかもログは「起動しました」と言い続け、
// goroutine は生きているので、外から見た姿は健全なワーカーと同じです。
//
// 実測 (2026-10-13, 検証EC2):
//
//	api の再起動      30 日で 50 回（平均 14.4 時間ごと）
//	api_key_rotator   周期 24 時間・起動時の実行なし
//	                  → 回っていたのは稼働が 24 時間を越えた時期だけ
//
// この形は既に 3 回踏んでいます —— backup_scheduler（起動時に DB へ前回の
// 成功を聞く）、curate_scheduler（#1174、起動 2 分後に 1 回）、そして
// api_key_rotator。4 回目を防ぐためにここで留めます。
//
// 壁時計待ち（毎日 02:00 など）は対象外です。再起動してもタイマーが
// 振り出しに戻らず、次の定時に戻るためです。
//
// ★**EDRSchedulerRegisteredButNeverRan では代わりになりません。** あの警報は
// 「稼働がそのワーカーの周期の 2 倍を越えた」で鳴るので、周期より短い間隔で
// 再配備される環境では**原理的に鳴りません**（ルール自身の description に
// そう書いてあります）。外から観測できない欠陥なので、ソース側で留めます。
func TestLongIntervalWorkersRunOnceAtStartup(t *testing.T) {
	// 周期を静的に読めず（設定や構造体フィールドから来る）、かつ起動時の
	// 実行も壁時計待ちも無いワーカーの台帳。**新しいワーカーが増えると、
	// この検査は「台帳に無い」で落ちます** —— #1195 で踏んだ「変数で渡される
	// 7 日周期を見落とした」の再発経路です。
	//
	// 周期は検証EC2 の edr_scheduler_interval_seconds の実測値（2026-10-13）。
	ledger := map[string]string{
		"ai_triage_scheduler":          "EDR_AI_TRIAGE_INTERVAL（既定 5 分）。下限より短い",
		"agent_rollout_promoter":       "実測 600 秒。初回 tick は再配備より先に来る",
		"agent_version_claim_observer": "実測 300 秒。同上",
		"alert_notify_summary":         "実測 300 秒。同上",
		"compliance_scorer":            "実測 21,600 秒（6 時間）。下限より短い",
		"session_cleanup":              "実測 21,600 秒（6 時間）。下限より短い",
		"ueba_retraining":              "実測 3,600 秒。同上",
		"elasticsearch_shipper":        "出荷のフラッシュ間隔（分単位）。ES 未設定なら登録されない",
		"wazuh_sync_agents":            "WAZUH_MANAGER_URL 未設定なら登録されない。間隔は分単位",
		"wazuh_sync_vulns":             "同上",
	}

	found := scanRegisteredWorkers(t)

	// 走査そのものが空回りしていないこと。**0 件で緑になるのが一番危ない。**
	if len(found) < 7 {
		t.Fatalf("register の呼び出しが %d 件しか見つかりません。走査範囲が壊れています", len(found))
	}
	for _, want := range []string{"session_cleanup", "endpoint_health", "rules_input_observer"} {
		if !hasWorker(found, want) {
			t.Fatalf("既知のワーカー %q が見つかりません。走査範囲が壊れています", want)
		}
	}

	for _, w := range found {
		if w.startup || w.wallClock {
			continue
		}
		if !w.intervalOK {
			if _, ok := ledger[w.name]; !ok {
				t.Errorf("%s (%s): 周期を静的に読めず、起動時の実行も壁時計待ちもありません。"+
					"周期が再配備の間隔より長いなら一度も走りません。"+
					"起動時に 1 回まわすか、短い周期であることを台帳に書いてください",
					w.name, w.file)
			}
			continue
		}
		if w.interval >= startupRoundMinInterval {
			t.Errorf("%s (%s): 周期 %v で、起動直後に 1 回まわしていません。"+
				"最初の tick は起動から %v 後なので、それより短い間隔で再配備される環境では"+
				"一度も走りません", w.name, w.file, w.interval, w.interval)
		}
	}
}

func scanRegisteredWorkers(t *testing.T) []registeredWorker {
	t.Helper()
	var out []registeredWorker
	fset := token.NewFileSet()
	err := filepath.WalkDir(filepath.Join("..", ".."), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "vendor", "node_modules", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			// **握りつぶしてはいけない。** 解析できないファイルは走査から
			// 消え、中に何が書いてあっても 0 件になります
			// （internal/tick の TestNoScanSwallowsAParseFailure が見ています）。
			return fmt.Errorf("%s を解析できません: %w", path, perr)
		}
		consts := constDurations(f)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			name, arg, ok := registerCall(fn)
			if !ok {
				continue
			}
			d, resolved := durationOf(arg, consts)
			out = append(out, registeredWorker{
				name:       name,
				file:       filepath.ToSlash(path),
				intervalOK: resolved,
				interval:   d,
				startup:    hasStartupRun(fn),
				wallClock:  hasWallClockWait(fn),
			})
		}
		return nil
	})
	if err != nil {
		t.Fatalf("走査に失敗しました: %v", err)
	}
	return out
}

func hasWorker(ws []registeredWorker, name string) bool {
	for _, w := range ws {
		if w.name == name {
			return true
		}
	}
	return false
}

// registerCall は fn の中の register("名前", 周期) / tick.Register(...) を探します。
func registerCall(fn *ast.FuncDecl) (string, ast.Expr, bool) {
	var (
		name     string
		interval ast.Expr
		found    bool
	)
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 2 {
			return true
		}
		switch f := call.Fun.(type) {
		case *ast.Ident:
			if f.Name != "register" {
				return true
			}
		case *ast.SelectorExpr:
			pkg, ok := f.X.(*ast.Ident)
			if !ok || pkg.Name != "tick" || f.Sel.Name != "Register" {
				return true
			}
		default:
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		s, err := strconv.Unquote(lit.Value)
		if err != nil {
			return true
		}
		name, interval, found = s, call.Args[1], true
		return false
	})
	return name, interval, found
}

// constDurations はファイル内の `const x = 24 * time.Hour` 形を集めます。
func constDurations(f *ast.File) map[string]time.Duration {
	out := map[string]time.Duration{}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok || len(vs.Names) != 1 || len(vs.Values) != 1 {
				continue
			}
			if d, resolved := durationOf(vs.Values[0], nil); resolved {
				out[vs.Names[0].Name] = d
			}
		}
	}
	return out
}

// durationOf は `24 * time.Hour` / `time.Hour * 24` / 既知の定数名を読みます。
// 読めなければ false（設定や構造体フィールドから来る周期）。
func durationOf(e ast.Expr, consts map[string]time.Duration) (time.Duration, bool) {
	switch x := e.(type) {
	case *ast.Ident:
		if consts == nil {
			return 0, false
		}
		d, ok := consts[x.Name]
		return d, ok
	case *ast.ParenExpr:
		return durationOf(x.X, consts)
	case *ast.SelectorExpr:
		return timeUnit(x)
	case *ast.BinaryExpr:
		if x.Op != token.MUL {
			return 0, false
		}
		if n, ok := intLit(x.X); ok {
			if u, ok := durationOf(x.Y, consts); ok {
				return time.Duration(n) * u, true
			}
		}
		if n, ok := intLit(x.Y); ok {
			if u, ok := durationOf(x.X, consts); ok {
				return time.Duration(n) * u, true
			}
		}
	}
	return 0, false
}

func timeUnit(s *ast.SelectorExpr) (time.Duration, bool) {
	pkg, ok := s.X.(*ast.Ident)
	if !ok || pkg.Name != "time" {
		return 0, false
	}
	switch s.Sel.Name {
	case "Hour":
		return time.Hour, true
	case "Minute":
		return time.Minute, true
	case "Second":
		return time.Second, true
	}
	return 0, false
}

func intLit(e ast.Expr) (int64, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return 0, false
	}
	n, err := strconv.ParseInt(lit.Value, 10, 64)
	return n, err == nil
}

// hasStartupRun は、**ループの外**で trackRun / tick.Run を呼んでいるかを見ます。
// ループの中の呼び出しは数えません —— それが「最初の tick を待つ」当の場所で、
// 数えると検査が常に緑になります。
func hasStartupRun(fn *ast.FuncDecl) bool {
	for _, stmt := range fn.Body.List {
		switch stmt.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			continue // ループ本体は「起動時」ではない
		}
		found := false
		ast.Inspect(stmt, func(n ast.Node) bool {
			if found {
				return false
			}
			// ループの中に入ったら、そこは数えない。
			//
			// **if の中も数えません。** 条件付きの起動時実行は、条件が
			// 外れた回に `edr_scheduler_runs_total` の系列を生やしません。
			// `backup_scheduler` がこれで、「バックアップが新しいときだけ
			// EDRSchedulerRegisteredButNeverRan が鳴る」状態でした
			// （実測 2026-10-13: 30 日で 104 時間 firing）。
			// 条件は trackRun に渡す関数の**中**に置くこと。設定で止める
			// ワーカーは、darkweb_scheduler のように頭で return すること。
			switch n.(type) {
			case *ast.ForStmt, *ast.RangeStmt, *ast.IfStmt:
				return false
			}
			if call, ok := n.(*ast.CallExpr); ok && isTickRunCall(call) {
				found = true
				return false
			}
			return true
		})
		if found {
			return true
		}
	}
	return false
}

func isTickRunCall(call *ast.CallExpr) bool {
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name == "trackRun"
	case *ast.SelectorExpr:
		pkg, ok := f.X.(*ast.Ident)
		return ok && pkg.Name == "tick" && f.Sel.Name == "Run"
	}
	return false
}

// hasWallClockWait は壁時計の目標時刻を組んでいるかを見ます（毎日 02:00 など）。
// 再起動してもタイマーが振り出しに戻らないので、起動時の 1 回は要りません。
func hasWallClockWait(fn *ast.FuncDecl) bool {
	found := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if found {
			return false
		}
		switch x := n.(type) {
		case *ast.SelectorExpr:
			pkg, ok := x.X.(*ast.Ident)
			if ok && pkg.Name == "time" && (x.Sel.Name == "Until" || x.Sel.Name == "Date") {
				found = true
				return false
			}
			// 業務の時間帯で次の定時を返すヘルパ。
			if ok && pkg.Name == "businesstz" && x.Sel.Name == "NextDaily" {
				found = true
				return false
			}
		case *ast.Ident:
			// nextRunTime() のようなヘルパ経由も壁時計として扱います。
			if strings.HasPrefix(x.Name, "nextRun") {
				found = true
				return false
			}
		}
		return true
	})
	return found
}
