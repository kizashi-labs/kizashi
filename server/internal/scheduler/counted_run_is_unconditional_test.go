package scheduler

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// **回った回数を、時刻で条件づけて数えてはいけない。**
//
// `edr_scheduler_runs_total` は「ワーカーが回ったか」であって「仕事をしたか」
// ではない（heartbeat.go の trackRun のコメント参照）。時計の条件の内側で
// 数えると、回数が特定の時間帯に固まり、外から見た周期が実物とずれる。
//
// 実測 (2026-09-15, 検証EC2) — alert_digest_sender が踏んでいた形:
//
//	ticker := time.NewTicker(1 * time.Minute)   // 毎分起きる
//	if h == 23 { trackRun(...) }                // 23 時台だけ数える
//
// 害は 2 つ出ていた。
//
//  1. **ダイジェストが 1 日 60 通。** 23 時台の 60 分ぶん全部で送っていた。
//     alert_digest_runs は 09-06 から 09-14 まで 1 日も欠けずに daily 60 行、
//     weekly も日曜に 60 行。設計は 1 日 1 通。
//
//  2. **EDRSchedulerStalled が毎日誤爆する。** あのルールは
//     「起動してからの時間 ÷ 回った回数」を平均周期とみなす。60 回が 1 時間に
//     固まっていると平均 19.6 分と出て、閾値は約 59 分。バーストの間隔は
//     23 時間なので 0 時台から翌 23 時まで鳴り続ける。
//
// **送る条件は、数えられる関数の「中」に置くこと。** 外に置くと、回った
// ことと仕事をしたことが同じ数字になる。
//
// 時計以外の条件（設定が無効、対象が 0 件など）は対象外。それらは
// 「回った」の意味を変えないため。
func TestCountedRunIsNotGatedOnTheClock(t *testing.T) {
	// 時計を読む呼び出し。これらが if の条件に出てきたら、その中で
	// run を数えてはいけない。
	clockCalls := []string{"Hour", "Weekday", "Minute", "Day", "Month", "YearDay"}

	// 回数を数える呼び出し。
	counters := []string{"trackRun", "tick.Run"}

	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("走査に失敗しました: %v", err)
	}
	if len(files) < 20 {
		// 走査が届いていることの床。0 件を検査して緑を返すのがいちばん高くつく。
		t.Fatalf("走査したファイルが %d 件しかありません。対象が動いています", len(files))
	}

	fset := token.NewFileSet()
	checked, problems := 0, 0

	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("%s: 解析できません: %v", path, err)
		}
		checked++

		ast.Inspect(f, func(n ast.Node) bool {
			ifs, ok := n.(*ast.IfStmt)
			if !ok || ifs.Cond == nil {
				return true
			}
			if !mentionsAny(ifs.Cond, clockCalls) {
				return true
			}
			// この if は時計で分岐している。中で数えていないか。
			ast.Inspect(ifs.Body, func(m ast.Node) bool {
				call, ok := m.(*ast.CallExpr)
				if !ok {
					return true
				}
				name := exprName(call.Fun)
				for _, c := range counters {
					if name == c {
						problems++
						t.Errorf("%s:%d: 時計の条件 (%s) の内側で %s を呼んでいます。\n"+
							"  **回った回数が時間帯に固まり、平均周期が実物とずれます。**\n"+
							"  送る条件は、数えられる関数の中に移してください",
							path, fset.Position(call.Pos()).Line,
							exprText(ifs.Cond, clockCalls), c)
					}
				}
				return true
			})
			return true
		})
	}

	t.Logf("走査: %d file / 時計で分岐しながら数えているもの %d", checked, problems)
}

// mentionsAny は式のどこかで names のいずれかを呼んでいるかを答えます。
func mentionsAny(e ast.Expr, names []string) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			for _, nm := range names {
				if sel.Sel.Name == nm {
					found = true
				}
			}
		}
		return !found
	})
	return found
}

// exprText は、条件のうち時計に触れている部分の名前を返します（メッセージ用）。
func exprText(e ast.Expr, names []string) string {
	var hits []string
	ast.Inspect(e, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			for _, nm := range names {
				if sel.Sel.Name == nm {
					hits = append(hits, nm+"()")
				}
			}
		}
		return true
	})
	if len(hits) == 0 {
		return "時計"
	}
	return strings.Join(hits, " / ")
}

// exprName は呼び出し先の名前を "pkg.Fn" か "Fn" の形で返します。
func exprName(fun ast.Expr) string {
	switch v := fun.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		if x, ok := v.X.(*ast.Ident); ok {
			return x.Name + "." + v.Sel.Name
		}
		return v.Sel.Name
	}
	return ""
}
