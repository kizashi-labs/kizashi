package detection

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestEveryStoredAlertCarriesASource は、検知器がアラートを組み立てるときに
// 出自（alerts.source）を必ず入れることを要求する。
//
// 2026-09-03 の実測（検証環境）: alerts 797,729 行のうち **796,869 行（99.9%）が
// 'custom'**。これは列の既定値で、保存側が一度も出自を書いていなかったからである。
// 結果として「Sigma ビルトインと DB Sigma と IOC と状態付き検知器のどれが
// 鳴らしたのか」を DB から数えられず、経路ごとの死活はアラート題名の接頭辞
// （`[Sigma]` / `[BEHAVIORAL]` / `[MEMORY]`）から推測するしかなかった。
// 接頭辞は表示のための文字列で、変えても何も落ちない——出自の判定に
// 使ってよいものではない。
//
// ★指標の側だけは正しかった。ルール一致経路は `sourceLabel(match.RuleType)` を
// metrics に入れていたので、Prometheus では経路別に数えられていた。**同じ値を
// 行に入れていなかっただけ**である。指標と行で語彙が分かれている状態は、
// 「指標では見えるのに DB では追えない」という形で現れる。
//
// 判定の作りについて: 出自を持つべき箇所を列挙して固定しない。**StoredAlert を
// 組み立てている場所を構文木から見つけて、その全部に出自を要求する**。
// 列挙を固定すると、検知器が増えたときに更新漏れで検査がすり抜ける——それは
// この検査が防ごうとしている欠陥と同じ形になる。
func TestEveryStoredAlertCarriesASource(t *testing.T) {
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("internal/detection の .go が見つかりません: %v", err)
	}

	var checked int
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("読み込みに失敗: %s: %v", path, err)
		}
		f, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			t.Fatalf("解析に失敗: %s: %v", path, err)
		}

		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}

			// この関数の中で StoredAlert を組み立てているか。
			var builds []token.Pos
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				lit, ok := n.(*ast.CompositeLit)
				if !ok {
					return true
				}
				if !isStoredAlertType(lit.Type) {
					return true
				}
				builds = append(builds, lit.Pos())
				return true
			})
			if len(builds) == 0 {
				continue
			}
			checked += len(builds)

			// 出自が入っているか。組み立てのその場（`Source:`）でも、
			// 保存の直前の代入（`x.Source = …`）でもよい——検知器によって
			// 出自が決まるタイミングが違うため。
			// Pos() は FileSet 全体を通した位置なので、ファイル内のオフセットに
			// 直してから切ること。そのまま添字にすると、複数ファイルを読んだ
			// あとで範囲外になる（最初の実装はここで panic した）。
			start := fset.Position(fn.Body.Pos()).Offset
			end := fset.Position(fn.Body.End()).Offset
			body := string(src[start:end])
			if strings.Contains(body, "Source:") || strings.Contains(body, ".Source =") {
				continue
			}

			t.Errorf("%s: %s が StoredAlert を組み立てていますが、出自（Source）を"+
				"入れていません。空のまま保存すると alerts.source は列の既定 'custom' に"+
				"なり、**どの検知経路が鳴らしたのか DB から数えられなくなります**。"+
				"ルール一致経路なら sourceLabel(match.RuleType)、"+
				"ルールを持たない検知器なら alert_source.go の定数を使ってください",
				filepath.Base(fset.Position(builds[0]).Filename), fn.Name.Name)
		}
	}

	if checked == 0 {
		t.Fatal("StoredAlert を組み立てている箇所が1つも見つかりませんでした。" +
			"型名が変わったなら、この検査も一緒に見直すこと（見つからないことを" +
			"「合格」として扱うと、検査が黙って無意味になります）")
	}
	t.Logf("StoredAlert の組み立て %d 箇所を検査しました", checked)
}

// isStoredAlertType は `StoredAlert` / `&StoredAlert` / `detection.StoredAlert`
// のいずれかを指しているかを見る。
func isStoredAlertType(e ast.Expr) bool {
	switch t := e.(type) {
	case *ast.Ident:
		return t.Name == "StoredAlert"
	case *ast.SelectorExpr:
		return t.Sel.Name == "StoredAlert"
	}
	return false
}
