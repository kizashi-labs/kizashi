package detection

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// 台帳 P4-28: alerts.rule_key を空で書く書き手を通さない。
//
// alerts.rule_id は rules(id) への外部キーなので、builtin Sigma と Go の検知器は
// 入れられない。実測 (2026-12-06、検証 EC2、30 日) で 10,275 件のうち 4,243 件
// （41.3%）が rule_id 空で、**どの規則・検知器が鳴らしたのかを題名から推すしか
// なかった。** migration 578 で rule_key を足し、全書き手が埋めるようにした。
//
// このゲートは**構文木で**測る（注記に同じ文字列があっても満たされない。
// 台帳 P4-22／P4-35 の前例）。見るのは 2 つ:
//
//  1. 生 SQL: `INSERT INTO alerts (` を含む文字列リテラルは、同じリテラルの中で
//     rule_key 列を書くこと
//  2. 構造体: アラートになる値（RuleMatch・detection.StoredAlert・
//     store.StoredAlert・insertAlert に渡す insertAlertParams）の複合リテラルは、
//     RuleKey か RuleID を空文字以外で埋めること（RuleID があれば rule:<id> を導く）
//
// 新しい検知器を足して RuleKey を書き忘れると、ここが場所を名指しして落ちる。

var insertIntoAlerts = regexp.MustCompile(`(?i)insert\s+into\s+alerts\s*\(`)

const (
	importRules = "github.com/edr-platform/server/internal/detection/rules"
	importStore = "github.com/edr-platform/server/internal/store"
	importDet   = "github.com/edr-platform/server/internal/detection"
)

type ruleKeyGateResult struct {
	inserts  int
	literals int
	bad      []string
}

func TestEveryAlertWriterFillsRuleKey(t *testing.T) {
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("server/ の根が見つからない: %v", err)
	}
	res := scanRuleKeyWriters(t, root)

	t.Logf("INSERT INTO alerts: %d 文 / アラートになる複合リテラル: %d 個", res.inserts, res.literals)
	// 0 件は緑ではない（走査範囲が壊れている）。2026-12-06 時点で 32 文・60 個超。
	if res.inserts < 18 {
		t.Fatalf("INSERT INTO alerts を %d 文しか見つけていない（下限 18）。走査が壊れている", res.inserts)
	}
	if res.literals < 28 {
		t.Fatalf("アラートになる複合リテラルを %d 個しか見つけていない（下限 28）。走査が壊れている", res.literals)
	}
	if len(res.bad) > 0 {
		sort.Strings(res.bad)
		t.Errorf("alerts.rule_key を空で書く書き手があります（台帳 P4-28）。\n"+
			"Go の検知器なら RuleKey: detectorKey(\"<変えない名前>\")、"+
			"生 SQL なら列に rule_key と 'detector:<名前>' を足してください。\n  %s",
			strings.Join(res.bad, "\n  "))
	}
}

func scanRuleKeyWriters(t *testing.T, root string) ruleKeyGateResult {
	t.Helper()
	var res ruleKeyGateResult
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".claude", "node_modules", "vendor", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			t.Errorf("構文解析できない: %s: %v", path, perr)
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		checkRuleKeyFile(fset, filepath.ToSlash(rel), f, &res)
		return nil
	})
	if err != nil {
		t.Fatalf("走査できない: %v", err)
	}
	return res
}

func checkRuleKeyFile(fset *token.FileSet, rel string, f *ast.File, res *ruleKeyGateResult) {
	pkg := f.Name.Name
	alias := map[string]string{} // 取り込みの別名 → パス
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		name := p[strings.LastIndex(p, "/")+1:]
		if im.Name != nil {
			name = im.Name.Name
		}
		alias[name] = p
	}
	inRules := strings.HasPrefix(rel, "internal/detection/rules/")
	inDet := pkg == "detection" && strings.HasPrefix(rel, "internal/detection/") && !inRules

	// 型の式がアラートになる型か。store.StoredAlert は store の外で組むものだけを見る
	// （store の中では暗号化の入れ物などにも使う。保存の入口 SaveAlert は rule_id から
	// rule:<id> を導き、生 SQL の側は上の INSERT の検査が見る）。
	// insertAlertParams は insertAlert の引数だけを見る
	// （通知の判定 notify_replay.go のように、保存しない使い方があるため）。
	target := func(e ast.Expr) string {
		if s, ok := e.(*ast.StarExpr); ok {
			e = s.X
		}
		switch x := e.(type) {
		case *ast.Ident:
			switch {
			case inRules && x.Name == "RuleMatch":
				return "RuleMatch"
			case inDet && x.Name == "StoredAlert":
				return "detection.StoredAlert"
			}
		case *ast.SelectorExpr:
			id, ok := x.X.(*ast.Ident)
			if !ok {
				return ""
			}
			switch {
			case alias[id.Name] == importRules && x.Sel.Name == "RuleMatch":
				return "RuleMatch"
			case alias[id.Name] == importDet && x.Sel.Name == "StoredAlert":
				return "detection.StoredAlert"
			case alias[id.Name] == importStore && x.Sel.Name == "StoredAlert":
				return "store.StoredAlert"
			}
		}
		return ""
	}

	check := func(kind string, lit *ast.CompositeLit) {
		res.literals++
		if ok, why := fillsRuleKey(lit); !ok {
			res.bad = append(res.bad, rel+":"+strconv.Itoa(fset.Position(lit.Pos()).Line)+" "+kind+" — "+why)
		}
	}

	ast.Inspect(f, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind != token.STRING || !insertIntoAlerts.MatchString(x.Value) {
				return true
			}
			res.inserts++
			if !strings.Contains(x.Value, "rule_key") {
				res.bad = append(res.bad, rel+":"+strconv.Itoa(fset.Position(x.Pos()).Line)+
					" INSERT INTO alerts — rule_key 列を書いていない")
			}
		case *ast.CompositeLit:
			if x.Type == nil {
				return true
			}
			if k := target(x.Type); k != "" {
				check(k, x)
				return true
			}
			// []*RuleMatch{{…}} の型を省いた要素
			if at, ok := x.Type.(*ast.ArrayType); ok {
				if k := target(at.Elt); k != "" {
					for _, el := range x.Elts {
						if cl, ok := el.(*ast.CompositeLit); ok && cl.Type == nil {
							check(k, cl)
						}
					}
				}
			}
		case *ast.CallExpr:
			sel, ok := x.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "insertAlert" || !inDet {
				return true
			}
			for _, a := range x.Args {
				if cl, ok := a.(*ast.CompositeLit); ok {
					if id, ok := cl.Type.(*ast.Ident); ok && id.Name == "insertAlertParams" {
						check("insertAlertParams", cl)
					}
				}
			}
		}
		return true
	})
}

// fillsRuleKey は RuleKey か RuleID を空文字以外で埋めているか。文字列リテラルの
// RuleKey は形（rule:/builtin:/detector:/custom:）まで見る。
func fillsRuleKey(lit *ast.CompositeLit) (bool, string) {
	var key, id ast.Expr
	for _, el := range lit.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		k, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		switch k.Name {
		case "RuleKey":
			key = kv.Value
		case "RuleID":
			id = kv.Value
		}
	}
	if key != nil {
		if s, ok := stringLit(key); ok {
			if s == "" {
				return false, `RuleKey: "" は空と同じ`
			}
			if !hasRuleKeyPrefix(s) {
				return false, "RuleKey の形が違う（rule:/builtin:/detector:/custom: で始める）: " + s
			}
		}
		if c, ok := key.(*ast.CallExpr); ok {
			if fn, ok := c.Fun.(*ast.Ident); ok && fn.Name == "detectorKey" && len(c.Args) == 1 {
				if s, ok := stringLit(c.Args[0]); ok && s == "" {
					return false, `detectorKey("") は空の名前`
				}
			}
		}
		return true, ""
	}
	if id != nil {
		if s, ok := stringLit(id); !ok || s != "" {
			return true, ""
		}
		return false, `RuleID: "" で RuleKey が無い`
	}
	return false, "RuleKey も RuleID も無い"
}

func stringLit(e ast.Expr) (string, bool) {
	b, ok := e.(*ast.BasicLit)
	if !ok || b.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(b.Value)
	return s, err == nil
}

func hasRuleKeyPrefix(s string) bool {
	for _, p := range []string{
		store.AlertRuleKeyRulePrefix, store.AlertRuleKeyBuiltinPrefix,
		store.AlertRuleKeyDetectorPrefix, store.AlertRuleKeyCustomPrefix,
	} {
		if strings.HasPrefix(s, p) && len(s) > len(p) {
			return true
		}
	}
	return false
}

// ゲート自身が「空」を見分けられることを固定する。見分けられなくなると、上の
// 走査は黙って緑になる。
func TestRuleKeyGateRecognisesAnEmptyWriter(t *testing.T) {
	src := `package detection
import detectionrules "github.com/edr-platform/server/internal/detection/rules"
func a() []*detectionrules.RuleMatch {
	_ = &StoredAlert{RuleID: "", Title: "x"}
	_ = &StoredAlert{RuleKey: detectorKey("ok")}
	_ = &StoredAlert{RuleKey: "bogus"}
	_ = q("INSERT INTO alerts (title) VALUES ($1)")
	_ = q("INSERT INTO alerts (rule_key, title) VALUES ('detector:x', $1)")
	// INSERT INTO alerts (title) —— 注記は数えない
	return []*detectionrules.RuleMatch{{RuleName: "n"}, {RuleID: id}}
}`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	var res ruleKeyGateResult
	checkRuleKeyFile(fset, "internal/detection/x.go", f, &res)
	if res.inserts != 2 || res.literals != 5 {
		t.Fatalf("数え方が変わった: inserts=%d literals=%d（2 と 5 のはず）", res.inserts, res.literals)
	}
	if len(res.bad) != 4 {
		t.Fatalf("空の書き手 4 件（RuleID 空・形違い・rule_key 無しの SQL・RuleKey 無しの要素）を捕まえるはず: %v", res.bad)
	}
}

func TestSigmaRuleKeySeparatesBuiltinFromTable(t *testing.T) {
	if got := sigmaRuleKey(SigmaMatch{RuleID: "0b6c", RuleTitle: "T"}); got != "rule:0b6c" {
		t.Errorf("rules 表の規則は rule:<id>: %q", got)
	}
	if got := sigmaRuleKey(SigmaMatch{RuleTitle: "Container and Orchestration Discovery"}); got != "builtin:Container and Orchestration Discovery" {
		t.Errorf("builtin は builtin:<題名>: %q", got)
	}
}
