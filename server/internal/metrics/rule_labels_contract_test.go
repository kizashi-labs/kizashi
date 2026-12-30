package metrics

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var (
	groupByRef   = regexp.MustCompile(`\bby\s*\(([^)]*)\)`)
	seriesRef    = regexp.MustCompile(`\b(edr[_:][a-z0-9_:]+)(?:\{([^}]*)\})?`)
	matcherLabel = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=~|!~|!=|=)\s*"`)
	legendLabel  = regexp.MustCompile(`\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}`)
)

// 集計規則・警報・ダッシュボードが使うラベルが、その指標に実在すること。
//
// 無いラベルで `by (…)` しても Prometheus はエラーにせず、黙って 1 本にまとめる。
// API ごとのはずの edr:api:* が `handler`（実物は `path`）で集計していて、全 API の
// 合計になっていた（2026-12-23 に検証サーバで発見）。名前だけの検査では見えない。
func TestRulesUseLabelsTheMetricsHave(t *testing.T) {
	labels := declaredMetricLabels(t)
	type query struct{ where, expr, legend string }
	var queries []query

	for _, path := range alertRulesPaths(t) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Groups []struct {
				Rules []struct{ Record, Alert, Expr string }
			}
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		for _, g := range doc.Groups {
			for _, r := range g.Rules {
				queries = append(queries, query{filepath.Base(path) + " " + r.Record + r.Alert, r.Expr, ""})
				// 集計規則が残すラベルは、by に書いたもの（le は分位点を取ると消える）。
				if by := groupLabels(r.Expr); r.Record != "" && len(by) > 0 {
					labels[r.Record] = by
				}
			}
		}
	}

	dashboards, err := filepath.Glob(filepath.Join("..", "..", "..", "deploy", "grafana", "dashboards", "*.json"))
	if err != nil || len(dashboards) == 0 {
		t.Fatalf("ダッシュボードが見つかりません: %v", err)
	}
	for _, path := range dashboards {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Panels []struct {
				Title   string
				Targets []struct{ Expr, LegendFormat string }
			}
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		for _, p := range doc.Panels {
			for _, tg := range p.Targets {
				queries = append(queries, query{filepath.Base(path) + " " + p.Title, tg.Expr, tg.LegendFormat})
			}
		}
	}

	checked := 0
	for _, q := range queries {
		// どの系列にも付くもの。le はヒストグラムのバケット。
		have := map[string]bool{"job": true, "instance": true, "le": true}
		known := true
		for _, m := range seriesRef.FindAllStringSubmatch(q.expr, -1) {
			own, ok := labels[seriesBase(m[1], labels)]
			if !ok {
				known = false // metrics.go で宣言していない指標。ここでは判定できない
				continue
			}
			for l := range own {
				have[l] = true
			}
			for _, l := range matcherLabel.FindAllStringSubmatch(m[2], -1) {
				checked++
				if !own[l[1]] && l[1] != "job" && l[1] != "instance" && l[1] != "le" {
					t.Errorf("%s: %s に %q というラベルはありません（この条件は 1 件も拾いません）", q.where, m[1], l[1])
				}
			}
		}
		if !known {
			continue
		}
		used := groupLabels(q.expr)
		for _, l := range legendLabel.FindAllStringSubmatch(q.legend, -1) {
			used[l[1]] = true
		}
		if !seriesRef.MatchString(q.expr) {
			continue // 自前の指標を見ていない（node_exporter など）
		}
		for l := range used {
			checked++
			if !have[l] {
				t.Errorf("%s: %q というラベルは、見ている指標にありません（分けたつもりで 1 本にまとまります）", q.where, l)
			}
		}
	}
	if checked < 20 {
		t.Fatalf("ラベルを %d 件しか照合できていません。読み取りが壊れています", checked)
	}
}

func groupLabels(expr string) map[string]bool {
	out := map[string]bool{}
	for _, m := range groupByRef.FindAllStringSubmatch(expr, -1) {
		for _, l := range strings.Split(m[1], ",") {
			if l = strings.TrimSpace(l); l != "" && l != "le" {
				out[l] = true
			}
		}
	}
	return out
}

func seriesBase(name string, labels map[string]map[string]bool) string {
	for _, suf := range []string{"_bucket", "_sum", "_count"} {
		if base := strings.TrimSuffix(name, suf); base != name && labels[base] != nil {
			return base
		}
	}
	return name
}

// declaredMetricLabels は、metrics.go の宣言から「指標 → ラベル」を読む。
func declaredMetricLabels(t *testing.T) map[string]map[string]bool {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "metrics.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]map[string]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		opts, ok := call.Args[0].(*ast.CompositeLit)
		if !ok {
			return true
		}
		for _, el := range opts.Elts {
			kv, ok := el.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			key, isIdent := kv.Key.(*ast.Ident)
			name, isLit := kv.Value.(*ast.BasicLit)
			if !isIdent || !isLit || key.Name != "Name" {
				continue
			}
			set := map[string]bool{}
			if len(call.Args) > 1 {
				if list, ok := call.Args[1].(*ast.CompositeLit); ok {
					for _, l := range list.Elts {
						if lit, ok := l.(*ast.BasicLit); ok {
							set[unquoted(t, lit.Value)] = true
						}
					}
				}
			}
			out[unquoted(t, name.Value)] = set
		}
		return true
	})
	return out
}

func unquoted(t *testing.T, lit string) string {
	t.Helper()
	s, err := strconv.Unquote(lit)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
