package metrics

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 宣言して登録しただけで、どこからも値を入れないメトリクスを落とす。
//
// **空の系列は「問題なし」と見分けがつかない。** 実測 (2026-10-14):
// このファイルの 73 本のうち 16 本が、宣言と登録だけで誰も値を入れて
// いなかった。しかもうち 7 本は、空と知らずに使われていた:
//
//	edr_db_query_duration_seconds      Grafana edr-security-ops.json + 運用文書 2 本
//	edr_nats_messages_processed_total  Grafana + 可観測性ガイド
//	edr_auth_attempts_total            Grafana
//	edr_incidents_total                Prometheus の recording rule
//	edr_db_pool_*（3 本）              パフォーマンスチューニング・キャパシティ計画
//
// ダッシュボードは空のパネル、recording rule は常に 0 を記録し、運用文書は
// 「このクエリで見られます」と書いてあるのに見られない状態だった。
//
// 書き手の判定は「`metrics.X` または（このパッケージ内なら）`X` に対して
// Inc/Add/Set/Observe/Dec/With*/Sub のいずれかが呼ばれていること」。
func TestEveryMetricHasAWriter(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	declFile := filepath.Join("server", "internal", "metrics", "metrics.go")

	declared := declaredMetrics(t, filepath.Join(root, declFile))
	if len(declared) == 0 {
		t.Fatal("metrics.go から 1 本も読み取れない。" +
			"走査が壊れていると、書き手が無くても「ある」ことになる")
	}

	writers := map[string]int{}
	var scanned int
	err := filepath.WalkDir(filepath.Join(root, "server"), func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // 権限等で読めないものは飛ばす（走査全体を落とさない）
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		// **metrics.go も走査する。** 最初に書いたときここを除外したせいで、
		// 同じファイルの BackgroundFailed ヘルパが入れている 2 本を
		// 「書き手なし」と誤って報告した。宣言そのものは promauto.NewXxx の
		// 呼び出しなので、下の Inc/Set/Observe の判定には引っかからない。
		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			// 握りつぶさない。読めなかった file は走査から消えるので、
			// そこで値を入れていても「書き手なし」に見えてしまう。
			return perr
		}
		scanned++
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !isWriteOp(sel.Sel.Name) {
				return true
			}
			if name := metricNameOf(sel.X); name != "" {
				if _, want := declared[name]; want {
					writers[name]++
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if scanned < 100 {
		t.Fatalf("走査できた .go が %d 本しかない（server/ にはもっとある）。"+
			"走査範囲が壊れていると、書き手が無いものも「ある」に見える", scanned)
	}

	for name := range declared {
		if reason, known := knownUnwritten[name]; known {
			// **埋まったら逆に落とす。** 理由付きの穴は、理由が消えても
			// 残り続けるのがいちばん危ない（次に見た人が穴を本物だと思う）。
			if writers[name] > 0 {
				t.Errorf("metrics.%s は書かれるようになっている。"+
					"knownUnwritten から消すこと（残っている理由: %s）", name, reason)
			}
			continue
		}
		if writers[name] == 0 {
			t.Errorf("metrics.%s に値を入れるコードが server/ に 1 つも無い。"+
				"**空の系列は「問題なし」と見分けがつかない。** "+
				"入れる側を書くか、宣言ごと消すこと", name)
		}
	}
}

// isWriteOp reports whether a method call writes to a metric.
func isWriteOp(name string) bool {
	switch name {
	case "Inc", "Dec", "Add", "Sub", "Set", "Observe", "SetToCurrentTime":
		return true
	}
	// WithLabelValues / With / CurryWith は、この先で必ず上のどれかを呼ぶ。
	// 連鎖の途中を数えておけば、変数に束ねてから入れる書き方も拾える。
	return strings.HasPrefix(name, "With") || name == "CurryWith"
}

// metricNameOf returns the metric identifier a selector chain starts from,
// for both `metrics.X.Inc()` (他パッケージ) and `X.Inc()`（同パッケージ）.
func metricNameOf(x ast.Expr) string {
	switch v := x.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		if pkg, ok := v.X.(*ast.Ident); ok && pkg.Name == "metrics" {
			return v.Sel.Name
		}
	case *ast.CallExpr:
		// `metrics.X.CurryWith(...).Inc()` のような連鎖の内側
		if sel, ok := v.Fun.(*ast.SelectorExpr); ok {
			return metricNameOf(sel.X)
		}
	}
	return ""
}

// declaredMetrics returns the names declared with promauto in metrics.go.
func declaredMetrics(t *testing.T, path string) map[string]struct{} {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	out := map[string]struct{}{}
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, nm := range vs.Names {
			if !nm.IsExported() || i >= len(vs.Values) {
				continue
			}
			if usesPromauto(vs.Values[i]) {
				out[nm.Name] = struct{}{}
			}
		}
		return true
	})
	return out
}

// usesPromauto reports whether an expression is a promauto.NewXxx(...) call.
func usesPromauto(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "promauto"
}

// knownUnwritten は、**まだ埋められていないと分かっている**メトリクス。
// 1 件ずつ、なぜ今回入れなかったかを書く。空にするのが目標。
//
// **2026-10-19 に空になった。** 最後に残っていた TotalAlerts
// （edr_alerts_total{severity}）は、アラートを作る経路が 29 ファイルに
// 散っていて部分計上になるため保留していた。cmd/api の 60 秒ポーラが
// DB の行そのものを深刻度ごとに数えて増分を足す形にしたので、
// **経路の数に依らず正しくなった**（store.CountCreatedBySeverity）。
var knownUnwritten = map[string]string{
	"ContainerHealthcheckInterval":   "公開版は書き手（cmd/updater）を同梱しない",
	"ContainerHealthcheckLastRunAge": "公開版は書き手（cmd/updater）を同梱しない",
	"UpdaterCredentialExpiry":        "公開版は書き手（cmd/updater）を同梱しない",
	"UpdaterImageVerification":       "公開版は書き手（internal/updater）を同梱しない",
	"CurateInertRules":               "公開版は書き手（scheduler/curate_scheduler.go）を同梱しない",
	"CurateFieldGap":                 "公開版は書き手（scheduler/curate_scheduler.go）を同梱しない",
	"CurateFalseGreenRules":          "公開版は書き手（scheduler/curate_scheduler.go）を同梱しない",
	"CurateQuarantineReconciled":     "公開版は書き手（scheduler/curate_scheduler.go）を同梱しない",
	"FileBurstBucketPaths":           "公開版は書き手（detection/file_burst.go）を同梱しない",
	"FileBurstObservations":          "公開版は書き手（detection/file_burst.go）を同梱しない",
	"StatefulStandbyActive":          "公開版は書き手（detection/stateful_standby.go）を同梱しない",
	"StatefulStandbyAlerts":          "公開版は書き手（detection/stateful_standby.go）を同梱しない",
	"StatefulStandbyDeduped":         "公開版は書き手（detection/stateful_standby.go）を同梱しない",
	"AgentRolloutStageSince":         "公開版は書き手（handlers/update_handler.go）を同梱しない",
	"AgentUpdateOffers":              "公開版は書き手（handlers/update_handler.go）を同梱しない",
	"AgentRolloutCanaryHosts":        "公開版は書き手（handlers/update_handler.go）を同梱しない",
	"LegacyYARARuleFetches":          "公開版は書き手（handlers/yara_handler.go）を同梱しない",
	"LegacyYARARuleFetchAgents":      "公開版は書き手（handlers/yara_handler.go）を同梱しない",
	"AgentRolloutPromotionHeld":      "公開版は書き手（scheduler/agent_rollout_promoter.go）を同梱しない",
	"CanaryCoverageUncoveredOS":      "公開版は書き手（scheduler/canary_coverage_observer.go）を同梱しない",
	"BackupLastSuccessTimestamp":     "公開版は書き手（backup/ と scheduler/backup_scheduler.go）を同梱しない",
	"BackupFailures":                 "公開版は書き手（backup/ と scheduler/backup_scheduler.go）を同梱しない",
}
