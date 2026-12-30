package graceful

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// `http.Server` を建てた `cmd/*` が、止める手段を持っていること。
//
// **`gin.Engine.Run` / `http.ListenAndServe` には止める手段が無い。**
// 実測 (2026-10-15): `cmd/api` は SIGTERM で `cancel()` するだけで、本体は
// gin の `Run` に居座っていた。背景ワーカーは畳まれるが HTTP は生き続け、
// プロセスは自分では終わらない。この repo は `stop_grace_period` も
// `terminationGracePeriodSeconds` も `preStop` も設定していないので、
// docker は 10 秒・k8s は 30 秒待って SIGKILL する——**再起動のたびに
// 猶予を使い切り、処理中の要求が途中で切られていた**。
//
// ここでは「`http.Server` を作ったファイルは `Shutdown` も呼ぶこと」だけを見る。
// ctx で止まる形（ingestion の gRPC、detection の engine.Start）は対象外で、
// そちらは `http.Server` を作らないので自然に外れる。
func TestEveryHTTPServerInCmdCanStop(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	cmdDir := filepath.Join(root, "server", "cmd")

	var scanned, withServer int
	err := filepath.WalkDir(cmdDir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // 権限等で読めないものは飛ばす（走査全体を落とさない）
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			// 握りつぶさない。読めない file は走査から消え、
			// 止められないサーバがあっても「無い」ことになる。
			return perr
		}
		scanned++

		var buildsServer, callsShutdown bool
		ast.Inspect(f, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.CompositeLit:
				if isHTTPServer(v.Type) {
					buildsServer = true
				}
			case *ast.SelectorExpr:
				// graceful.ServeUntilDrained は中で Shutdown を呼び、しかも
				// 排水が終わるまで戻らない（素の ListenAndServe は Shutdown を
				// 呼んだ瞬間に戻るので、main が抜けて要求を切る）。
				if v.Sel.Name == "Shutdown" || v.Sel.Name == "ServeUntilDrained" {
					callsShutdown = true
				}
			}
			return true
		})
		if !buildsServer {
			return nil
		}
		withServer++
		if !callsShutdown {
			rel, _ := filepath.Rel(root, path)
			t.Errorf("%s は http.Server を建てているのに Shutdown を呼んでいない。"+
				"**SIGTERM で止まらず、猶予を使い切って SIGKILL されます。**"+
				"処理中の要求は途中で切られます", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if scanned < 5 {
		t.Fatalf("走査できた .go が %d 本しかない（server/cmd にはもっとある）。"+
			"走査範囲が壊れていると、止まらないサーバも「無い」に見える", scanned)
	}
	if withServer == 0 {
		t.Fatal("http.Server を建てている cmd が 1 つも見つからない。" +
			"判定の形が実物と合っていない疑いがある")
	}
}

// isHTTPServer reports whether a composite-literal type is http.Server.
func isHTTPServer(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "http" && sel.Sel.Name == "Server"
}
