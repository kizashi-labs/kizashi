package ingestion

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc"

	"github.com/edr-platform/server/internal/srcscan"
)

// gRPC のハンドラが受け取る ctx は、全テナントを名乗っていること。
//
// **`cmd/ingestion/main.go` の `store.WithSystemAccess(ctx)` はここに届きません。**
// あれが効くのは起動時の `store.Connect` までで、ハンドラの ctx は grpc-go が
// 要求ごとに作る別物です。名乗りが無いと `PrepareConn` は `app.tenant_id` を
// 張らず、agents / alerts の RLS (migration 451 / 453) は書き込みを SQLSTATE
// 42501 で拒みます。
//
// **壊れても例外は出ません。** ハートビートは WARN を 1 行出して続くので、
// 端末は接続できているのに `last_seen` が止まり、画面では全台が offline に
// なります。検証環境で 5 日間、18,259 回拒まれ続けていました。
//
// 名乗りが載ったかどうかは `store` の非公開キーなので、ここからは読めません。
// **読むために公開関数を足すのは筋が悪い** ——「テストからしか呼ばれない
// store の公開関数」を数える契約テスト (store/reachable_test.go) に、まさに
// その形で落ちました。なので 2 方向から挟みます:
//
//	実挙動  インターセプタが handler に渡す ctx が、受け取った ctx と別物であること
//	静的    その差分が `store.WithSystemAccess` であること（AST）
//
// どちらか片方では足りません。前者だけでは「何か別の値を張った」を通し、
// 後者だけでは「呼んではいるが handler に渡していない」を通します。
func TestUnaryInterceptorReplacesHandlerContext(t *testing.T) {
	base := context.Background()
	var seen context.Context
	handler := func(ctx context.Context, _ any) (any, error) {
		seen = ctx
		return nil, nil
	}
	if _, err := systemAccessUnaryInterceptor(base, nil, &grpc.UnaryServerInfo{}, handler); err != nil {
		t.Fatalf("interceptor: %v", err)
	}
	if seen == nil {
		t.Fatal("handler が呼ばれていません。検査が空振りしています")
	}
	if seen == base {
		t.Error("unary ハンドラの ctx が素通しです。名乗りが張られていないので、" +
			"agents/alerts への書き込みが RLS に 42501 で拒まれます")
	}
}

func TestStreamInterceptorReplacesHandlerContext(t *testing.T) {
	base := context.Background()
	var seen context.Context
	handler := func(_ any, ss grpc.ServerStream) error {
		seen = ss.Context()
		return nil
	}
	if err := systemAccessStreamInterceptor(nil, plainStream{ctx: base}, &grpc.StreamServerInfo{}, handler); err != nil {
		t.Fatalf("interceptor: %v", err)
	}
	if seen == nil {
		t.Fatal("handler が呼ばれていません。検査が空振りしています")
	}
	if seen == base {
		t.Error("stream ハンドラの ctx が素通しです。EventStream 経由の書き込みが RLS に拒まれます")
	}
}

// TestInterceptorsAreWiredAndClaimSystemAccess は、上の 2 件が確かめた
// 「ctx が置き換わる」の中身が名乗りであること、そしてインターセプタが
// gRPC サーバに実際に登録されていることを、本番コードの構文から確かめます。
func TestInterceptorsAreWiredAndClaimSystemAccess(t *testing.T) {
	src := productionSource(t)

	for _, want := range []string{"grpc.UnaryInterceptor", "grpc.StreamInterceptor"} {
		if !strings.Contains(src, want) {
			t.Errorf("%s が gRPC サーバに登録されていません。"+
				"インターセプタを定義しても、opts に載せなければハンドラの ctx は素の ctx のままです", want)
		}
	}

	claims := 0
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "handler.go", src, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "WithSystemAccess" {
			return true
		}
		if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "store" {
			claims++
		}
		return true
	})
	// unary と stream の 2 本。片方だけだと、そちらの経路だけが静かに落ちます。
	if claims < 2 {
		t.Errorf("store.WithSystemAccess の呼び出しが %d 件です（unary と stream で 2 件必要）。"+
			"名乗らない側の経路は RLS に拒まれ続けます", claims)
	}
}

func productionSource(t *testing.T) string {
	t.Helper()
	// 注記を落として返す（srcscan）。注記に同じ文字列があっても満たされないように（台帳 P4-22）。
	code, err := srcscan.ReadCode(filepath.Join(".", "handler.go"))
	if err != nil {
		t.Fatalf("read handler.go: %v", err)
	}
	return code
}

// plainStream is a grpc.ServerStream that only needs to answer Context().
type plainStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s plainStream) Context() context.Context { return s.ctx }
