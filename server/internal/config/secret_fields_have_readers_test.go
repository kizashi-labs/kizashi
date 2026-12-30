package config

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// SecretConfig は「env を読んで構造体に入れる」層なので、**入れただけで誰も
// 読まないフィールド**が溜まりやすい。溜まると害がある: 設定の出どころが
// 2 つに見えて、こちらを直しても挙動が変わらないのに直した気になる。
//
// 実測 (2026-10-12): 8 フィールドのうち、唯一の利用者 cmd/api/main.go が
// 読むのは JWTSecret だけだった。APP_DATABASE_URL・NATS_URL・TLS_CERT_FILE・
// TLS_KEY_FILE は cmd/{api,detection,ingestion} が getEnv で環境から直接
// 読み直しており、構造体側は写し。GRPC_PORT・HTTP_PORT に至っては、
// cmd/api は API_PORT で待ち受け gRPC サーバを持たないので、
// どこにも読み手がいなかった。
//
// このゲートは「読み手がいること」だけを見る。名前での grep ではなく、
// server/ 配下の全 .go を構文解析して `X.<フィールド名>` の選択式を数える。
func TestSecretConfigFieldsHaveReaders(t *testing.T) {
	t.Skip("SecretConfig.DatabaseURL の読み手（internal/updater）を公開版は同梱しない")
	root := filepath.Join("..", "..", "..")

	fields := secretConfigFields(t, filepath.Join(root, "server", "internal", "config", "secrets.go"))
	if len(fields) == 0 {
		t.Fatal("SecretConfig のフィールドを 1 つも読み取れない。" +
			"走査が壊れていると、読み手が無くても「ある」ことになる")
	}

	// 構造体自身の定義・代入・検証は読み手に数えない（そこは入れる側）。
	readers := map[string]int{}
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
		if filepath.Base(path) == "secrets.go" {
			return nil
		}
		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			// 握りつぶさない。読めなかった file は走査から消えるので、
			// 中で読んでいても「読み手なし」に見えてしまう。
			return fmt.Errorf("parse %s: %w", path, perr)
		}
		scanned++
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if _, want := fields[sel.Sel.Name]; want {
				readers[sel.Sel.Name]++
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if scanned < 100 {
		t.Fatalf("走査できた .go が %d 件しかない（server/ にはもっとある）。"+
			"走査範囲が壊れていると、読み手が無いものも「ある」に見える", scanned)
	}

	for name := range fields {
		if readers[name] == 0 {
			t.Errorf("SecretConfig.%s を読むコードが server/ に 1 つも無い。"+
				"env から入れるだけのフィールドは、設定の出どころを 2 つに見せる。"+
				"読む側を書くか、フィールドごと消すこと", name)
		}
	}
}

// secretConfigFields returns the field names declared on SecretConfig.
func secretConfigFields(t *testing.T, path string) map[string]struct{} {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	out := map[string]struct{}{}
	ast.Inspect(f, func(n ast.Node) bool {
		ts, ok := n.(*ast.TypeSpec)
		if !ok || ts.Name.Name != "SecretConfig" {
			return true
		}
		st, ok := ts.Type.(*ast.StructType)
		if !ok {
			return true
		}
		for _, fld := range st.Fields.List {
			for _, nm := range fld.Names {
				out[nm.Name] = struct{}{}
			}
		}
		return false
	})
	return out
}
