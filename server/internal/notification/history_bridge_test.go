package notification

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// **橋渡しで落とすと、誰も気づきません。**
//
// 変異で実際に確かめました (2026-09-29): `history_store.go` の
// `AlertID: e.AlertID,` を消しても、他の検査はすべて緑のままでした。
//
//	dispatcher の検査  … 偽の recorder を使うので橋を通らない
//	列の突き合わせ検査  … store の SQL しか読まない
//	橋                  … **どちらの視野にも入っていなかった**
//
// `HistoryEntry` に項目を足したとき、ここで渡し忘れるのが最も起きやすく、
// しかも型は何も言いません（ゼロ値が入るだけ）。**項目を数えて留めます。**
func TestEveryHistoryEntryFieldIsForwardedByTheBridge(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "history.go", nil, 0)
	if err != nil {
		t.Fatalf("history.go を読めません: %v", err)
	}

	var fields []string
	ast.Inspect(f, func(n ast.Node) bool {
		ts, ok := n.(*ast.TypeSpec)
		if !ok || ts.Name.Name != "HistoryEntry" {
			return true
		}
		st, ok := ts.Type.(*ast.StructType)
		if !ok {
			return false
		}
		for _, fld := range st.Fields.List {
			for _, nm := range fld.Names {
				if nm.IsExported() {
					fields = append(fields, nm.Name)
				}
			}
		}
		return false
	})

	// **0 件で緑になる形を許しません。** 走査が構造体を見つけられなければ、
	// 下のループは回らず、この検査は何も見ずに緑を返します。
	if len(fields) < historyEntryFieldFloor {
		t.Fatalf("HistoryEntry の項目を %d 件しか見つけられていません（下限 %d）。"+
			"走査が壊れると、この検査は何も見ずに緑を返します", len(fields), historyEntryFieldFloor)
	}

	src, err := os.ReadFile("history_store.go")
	if err != nil {
		t.Fatalf("history_store.go を読めません: %v", err)
	}
	body := srcscan.Code(src)
	for _, name := range fields {
		// `AlertID:     e.AlertID,` の形（空白は任意）。
		re := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\s*:\s*e\.` + regexp.QuoteMeta(name) + `\b`)
		if !re.MatchString(body) {
			t.Errorf("history_store.go が %s を渡していません。**型は何も言わず、"+
				"ゼロ値が黙って入ります** —— 記録は残るのに、その項目だけ空になります",
				name)
		}
	}

	// 渡し先の構造体にも同じ項目があること（片側だけ足しても通らないように）。
	storeSrc := readStoreSource(t)
	decl := between(storeSrc, "type NotificationHistoryEntry struct", "\n}")
	for _, name := range fields {
		if !strings.Contains(decl, name) {
			t.Errorf("store.NotificationHistoryEntry に %s がありません", name)
		}
	}
}

// historyEntryFieldFloor は HistoryEntry の公開項目の下限です。
// 実測 (2026-09-29): AlertID / ChannelID / ChannelName / ChannelType /
// Subject / Body / Status / ErrorMsg の 8 件。
const historyEntryFieldFloor = 8
