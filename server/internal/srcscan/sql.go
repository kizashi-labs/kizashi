package srcscan

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
)

// SQL の走査を**正規表現でやらないための部品**です。
//
// ★**実測 (2026-11-22): 正規表現で書いた走査が 1 日に 3 回外れました。**
// どれも「出ないこと」では気づけず、変異か目視で分かりました。
//
//	`status IN ('open',…)` に当たった   ★**アラート側**の絞り込み。端末を見ていない。
//	                                    これで本物の不具合を「絞り込みあり」と出した
//	`a.` + NotGoneSQL が見つからない    別名と述語が**別のリテラル**に分かれている
//	連結の関数呼び出しで切れた           `+fn(arg)+` の先が 1 文字も見えない
//
// 3 つめが特に悪い。**見えていないことが分からない**ので、「違反 0 件」が
// 「検査した結果 0 件」と区別できません（`#2050` の走査ゲートがこの形でした）。
//
// ここでやるのは 3 つだけです。
//
//	連結を 1 つの文として扱う          `"a" + X + "b"` を 1 つにまとめる
//	知っている定数は**値に展開する**    `agentstatus.NotGoneSQL` → `status NOT IN (…)`
//	知らないものは**印を残す**          `Unknown`。判定を保留する側で数えられる
//
// **空文字で埋めてはいけません。** そこに絞り込みがあったかどうかを言えなく
// なり、「絞り込みが無い SQL」に見えます（`gone_vocabulary_test.go` の
// `joinConcat` の注記が記録している罠です）。

// Unknown は、連結の中で**中身が分からなかった部分**の印です。
//
// 関数呼び出し・変数・知らない定数がここになります。判定する側は
// 「Unknown を含む文は違反と言わない（保留して数える）」ようにしてください。
const Unknown = "\x00"

// SQLText は連結ひとかたまりの SQL です。
type SQLText struct {
	// Line はその文が始まる行（1 始まり）。
	Line int
	// Text は連結した SQL。知っている定数は値に展開済み、
	// 分からなかった部分は Unknown。
	Text string
	// Idents はその文で使われた識別子（`agentstatus.NotGoneSQL` など）。
	//
	// ★**値の展開とは別に名前も残します。** 「語彙を 1 か所から取っていること」を
	// 見たい検査は名前を、「同じ意味の SQL になっていること」を見たい検査は
	// 値を見ます。どちらか一方しか持たないと、片方の問いに答えられません。
	Idents []string
	// HasUnknown は Text に Unknown が含まれるか。
	HasUnknown bool
}

// Contains は Text に s が含まれるかを返します（短く書くための糖衣）。
func (t SQLText) Contains(s string) bool { return strings.Contains(t.Text, s) }

// UsesIdent は、その文が名前 name の識別子を使っているかを返します。
func (t SQLText) UsesIdent(name string) bool {
	for _, id := range t.Idents {
		if id == name {
			return true
		}
	}
	return false
}

// SQLStrings は Go のソースから文字列の連結を 1 つずつ取り出します。
//
// consts は `"pkg.Name"` → 値 の対応です。**呼ぶ側が知っているものだけ渡して
// ください** —— この部品がパッケージを import すると、走査される側との循環に
// なります。渡されなかった識別子は Unknown になり、名前は Idents に残ります。
//
// **parse の失敗は握りつぶしません。** 読めないことを「指摘なし」と混ぜない
// ためです。
func SQLStrings(filename string, src []byte, consts map[string]string) ([]SQLText, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filename, src, 0)
	if err != nil {
		return nil, fmt.Errorf("%s を parse できません: %w", filename, err)
	}

	var out []SQLText
	ast.Inspect(f, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.BinaryExpr:
			if v.Op != token.ADD {
				return true
			}
			// ★**連結は上で 1 回だけ見て、子へは降りない。**
			// `ast.Inspect` は連結全体を見たあと、その中のリテラルを 1 つずつ
			// もう一度渡してくる。断片で判定すると、**直した側が違反に見える**
			// （`+ agentstatus.NotGoneSQL` の左だけを見ると除外が無い）。
			text, idents := joinExpr(v, consts)
			if text != "" {
				out = append(out, mk(fset, v.Pos(), text, idents))
			}
			return false
		case *ast.BasicLit:
			if v.Kind != token.STRING {
				return true
			}
			text, idents := joinExpr(v, consts)
			if text != "" {
				out = append(out, mk(fset, v.Pos(), text, idents))
			}
			return true
		}
		return true
	})
	return out, nil
}

func mk(fset *token.FileSet, pos token.Pos, text string, idents []string) SQLText {
	return SQLText{
		Line:       fset.Position(pos).Line,
		Text:       text,
		Idents:     idents,
		HasUnknown: strings.Contains(text, Unknown),
	}
}

// joinExpr は式を文字列に畳みます。知らないものは Unknown を返します。
func joinExpr(e ast.Expr, consts map[string]string) (string, []string) {
	switch v := e.(type) {
	case *ast.BinaryExpr:
		if v.Op != token.ADD {
			return Unknown, nil
		}
		lt, li := joinExpr(v.X, consts)
		rt, ri := joinExpr(v.Y, consts)
		return lt + rt, append(li, ri...)
	case *ast.BasicLit:
		if v.Kind != token.STRING {
			return Unknown, nil
		}
		// ★**`strconv.Unquote` を使う。** 引用符を外すだけだと、二重引用符の
		// 文字列で**改行やタブの表記が「バックスラッシュ ＋ n」のまま残る**ので、
		// 「FROM と空白と alerts」を探す判定に当たらない。**その文は走査から
		// 黙って消える** —— 違反とも保留とも数えられない。
		//
		// Codex のレビュー指摘（#2062 P2）。本物だった ——
		// **この PR が直そうとしている失敗そのもの**を、直し方の側で作っていた。
		// 持ち上げてきた `joinConcat` の注記は「生文字列もこれで足りる」と
		// 書いていたが、足りるのは生文字列だけである。
		lit, uerr := strconv.Unquote(v.Value)
		if uerr != nil {
			// ★読めないものは読めないと言う。空文字で埋めない。
			return Unknown, nil
		}
		return lit, nil
	case *ast.SelectorExpr:
		if id, ok := v.X.(*ast.Ident); ok {
			name := id.Name + "." + v.Sel.Name
			if val, known := consts[name]; known {
				return val, []string{name}
			}
			// ★**名前は残す。** 値を知らなくても「その定数を使っている」ことは
			// 言える。Unknown で潰すと、語彙を見たい検査が答えを失う。
			return Unknown, []string{name}
		}
		return Unknown, nil
	case *ast.ParenExpr:
		return joinExpr(v.X, consts)
	default:
		// ★**関数呼び出しも変数も「知らないもの」である。** 空文字を返すと
		// **「絞り込みが無い SQL」に見える** —— `+uebaNetworkCountSQL(plan)+`
		// の先に `WHERE a.status NOT IN (…)` があった実例がある。
		return Unknown, nil
	}
}
