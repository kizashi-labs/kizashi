package scheduler

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/agentstatus"

	"github.com/edr-platform/server/internal/srcscan"
)

// 退役した端末（status='inactive'）にアラートを出さないこと。
//
// **端末が退役しても、その端末に紐づく行は残ります。** ソフトウェア在庫
// (endpoint_software)、暗号化の申告 (endpoint_encryption)、ハードニングの
// 採点 (hardening_assessments) —— どれも最後に見えた時点の記録として残る
// ので、`agents.status` を見ない検査は**もう無い端末に対して毎日アラートを
// 出し続けます**。
//
// 検証EC2 の実測 (2026-08-30):
//
//	脆弱性アラート 567 件のうち inactive の端末が 331 件 (58%)
//	直近 7 日: ip-10-0-0-10-verify (inactive、最終イベントは 2 か月前) が 74 件
//	          稼働している本体は 61 件 —— **退役端末の方が多い**
//	endpoint_software: inactive 端末の行が 770、online は 744
//
// **直しようがないものを毎日 警告し続けると、今日直せるものが埋もれます。**
// これは #608「status='inactive' に読み出し側が追随しておらず退役ホストが
// アラートを永久量産する」と同じ形で、あのとき agent_health_alerter は
// `WHERE status = 'online'` に直りましたが、**脆弱性とコンプライアンスの
// 経路は残っていました。**
//
// offline は外しません。一時的に止まっているだけで端末は存在し、その脆弱性も
// 設定不備も今なお有効です。外すのは inactive —— dead_agent_cleanup が 30 日
// 見えない端末に付ける「退役」の印だけです。
func TestRetiredAgentsAreNotAlerted(t *testing.T) {
	cases := []struct {
		file   string
		anchor string // このクエリの目印
		what   string
	}{
		{"vulnerability_scanner.go", "FROM endpoint_software", "脆弱性スキャン"},
		{"compliance_alerter.go", "FROM endpoint_encryption", "暗号化コンプライアンス"},
		{"compliance_alerter.go", "FROM hardening_assessments", "ハードニングコンプライアンス"},
	}

	for _, c := range cases {
		t.Run(c.what, func(t *testing.T) {
			src := mustReadScheduler(t, c.file)
			for _, q := range raisingQueriesAround(t, src, c.anchor) {
				if !strings.Contains(q, "agents") {
					t.Fatalf("%s: %s のクエリが agents を参照していません。"+
						"端末の生死を見ないままアラートを作っています", c.file, c.what)
				}
				// ★ 綴りではなく値で見る。
				//
				// **この検査は 2026-09-24 まで `<> 'inactive'` という綴りを固定して
				// いました。** migration 485 が `'deleted'` を新設したとき、除外に
				// 足す必要があったのはこの 3 つのクエリも含めて 9 か所でしたが、
				// この検査は `'inactive'` の綴りしか見ていないので**緑のまま**で、
				// 退役した端末に警報が出続けていました。
				//
				// 同じことを次の値で繰り返さないよう、`agentstatus.Gone` を回して
				// 1 つずつ要求します。
				//
				// ★ **語彙に値を足しても、ここは落ちません。** それが狙いです ——
				// `GoneSQL` を使っている箇所は自動で追随するので、落ちる理由が無い。
				// 落ちるのは**綴りを手書きした箇所**で、それは
				// `agentstatus.TestNoAgentsQueryOmitsGone` が木全体を走査して捕まえ、
				// ここは「この 3 つのクエリでは確かに除かれている」を留める。
				// （この 2 行は最初「語彙に値を足すと落ちる」と書いていた。変異試験で
				// 落ちず、書いた本人の思い込みだと分かった。）
				pinnedToOnline := regexp.MustCompile(`status\s*=\s*'online'`).MatchString(q)
				if !pinnedToOnline {
					if !excludes(q, "inactive") {
						t.Errorf("%s: %s が退役端末 (inactive) を除いていません。"+
							"**もう無い端末に毎日アラートを出し続けます**"+
							"（実測: 脆弱性アラートの 58%% が inactive 端末）\n%s",
							c.file, c.what, q)
					}
					for _, gone := range agentstatus.Gone {
						if !excludes(q, gone) {
							t.Errorf("%s: %s が '%s' を除いていません。"+
								"agentstatus.GoneSQL から取ってください\n%s",
								c.file, c.what, gone, q)
						}
					}
				}
			}
		})
	}
}

// excludes — そのクエリが status=value を除外しているか。
//
// `<> 'x'` / `!= 'x'` / `NOT IN (… 'x' …)` のどれでもよい。**形ではなく、
// その値が除かれているかだけを見ます。**
func excludes(q, value string) bool {
	lit := "'" + value + "'"
	if regexp.MustCompile(`status\s*(?:<>|!=)\s*` + regexp.QuoteMeta(lit)).MatchString(q) {
		return true
	}
	for _, in := range regexp.MustCompile(`(?is)status\s+NOT\s+IN\s*\(([^)]*)\)`).FindAllStringSubmatch(q, -1) {
		if strings.Contains(in[1], lit) {
			return true
		}
	}
	return false
}

// mustReadScheduler reads a file from this package's directory.
func mustReadScheduler(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("%s を読めません: %v", name, err)
	}

	// ★ 定数の連結を値に畳んでから返す。
	//
	// `queryAround` はバッククォートのリテラルを 1 つ取り出すので、
	//
	//	`… NOT IN ('inactive', ` + agentstatus.GoneSQL + `)`
	//
	// という形だと**最初の閉じバッククォートで切れ**、取り出せるのは
	// `… NOT IN ('inactive', ` までになる。この検査は実際にそう壊れて、
	// 「除外していない」と報告した。**共有語彙を使うと壊れる検査**では、
	// 使わない側に寄せる圧力がかかる。
	return strings.ReplaceAll(srcscan.Code(b),
		"`+agentstatus.GoneSQL+`", agentstatus.GoneSQL)
}

// raisingQueriesAround — anchor を含む SQL リテラルを**全部**返す（アラートを
// 「立てる」ものだけ）。
//
// ★**以前は 1 件目だけを見ていました。** `queryAround` は `strings.Index` で
// 最初の出現を取るので、同じ表を読むクエリが後から増えても見ません。さらに
// 悪いことに、**新しいクエリがファイルの前方に入ると検査対象がそちらに移ります**
// —— 2026-11-20、コンプライアンスの自動解消を `check` の直後に足したところ、
// この検査は立てる側を見なくなり、解消側を見て落ちました。**「1 件目」は
// 位置で決まるので、検査の対象がコードの並び順で変わります。**
//
// 閉じるクエリ（`auto_resolved` を書くもの）は対象から外します。退役した
// 端末の警告を**閉じる**のは望ましい方向で、立てるのとは逆です。
func raisingQueriesAround(t *testing.T, src, anchor string) []string {
	t.Helper()
	var out []string
	for off := 0; ; {
		i := strings.Index(src[off:], anchor)
		if i < 0 {
			break
		}
		i += off
		start := strings.LastIndexByte(src[:i], '`')
		end := strings.IndexByte(src[i:], '`')
		if start < 0 || end < 0 {
			t.Fatalf("%q を含む SQL リテラルの境界が見つかりません", anchor)
		}
		// **どの関数の中にあるかで見分ける。** 中身では判別できない ——
		// 解消の条件は `resolveWhere` に渡す**別のリテラル**なので、
		// `auto_resolved` を書いているのは呼ばれる側で、条件の側には無い。
		// 最初はそれで除こうとして、正しい実装を落とした。
		if q := src[start : i+end]; !inResolveFunc(src, start) {
			out = append(out, q)
		}
		off = i + end
	}
	if len(out) == 0 {
		t.Fatalf("%q を含む「立てる」クエリが 1 件もありません。"+
			"クエリの書き方が変わったなら、この検査も直してください", anchor)
	}
	return out
}

// inResolveFunc — その位置が、名前に `resolve` を含む関数の中かを返す。
//
// 立てる側（`check…`）と閉じる側（`resolve…`）を、**位置ではなく関数名**で
// 分ける。退役端末の警告を閉じるのは望ましい方向なので、`agents` を見る
// 必要が無い。
func inResolveFunc(src string, pos int) bool {
	nl := string([]byte{10}) // 改行。エスケープを書かない（この検査自身が壊れた）
	i := strings.LastIndex(src[:pos], nl+"func ")
	if i < 0 {
		return false
	}
	decl := src[i+1:]
	if j := strings.IndexByte(decl, '{'); j > 0 {
		decl = decl[:j]
	}
	return strings.Contains(strings.ToLower(decl), "resolve")
}
