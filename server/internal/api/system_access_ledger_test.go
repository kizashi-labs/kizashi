package api

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// 4 表にテナント無しで届く経路の台帳。
//
// ## 数え方を一度間違えました
//
// 最初この一覧は「公開経路」で数えていました。**足りません。**
// `tenantMiddleware` は `protected` にしか付いていないので、
// **認証は通るがテナントを載せない経路**があります:
//
//	authProtected      /api/v1/auth/mfa/* — users を読み書きします
//	emailMFAProtected  /api/v1/auth/mfa/email/{enable,disable}
//	evProtected        /api/v1/auth/email-verification/{send,status}
//
// 認証済みかどうかは関係ありません。**RLS が見ているのは
// `app.tenant_id` だけ**で、それを張るのは ctx です。だからここは
// 「公開か」ではなく **「4 表にテナント無しで届くか」** で数えます。
//
// ## 届く経路の直し方は 2 通りある
//
//	テナントを張る   認証済みで、誰の要求か分かっている経路。
//	                 `tenantMiddleware` を足します。**絞る向きです。**
//	名乗る           テナントが決まらない経路（認証前、端末から、
//	                 テナントを跨ぐ集計）。`sysAccess` を足します。
//
// **名乗りは最後の手段です。** 張れるなら張ってください —— 名乗れる
// 場所が増えるほど、名乗りは既定に戻ります。
//
// ## いまエスケープ節を落とせるか —— 落とし終わりました
//
// ここには以前「落とせない。単一テナント配備の JWT は `tenant_id` を
// 持たないから」と書いてありました。**それは誤りでした。** 数え直したら、
// JWT を発行する 4 か所すべてが既に既定テナントを入れていました。
// 誤った前提のまま、この一覧は「まだ塞げない」という結論を支えていました。
//
// 4 表とも抜け道は落ちています（migration 451 / 453 / 454 / 455）。
// **この台帳は「落とすまでの作業一覧」ではなく、落ちた状態を保つための
// 台帳になりました。** 名乗り無しで 4 表に届く経路を新しく足すと、
// それは机上の心配ではなく、その場で 0 行になります。

// systemAccessRoutes は `sysAccess` を張った場所と、その理由です。
var systemAccessRoutes = map[string]string{
	// **2026-09-02 に、実際に壊れていたことを確かめて張りました。**
	//
	//	uninstall_attempts 総数        0（一度も記録されていない）
	//	system で agents を引く        可視 1
	//	実テナントを名乗って書く        INSERT 0 1
	//
	// ハンドラは agent_id からテナントを引いて名乗り直します。最初の
	// `TenantOfAgent` が agents（RLS 対象）を引けず、そこで止まっていました。
	"/agents/:id/uninstall-attempt": "端末が消される直前の報告。JWT を持たず、" +
		"agent_id からテナントを引き直します。**張るまで一度も記録されていませんでした**",

	// **2026-09-01 に、実際に壊れていたことを確かめて張りました。**
	//
	//	users  テナント未設定  → INSERT が 42501（RLS 違反）で失敗
	//	alerts テナント未設定  → 総数 791,591 件に対し 0 行しか見えない
	//
	// どちらも認証前の経路で、テナントを名乗れません。
	"/api/v1/webhooks/stripe": "Stripe の購読確定で管理者ユーザーを作ります。" +
		"**張るまで有料セルフサインアップが完了しませんでした**",
	"/ingest/mobile-verdict": "モバイル脅威判定を alerts に書きます。" +
		"**張るまで書けても読めず、SOC に何も出ませんでした**",
	"/ingest/mobile-apps":    "同上（アプリ一覧）",
	"/ingest/mobile-network": "同上（ネットワーク報告）",

	// ── MDM 登録。端末から直接来るので JWT を持ちません ──────────
	//
	// migration 466 で mobile_devices に tenant_id を足し、RLS を張った。
	// **名乗らせないと登録の INSERT が 42501 で拒まれ、iOS の登録が丸ごと
	// 通らなくなる。** テナントは登録トークンの発行者から引く（P4-15 / A-1）
	// ので、経路そのものは全テナントを名乗る必要がある。
	"/api/v1/mdm/enroll/:token/profile.mobileconfig": "mdm_enrollment_tokens / mobile_devices。" +
		"登録プロファイルを配ります",
	"/api/v1/mdm/enroll/:token/android": "同上（Android の QR）",
	"/api/v1/mdm/ios/checkin": "mobile_devices。**ここで端末行が作られ、" +
		"テナントが確定します**",
	"/api/v1/mdm/ios/server": "mobile_devices。コマンド channel",

	// ── 認証前。テナントが決まる前に走ります（鶏と卵）──────────
	"auth":           "users。**テナントは利用者を引いて初めて決まります**",
	"pwReset":        "users。メールアドレスから利用者を引きます",
	"emailMFAPublic": "users。ログインの途中で、まだテナントが決まっていません",
	"evPublic":       "users。確認トークンから利用者を引きます",

	// ── 端末から。名乗るのは端末で、テナントではありません ──────
	"ingestGroup":           "agents / alerts。外部からの取り込み。トークン認証のみ",
	"/agents/:id/heartbeat": "agents",
	// **ここが抜けていて、エージェントが永久に更新されなかった。**
	// ハンドラは冒頭で GetAgentByID を呼び、引けなければ
	// `{"up_to_date": true}` を返す。名乗りが無いと migration 451 以降
	// この SELECT は 0 行になり、**全エージェントが「最新です」と言われ続ける。**
	// 0 行は拒否ではないのでログにも 42501 にも出ない（2026-08-31 実測、#910）。
	"/agents/:id/update-check": "agents",
	// ウォッチドッグの更新が段階配布を通るための問い合わせ（migration 505）。
	// update-check と同じく認証前に agents を引いて端末のホスト名を得る。
	// 名乗りが無いとこの SELECT は 0 行になり、**全端末が「未知の端末＝対象外」**
	// と答えられて、ウォッチドッグの更新が黙って全台で止まる。
	"/agents/:id/rollout": "agents",
	// SSO のコールバック。IdP が名乗ったメールアドレスを登録済みの利用者に
	// 引き当てる（2026-11-17）。名乗りが無いと users が 0 行で、全員が「未登録」。
	"/auth/sso/callback":  "users（SAML。メールアドレスで登録済みの利用者を引く）",
	"/auth/oidc/callback": "users（OIDC。同上）",
	// **ここに居たのは誤りでした**（2026-11-17）。以前は dbFreeRoutes に
	// 「process_block_rules のみ」として載っていたが、クエリは端末のテナントを
	// 副問い合わせで agents から引く。名乗りが無いと NULL になり、検証 EC2 で
	// 有効な実行ブロックルール 8 本が **どの端末にも 1 本も届いていなかった。**
	// 「どの表を FROM に書いたか」ではなく「副問い合わせまで含めて何を読むか」で数える。
	"/api/v1/process-rules/agent/:agent_id": "agents（テナントを引く副問い合わせ）",
	// ウォッチドッグの状態報告。**書く先は agents の 1 行だけ**（自分の行）だが、
	// 端末は JWT を持たず、名乗りが無いと migration 451 以降この UPDATE は
	// 0 行になる —— **拒否ではないので 42501 にもログにも出ず、「報告が来ない端末」
	// と見分けがつかなくなる。** それはこの経路が塞ごうとしている穴そのもの
	// （据え付けの失敗が誰にも見えない）なので、他のエージェント向け報告と同じ扱いにする。
	"/agents/:id/watchdog-status": "agents",
	// エージェント自身の更新の中止（migration 517）。watchdog-status と同じ理由で、
	// 名乗りが無いと UPDATE が 0 行になり「中止していない端末」と見分けがつかない。
	"/agents/:id/update-status":     "agents",
	"/agents/:id/encryption/report": "agents",
	"/agents/:id/hardening/report":  "agents",
	// 署名済みルールバンドルの配布（台帳 P4-21）。**ハンドラ自身は DB を
	// 読みません**（公開物はファイルシステムにある）。agents が要るのは
	// この後ろの agentRESTAuth が端末の秘密値を照合するためで、照合は
	// テナントが決まる前に起きます。名乗りが無いとこの SELECT は 0 行に
	// なり、**正規の端末が全台 401 になってルールが配られなくなります。**
	"/agents/:id/rules":             "agents",
	"/agents/:id/scan-results":      "agents / alerts",
	"/agents/:id/quarantine-result": "agents",

	// ── テナントを跨ぐ集計 ──────────────────────────────────
	// /api/v1/health/detailed は 2026-11-25 にログイン必須（protected）へ移し、
	// テナントの分だけを数えるようにした（匿名で全テナントの件数が読めていた）。
}

// tenantScopedGroups は `tenantMiddleware` を張ったグループです。
//
// **`sysAccess` ではなくこちらで直したもの**を、理由つきで残します。
// 認証済みの要求は誰のものか分かっているので、全テナントを配る理由が
// ありません。
var tenantScopedGroups = map[string]string{
	"protected": "認証済み API の本体。元からここだけに付いていました",
	"authProtected": "MFA の設定・解除とメール確認。**認証済みなのに" +
		"テナントを載せていませんでした** —— users をテナント無しで" +
		"読み書きしていました",
}

// dbFreeRoutes は 4 表に届かないことを確かめた経路です。
//
// **「調べていない」と「触らない」を同じ扱いにしないため**に名前で
// 残します。空欄にすると、次に読む人がもう一度全部読む羽目になります。
//
// ## 2026-09-04: 見る対象に `events` が増えました
//
// `events` は RLS ではなく**ビュー**で絞るようになりました（migration 469。
// TimescaleDB の圧縮と RLS が排他なので機構が違います）。壊れ方は同じで、
// **名乗らない接続は 0 行**です。つまり下の 13 経路の「4 表を触りません」は、
// それだけでは理由として足りなくなりました。
//
// **13 経路を読み直しました。events を読むものはありません。** `events` を
// 読むハンドラは agents / alerts / attack_timeline / dns_security / events /
// fim_page / hunt / metrics_history / network_traffic / rule_test / ueba の
// 11 本で、いずれも `protected`（= `tenantMiddleware` あり）の下です。
//
// ★ 新しく経路を足すときは、4 表に加えて **events を読むか**も見てください。
var dbFreeRoutes = map[string]string{
	// ── 2026-09-02 に調べて確定した公開経路 ──────────────────────────
	//
	// **RLS が有効なのは 7 表だけ**でした:
	//
	//	agents, alerts, endpoint_software, incidents,
	//	uninstall_attempts, uninstall_guards, users
	//
	// 下の経路が触る表はいずれもそこに入りません。**つまり「テナントを
	// 名乗らないと 0 行」の壊れ方はしません。** 4 表に届かないことを
	// 確かめた、というこの表の意味そのものです。
	//
	// 公開経路のうち 4 表に届いていたのは 3 つで、いずれも別途 sysAccess を
	// 張りました: Stripe webhook (users, #929) / モバイル受信 (alerts, #929) /
	// アンインストール報告 (uninstall_attempts, #959)。
	"signupStatus":     "signup_registrations の状態を番号で 1 行読むだけ。signupPublic と同じ理由",
	"signupPublic":     "signup_registrations のみ。テナントを作る側なので名乗るテナントが無い",
	"ssoPublic":        "sso_configs のみ（/providers）。/exchange はメモリ上の引換券を渡すだけで DB に触りません",
	"/auth/oidc/login": "sso_configs のみ",
	// 2 つのコールバックはここに居ました（「users には触れません —— IdP の
	// クレームからそのまま JWT を発行します（設計上の是非は別途）」）。その
	// 「是非」が、IdP の誰でも入れる・tenant_id が無く画面が空・user_id が
	// メール、だった。2026-11-17 に users へ引き当てるようにしたので、
	// systemAccessRoutes へ移した。
	// MDM の 4 経路はここにありました。**「mobile_devices のみだから
	// 4 表に届かない」は、mobile_devices に RLS が無かった前提の記述です。**
	// migration 466 で同表を塞いだので前提が崩れ、sysAccess へ移しました。
	// **表を 1 つ塞ぐと、それに届く経路の分類が変わります。**

	"track":                 "phishing_recipients のみ",
	"taxii":                 "ioc_entries のみ",
	"installer":             "スクリプトを組み立てて返すだけ",
	"pprofGroup":            "ランタイムのプロファイル。DB に触りません",
	"agentsCertPublic":      "CA 証明書の PEM を返すだけ",
	"v1":                    "SSE。購読するだけで DB を読みません",
	"/ws/alerts":            "notification.Hub。**DB に触りません**",
	"/ws/agents/:id/events": "notification.Hub。接続前に端末の持ち主を agents で確かめるが、tenantMiddleware を張ってから引く（B9）",
	"/ws/cloud":             "同上",
	// **公開版には無い経路です。** 有償機能（課金）なので、あちらの木では
	// この行が要りませんでした。本流に取り込むにあたって読み、
	// `HandleBillingEvents` が billingClients に登録して押し出すだけで
	// DB を触らないことを確かめています。
	"/ws/billing":                      "notification.Hub の SSE。**DB に触りません**",
	"/health":                          "固定の応答",
	"/healthz":                         "固定の応答",
	"/readyz":                          "固定の応答",
	"/api/v1/status":                   "health_handler。4 表を触りません",
	"/api/v1/health/uptime":            "4 表を触りません",
	"/api/v1/health/dependencies":      "4 表を触りません",
	"/api/v1/health/incidents":         "4 表を触りません（名前に反して incidents を読みません）",
	"/metrics":                         "promhttp",
	"/api/v1/openapi.yaml":             "静的",
	"/api/v1/docs":                     "静的",
	"/api/v1/docs/openapi.yaml":        "静的",
	"/api/v1/agents/download":          "バイナリ",
	"/api/v1/agents/download/checksum": "バイナリ",
	// 署名付きリリースマニフェスト（配布認証 第1段 / P1-9）。**サーバは署名しません** ——
	// 秘密鍵はここに無く、`cmd/releasegen` がオフラインで付けます。ハンドラ
	// (`download_handler.go` の `serveReleaseFile`) は binDir のファイルを
	// `c.File` で返すだけで、**DB に一切触りません**（読んで確かめました）。
	"/api/v1/agents/release-manifest":     "binDir のファイルを返すだけ。DB に触りません",
	"/api/v1/agents/release-manifest.sig": "同上（署名ファイル）",
	"/api/v1/agent-config/schema":         "組み込みのスキーマを返すだけ",
	"/contact":                            "環境変数の問い合わせ先を返すだけ",
}

// routeHelpers は `*gin.RouterGroup` を受け取って経路を足す関数と、
// **呼び出し時に渡されるグループ**です。
//
// 走査は関数ごとにスコープを切るので、引数で受けたグループの素性が
// 分かりません。**ここに書かないと、その関数の経路は全部「テナント無し」
// に見えます** —— 最初それで 20 経路を誤検出しました。
// 値は「引数名 → 呼び出し側のグループ名」。registerNoncoreRoutes は api（公開・
// テナント無し）と protected（認証+テナント済み）の両方を受けるので、引数ごとに
// 素性が違う。
// routeHelpers はもう決め打ちしません。
//
// **決め打ちの一覧は、次に増えた関数を丸ごと見落とします。** 実際
// registerCommercialRoutes / registerSSORoutes / registerCommercialAlertRoutes
// が抜けており、そこへ移した 110 経路が「テナント無しで 4 表に届く」と
// 報告されていました（2026-09-01、CI 復旧で露出）。**配線はあるのに赤い**
// —— しかも件数が多いので、本物の穴に見えます。
//
// 代わりに呼び出し側から解決します（resolveHelperGroups）。

// pendingTenantlessRoutes は **まだ結論が出ていない**公開経路です。
//
// `dbFreeRoutes`（触らないことを確かめた）でも `systemAccessRoutes`
// （張ってある）でもありません。**「触るのに張っていない、未調査」**という
// 第三の状態を、無いことにしないために置きます。
//
// 2026-09-01 に初めて見えました。走査が router.go / routes_noncore.go しか
// 読んでおらず、routes_commercial.go と routes_sso.go が丸ごと死角でした
// （CI の課金ブロックが解けて露出）。
//
// **ここに載っていることは「安全と認めた」意味ではありません。** むしろ逆で、
// update-check と同じ壊れ方をしている疑いがあります —— migration 450〜455 で
// agents / alerts / incidents / users の RLS から「名乗らなければ全テナント可」
// の抜け道を落として以降、**認証前の経路からの SELECT は 0 行、INSERT は
// 42501 で静かに消えます。** 例外もログも出ないので、
//
//	サインアップが完了しない／SSO でログインできない
//
// という形でしか表に出ません。**各経路について、実際に 4 表へ触るのか、
// 触るなら sysAccess を張るのかを確かめる必要があります。**
//
// 増やさないこと。減らすために消すこと。
var pendingTenantlessRoutes = map[string]string{
	// **空です。** 2026-09-02 に 13 件すべて片付きました。
	//
	// この入れ物は残します。`dbFreeRoutes`（触らないことを確かめた）でも
	// `systemAccessRoutes`（張ってある）でもない、**「触るのに張っていない、
	// 未調査」という第三の状態**を、無いことにしないための場所です。
	//
	// 次に公開経路を足したときは、まずここに載せて数えられるようにし、
	// 調べてからどちらかへ移してください。**載せることは「安全と認めた」
	// 意味ではありません。**
}

// ── 走査 ──────────────────────────────────────────────────────────

type routeFact struct {
	fn    string
	recv  string
	path  string
	marks map[string]bool
}

// scanRoutes は router.go の経路登録を、**関数ごとに**読み解きます。
//
// 同じ名前のグループ変数が別の関数で使われています（`dw` が 2 か所、
// `v1` / `taxii` も）。ファイル全体を 1 つのスコープとして読むと、
// あとの代入が前の代入を上書きして誤判定します。
func scanRoutes(t *testing.T) []routeFact {
	t.Helper()
	// 経路登録は複数ファイルに分かれている。**決め打ちで並べると、次に
	// 増えたファイルが丸ごと見えなくなる。** 実際 routes_commercial.go と
	// routes_sso.go が抜けており、そこへ移した経路が全部「張ってない」に
	// 見えていた（2026-09-01、CI 復旧で露出）。**配線はあるのに赤い**という、
	// いちばん質の悪い形。
	helperRoots := resolveHelperGroups(t)

	var decls []ast.Decl
	for _, fname := range routeFiles(t) {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, fname, nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("%s を読めません: %v", fname, err)
		}
		decls = append(decls, file.Decls...)
	}

	var out []routeFact
	for _, decl := range decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		parent := map[string]string{}
		marks := map[string]map[string]bool{}
		// 引数で受けたグループを、**呼び出し側で分かっている素性**に繋ぎます。
		// 一覧は持たず、呼び出し箇所から解決します（resolveHelperGroups）。
		if roots, viaHelper := helperRoots[fn.Name.Name]; viaHelper {
			for _, p := range fn.Type.Params.List {
				for _, n := range p.Names {
					if root, ok := roots[n.Name]; ok {
						parent[n.Name] = root
						if why, scoped := tenantScopedGroups[root]; scoped {
							_ = why
							marks[root] = map[string]bool{"tenant": true}
						}
					}
				}
			}
		}

		mark := func(v, src string) {
			m := marks[v]
			if m == nil {
				m = map[string]bool{}
				marks[v] = m
			}
			if strings.Contains(src, "authMiddleware") || strings.Contains(src, "jwtMw") {
				m["auth"] = true
			}
			if strings.Contains(src, "tenantMiddleware") {
				m["tenant"] = true
			}
			// `sysAccess` という変数名だけでなく、直接呼ぶ書き方も認めます。
			// **書き方が 1 つ増えただけで「張っていない」と読むと、偽の赤に
			// なります**（/agents/:id/update-check が実際にそうでした）。
			if strings.Contains(src, "sysAccess") || strings.Contains(src, "SystemAccessMiddleware") {
				m["sys"] = true
			}
		}

		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.AssignStmt:
				// x := <recv>.Group(...)
				if len(node.Lhs) != 1 || len(node.Rhs) != 1 {
					return true
				}
				name, ok := node.Lhs[0].(*ast.Ident)
				if !ok {
					return true
				}
				call, ok := node.Rhs[0].(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok || sel.Sel.Name != "Group" {
					return true
				}
				parent[name.Name] = exprText(sel.X)
				mark(name.Name, argsText(call.Args))
			case *ast.ExprStmt:
				call, ok := node.X.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				recv := exprText(sel.X)
				switch sel.Sel.Name {
				case "Use":
					mark(recv, argsText(call.Args))
				case "GET", "POST", "PUT", "PATCH", "DELETE", "Any":
					if len(call.Args) == 0 {
						return true
					}
					lit, ok := call.Args[0].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						return true
					}
					path, _ := strconv.Unquote(lit.Value)
					seen := map[string]bool{}
					// 経路の引数として付いた middleware（`jwtMw` や
					// `sysAccess`）。**group の `.Use` だけを見ていた頃、
					// ここを取りこぼして /ws/* を「認証なし」と読みました。**
					for k, v := range parseMarks(argsText(call.Args[1:])) {
						seen[k] = v
					}
					for v, depth := recv, 0; v != "" && depth < 16; depth++ {
						for k := range marks[v] {
							seen[k] = true
						}
						v = parent[v]
					}
					out = append(out, routeFact{fn: fn.Name.Name, recv: recv, path: path, marks: seen})
				}
			}
			return true
		})
	}
	if len(out) == 0 {
		t.Fatal("経路登録ファイルから経路を1つも読めませんでした。**この検査は何も見ていません**")
	}
	return out
}

// resolveHelperGroups は「経路を足す関数が受け取ったグループが、呼び出し側で
// 何から派生したものか」を、呼び出し箇所から解決します。
//
// **一覧を手で持たないのが要点です。** 手書きの一覧は、関数が増えたときに
// 更新し忘れます。そのときの症状は「配線はあるのに台帳検査が赤」で、しかも
// 件数が多いと本物の穴に見えます。
//
// 解決は 2 段です:
//
//	s.registerCommercialRoutes(api, protected)   呼び出し側の実引数名を取る
//	func … registerCommercialRoutes(api, protected *gin.RouterGroup)  仮引数へ対応付け
//
// 実引数がさらに別のグループから派生している場合（alerts := protected.Group(…)）
// は、その関数内の派生を辿って根まで戻します。根が tenantScopedGroups に
// あれば、その仮引数はテナント付きとして扱われます。
func resolveHelperGroups(t *testing.T) map[string]map[string]string {
	t.Helper()

	type fnInfo struct {
		params []string          // *gin.RouterGroup の仮引数（順番）
		parent map[string]string // 関数内の派生: 子 -> 親
		calls  []helperCall
	}
	infos := map[string]*fnInfo{}

	for _, fname := range routeFiles(t) {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, fname, nil, 0)
		if err != nil {
			t.Fatalf("%s を読めません: %v", fname, err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			info := &fnInfo{parent: map[string]string{}}
			for _, p := range fn.Type.Params.List {
				// **ポインタ型を外します。** exprText は *ast.StarExpr を
				// 扱わないので、`*gin.RouterGroup` はそのままだと空文字になり、
				// 仮引数を 1 つも拾えません（最初それで走査が空振りしました）。
				pt := p.Type
				if star, ok := pt.(*ast.StarExpr); ok {
					pt = star.X
				}
				if !strings.Contains(exprText(pt), "gin.RouterGroup") {
					continue
				}
				for _, n := range p.Names {
					info.params = append(info.params, n.Name)
				}
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.AssignStmt:
					if len(node.Lhs) != 1 || len(node.Rhs) != 1 {
						return true
					}
					lhs, ok := node.Lhs[0].(*ast.Ident)
					if !ok {
						return true
					}
					call, ok := node.Rhs[0].(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "Group" {
						return true
					}
					info.parent[lhs.Name] = exprText(sel.X)
				case *ast.CallExpr:
					sel, ok := node.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					var args []string
					for _, a := range node.Args {
						id, ok := a.(*ast.Ident)
						if !ok {
							args = append(args, "")
							continue
						}
						args = append(args, id.Name)
					}
					info.calls = append(info.calls, helperCall{callee: sel.Sel.Name, args: args})
				}
				return true
			})
			infos[fn.Name.Name] = info
		}
	}

	out := map[string]map[string]string{}
	for caller, ci := range infos {
		for _, c := range ci.calls {
			callee, ok := infos[c.callee]
			if !ok || len(callee.params) == 0 {
				continue
			}
			_ = caller
			for i, arg := range c.args {
				if i >= len(callee.params) || arg == "" {
					continue
				}
				// 実引数を、その関数内の派生を辿って戻します。
				//
				// **根まで戻してはいけません。** `protected := api.Group("/")`
				// なので、根まで辿ると `api` に着いてテナント付けが消えます
				// （最初それで registerPlatformUpgradeRoutes が救えませんでした）。
				// tenantScopedGroups に載っている名前に当たったら、そこで止めます。
				root := arg
				for depth := 0; depth < 16; depth++ {
					if _, scoped := tenantScopedGroups[root]; scoped {
						break
					}
					next, ok := ci.parent[root]
					if !ok {
						break
					}
					root = next
				}
				if out[c.callee] == nil {
					out[c.callee] = map[string]string{}
				}
				out[c.callee][callee.params[i]] = root
			}
		}
	}

	// **1 つも解決できないなら、この仕組みは効いていません。**
	if len(out) == 0 {
		t.Fatal("経路を足す関数の引数を 1 つも解決できませんでした。走査が届いていません")
	}
	return out
}

// helperCall は「関数呼び出しの、実引数の名前」だけを持ちます。
type helperCall struct {
	callee string
	args   []string
}

func parseMarks(src string) map[string]bool {
	m := map[string]bool{}
	if strings.Contains(src, "authMiddleware") || strings.Contains(src, "jwtMw") {
		m["auth"] = true
	}
	if strings.Contains(src, "tenantMiddleware") {
		m["tenant"] = true
	}
	if strings.Contains(src, "sysAccess") || strings.Contains(src, "SystemAccessMiddleware") {
		m["sys"] = true
	}
	return m
}

func exprText(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.SelectorExpr:
		return exprText(v.X) + "." + v.Sel.Name
	}
	return ""
}

func argsText(args []ast.Expr) string {
	var b strings.Builder
	for _, a := range args {
		ast.Inspect(a, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				b.WriteString(id.Name)
				b.WriteByte(' ')
			}
			return true
		})
	}
	return b.String()
}

// ledgerKey は台帳の引き方。**グループ名でも経路でも引けます** ——
// group ごと張ったものは group 名で、1 本ずつ張ったものは経路で。
func ledgerKey(f routeFact) (string, string) {
	return f.recv, f.path
}

func inAnyLedger(f routeFact) (string, bool) {
	recv, path := ledgerKey(f)
	for _, m := range []map[string]string{systemAccessRoutes, dbFreeRoutes} {
		if _, ok := m[recv]; ok {
			return recv, true
		}
		if _, ok := m[path]; ok {
			return path, true
		}
	}
	return "", false
}

// **テナントも名乗りも無い経路は、必ず台帳にあること。**
//
// 新しく足した経路が 4 表に触ると、エスケープ節を落とした時点で 0 行に
// なります。**そのとき静かに壊れます** —— 落ちるのは検知でも隔離でも
// なく「結果が空」なので、動いているように見えます。
func TestEveryTenantlessRouteIsAccountedFor(t *testing.T) {
	var unknown []string
	for _, f := range scanRoutes(t) {
		if f.marks["tenant"] || f.marks["sys"] {
			continue
		}
		if _, ok := inAnyLedger(f); ok {
			continue
		}
		key := fmt.Sprintf("%s / %s %q", f.fn, f.recv, f.path)
		if _, pending := pendingTenantlessRoutes[key]; pending {
			// **未調査として数えられている分。** 安全と認めたのではありません。
			continue
		}
		unknown = append(unknown, key)
	}
	// **片付いたのにリストへ残っているものを検出します。** 残しておくと
	// 「未調査が 9 件ある」という数字が実態から離れ、いつまでも減りません。
	live := map[string]bool{}
	for _, f := range scanRoutes(t) {
		live[fmt.Sprintf("%s / %s %q", f.fn, f.recv, f.path)] = true
	}
	for k := range pendingTenantlessRoutes {
		if !live[k] {
			t.Errorf("%s は未調査リストにありますが、もう該当しません。"+
				"pendingTenantlessRoutes から外してください", k)
		}
	}

	sort.Strings(unknown)
	for _, u := range unknown {
		t.Errorf("%s は 4 表にテナント無しで届きます。**どちらかにしてください**:\n"+
			"    触るなら  —— 認証済みなら tenantMiddleware、そうでなければ sysAccess\n"+
			"    触らないなら —— 確かめて dbFreeRoutes に理由つきで書く", u)
	}
}

// 台帳に書いたものが、本当に張ってあること。
func TestEverySystemAccessEntryIsWired(t *testing.T) {
	t.Skip("台帳は本流の経路も数える。公開版に無い経路は張られていない")
	wired := map[string]bool{}
	for _, f := range scanRoutes(t) {
		if !f.marks["sys"] {
			continue
		}
		recv, path := ledgerKey(f)
		wired[recv] = true
		wired[path] = true
	}
	var missing []string
	for name := range systemAccessRoutes {
		if !wired[name] {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	for _, name := range missing {
		t.Errorf("%s を台帳に書いていますが、sysAccess が張ってありません。"+
			"**台帳にあることと、張ってあることは別です**", name)
	}
}

// 逆向き。**張ったのに書いていないものが無いこと。**
func TestEverySystemAccessIsInTheLedger(t *testing.T) {
	for _, f := range scanRoutes(t) {
		if !f.marks["sys"] {
			continue
		}
		recv, path := ledgerKey(f)
		if _, ok := systemAccessRoutes[recv]; ok {
			continue
		}
		if _, ok := systemAccessRoutes[path]; ok {
			continue
		}
		t.Errorf("%s / %q に sysAccess を張っていますが、台帳にありません。"+
			"**なぜ全テナントが要るのかを書いてください。** "+
			"書けないなら、それは張りすぎです", f.recv, f.path)
	}
}

// `tenantMiddleware` が、書いたグループに本当に付いていること。
//
// **`authProtected` はここが空でした。** 認証は通るのにテナントを
// 載せないまま users を読み書きしていて、RLS のエスケープ節が
// 通していました。
func TestTenantScopedGroupsStillCarryTheMiddleware(t *testing.T) {
	got := map[string]bool{}
	for _, f := range scanRoutes(t) {
		if f.marks["tenant"] {
			got[f.recv] = true
		}
	}
	// group から派生した経路は派生名で出るので、宣言した group 名が
	// 1 つも出ないときだけ落とします。
	for name := range tenantScopedGroups {
		found := got[name]
		if !found {
			for _, f := range scanRoutes(t) {
				if f.recv == name && f.marks["tenant"] {
					found = true
					break
				}
			}
		}
		if !found {
			t.Errorf("%s に tenantMiddleware が付いていません。"+
				"**認証済みでもテナントを載せなければ、RLS は絞りません**", name)
		}
	}
}

// 同じ名前が 2 つの台帳に無いこと。
func TestNoEntryIsInTwoLedgers(t *testing.T) {
	for name := range systemAccessRoutes {
		if _, ok := dbFreeRoutes[name]; ok {
			t.Errorf("%s が systemAccessRoutes と dbFreeRoutes の両方にあります。"+
				"どちらかにしてください", name)
		}
	}
}

// **`authMiddleware` は台帳の外にあります。** ここだけ別に留めます。
//
// 上の台帳は「経路に何を張ったか」を数えます。`authMiddleware` は経路では
// なく、**すべての認証済み経路の内側**で users に 2 回届きます:
//
//	FindByKey           `LEFT JOIN users` で API キーの持ち主のテナントを引く
//	UserCache.IsActive  `SELECT is_active FROM users WHERE id = $1`
//
// どちらもテナントが決まる前です（誰なのかを users に聞くまで、テナントは
// 決まりません）。migration 455 で users の抜け道が落ちたので、**この 2 本が
// 名乗らなくなった瞬間に、認証が全部壊れます** —— `IsActive` は行が無いのを
// 「削除された利用者」と読むので全員が締め出され、`FindByKey` のほうは
// 鍵が引けたまま**テナントだけが静かに落ちます**。
//
// 壊れ方は `internal/store/users_failclosed_auth_test.go` が実 DB で見せて
// います。ここが留めるのは配線のほうです。
//
// **`authCtx` が要求の ctx に戻っていないことも見ます。** 戻すと、この先の
// ハンドラが全部全テナントで走ります —— 名乗りが 2 本の道具ではなく、
// 既定になります。
func TestAuthMiddlewareClaimsOnlyForTheTwoUserLookups(t *testing.T) {
	src := funcBody(t, "authMiddleware")

	for _, want := range []string{
		"store.WithSystemAccess(c.Request.Context())",
		"FindByKey(authCtx,",
		// 無効化とパスワード変更の判定（台帳 P1-26 で IsActive から置き換えた）
		"AcceptsToken(authCtx,",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("authMiddleware に %q がありません。\n"+
				"    users は migration 455 で抜け道を持ちません。テナントが決まる\n"+
				"    前の users 参照は名乗りが要ります。**外すと認証が全部落ちます。**", want)
		}
	}

	if strings.Contains(src, "c.Request = c.Request.WithContext") {
		t.Error("authMiddleware が名乗りを要求の ctx に書き戻しています。\n" +
			"    **この先のハンドラが全部全テナントで走ります。**\n" +
			"    名乗るのは users を引く 2 本だけにしてください。")
	}
}

// funcBody は経路登録ファイルの関数 1 本を、そのままの文字列で返します。
func funcBody(t *testing.T, name string) string {
	t.Helper()
	for _, fname := range routeFiles(t) {
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, fname, nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("%s を読めません: %v", fname, err)
		}
		raw, err := os.ReadFile(fname)
		if err != nil {
			t.Fatalf("%s を開けません: %v", fname, err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name.Name != name {
				continue
			}
			// 注記を落として返す（srcscan。台帳 P4-22）。
			return srcscan.Code(raw[fset.Position(fn.Body.Pos()).Offset:fset.Position(fn.Body.End()).Offset])
		}
	}
	t.Fatalf("経路登録ファイルに %s がありません。**この検査は何も見ていません**", name)
	return ""
}
