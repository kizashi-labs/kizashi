package api

import (
	"net/http"
	"net/http/httptest"
	"sort"
	"testing"

	"github.com/gin-gonic/gin"
)

// **バックアップの 4 経路はプラットフォーム運用者に限定されていなければ
// なりません。**
//
// 実測（2026-09-06、検証EC2）: テナントが 3 件あり、それぞれに admin が
// いました。`/api/v1/admin/backups/:name/download` は `c.File()` で全
// テナント分を含む生の pg_dump を配ります。守っていたのは
// `adminMiddleware()` ——**テナント内の role しか見ないゲート**だったので、
// 他テナントの admin でも通る粒度になっていました。
//
// **訂正（2026-09-07）**: 当初「他テナントの admin 2 人が全部取得できました」
// と書きましたが、**その 2 人は `is_active = false`** で、
// `store.GetUserByEmail` の `is_active = true` の絞りによりトークンを取得
// できません。守っていたのはこのゲートではなく有効フラグでした。
//
// この経路は DB 側の分離（RLS / ビュー / edr_app の最小権限）を**すべて
// 迂回します**。クエリではなくファイルを配るからです。止められるのは
// 経路の手前だけなので、ここで確かめます。
//
// 検査は 3 方向から見ます。**1 方向だけだと、判定を潰す変更が緑のまま
// 通ります。**
//
//	弾かなすぎ  他テナントの admin が 403 になるか
//	弾きすぎ    既定テナントの admin は通るか（今の運用を壊していないか）
//	分類漏れ    4 経路すべてに張られているか

// 守る対象。**増えたら足してください** —— 名前で挙げているので、
// 新しいハンドラは黙って素通りします。
// **セレクタ全体で挙げます。** `List` / `Create` / `Delete` は他の多くの
// ハンドラも持つ名前なので、末尾だけを鍵にすると別のハンドラの登録を
// 見てしまい、バックアップ経路が無防備でも緑になります。
var backupHandlerNames = []string{
	"s.handlers.Backup.List",
	"s.handlers.Backup.Create",
	"s.handlers.Backup.Delete",
	"s.handlers.Backup.Download",
	"s.handlers.Backup.Verify",
	// 設定バックアップ（`/admin/backup`、単数）も同じ粒度です。
	// `sso_configs.client_secret` / `siem_targets.token` /
	// `webhook_targets.url` をテナント絞り込みなしで出し、
	// `RestoreBackup` はそれを書き戻します。
	"s.handlers.ConfigBackup.CreateBackup",
	"s.handlers.ConfigBackup.RestoreBackup",
	"s.handlers.ConfigBackup.ListBackups",
}

// ─── 分類漏れ ────────────────────────────────────────────────────────
//
// **`DELETE` だけ漏れる**のがいちばんありそうな形で、しかも漏れても
// 普段は誰も気づきません。4 経路を名前で列挙して全部見ます。
func TestBackupRoutesAreGatedByPlatformOperator(t *testing.T) {
	t.Skip("公開版にバックアップの経路は無い")
	g := scanRouterGroups(t, backupHandlerNames)

	var missing []string
	groups := map[string]bool{}
	for _, h := range backupHandlerNames {
		grp, found := g.registeredOn[h]
		if !found {
			t.Errorf("`%s` の登録が見つかりません。**経路が消えたか、"+
				"この走査から外れました**", h)
			continue
		}
		groups[grp] = true
		if !gatedBy(g, grp, "platformOperatorMiddleware") {
			missing = append(missing, h+" ("+grp+")")
		}
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Errorf("%s が platformOperatorMiddleware で守られていません。"+
			"**このダンプには全テナント分のテレメトリと、webhook URL / API キー / "+
			"uninstall_guards の salt が平文で入ります**", m)
	}

	// **adminMiddleware に戻す変更を落とします。** テナント内 role だけの
	// ゲートは、この経路には粒度が足りません。
	var names []string
	for grp := range groups {
		names = append(names, grp)
	}
	sort.Strings(names)
	for _, grp := range names {
		if gatedBy(g, grp, "adminMiddleware") && !gatedBy(g, grp, "platformOperatorMiddleware") {
			t.Errorf("%s が adminMiddleware() だけで守られています。"+
				"**テナント内の role しか見ないので、他テナントの admin が通ります**", grp)
		}
	}
}

// ─── 弾かなすぎ / 弾きすぎ ───────────────────────────────────────────
//
// 判定そのものを合成入力で見ます。経路の木がいま緑でも、**判定が働くこと
// はここでしか確かめられません。**
func TestPlatformOperatorMiddlewareDecides(t *testing.T) {
	const otherTenant = "11111111-1111-1111-1111-111111111111"

	cases := []struct {
		name     string
		role     any
		tenant   any
		wantCode int
		why      string
	}{
		{
			name: "既定テナントの admin は通る", role: "admin", tenant: DefaultPlatformTenantID,
			wantCode: http.StatusOK,
			why: "**単一テナント配備の運用者がここにいます。** 弾くと " +
				"今日動いているバックアップ運用が止まります",
		},
		{
			name: "他テナントの admin は弾く", role: "admin", tenant: otherTenant,
			wantCode: http.StatusForbidden,
			why:      "**これがこの修正の目的です。** 通ると全テナント分のダンプが出ます",
		},
		{
			name: "既定テナントの analyst は弾く", role: "analyst", tenant: DefaultPlatformTenantID,
			wantCode: http.StatusForbidden,
			why:      "role の判定が消えています",
		},
		{
			name: "既定テナントの viewer は弾く", role: "viewer", tenant: DefaultPlatformTenantID,
			wantCode: http.StatusForbidden,
			why:      "閲覧専用がダンプを取れてはいけません",
		},
		{
			name: "APIキー認証は弾く", role: "api_key", tenant: DefaultPlatformTenantID,
			wantCode: http.StatusForbidden,
			why:      "router.go は APIキーに role=api_key を置きます",
		},
		{
			name: "tenant_id が空なら弾く", role: "admin", tenant: "",
			wantCode: http.StatusForbidden,
			why: "**閉める側に倒します。** トークン発行経路はすべてテナントを" +
				"埋めているので、空で届くのは想定外です",
		},
		{
			name: "tenant_id が無いなら弾く", role: "admin", tenant: nil,
			wantCode: http.StatusForbidden,
			why:      "認証ミドルウェアを通っていない要求を通してはいけません",
		},
		{
			name: "role が無いなら弾く", role: nil, tenant: DefaultPlatformTenantID,
			wantCode: http.StatusForbidden,
			why:      "認証ミドルウェアを通っていない要求を通してはいけません",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := runPlatformOperatorGate(t, tc.role, tc.tenant)
			if got != tc.wantCode {
				t.Errorf("status=%d want=%d — %s", got, tc.wantCode, tc.why)
			}
		})
	}
}

// **テナント件数で判定していないことを確かめます。**
//
// 「テナントが 1 つのときだけ許可」という実装は一見同じ意味に見えますが、
// 検証EC2 は既に 3 件あるので、その形だと**既定テナントの運用者まで
// 今日この瞬間から弾かれます**。判定材料はテナント件数ではなく
// 「この admin はプラットフォーム運用者か」でなければなりません。
//
// ここでは、既定テナント以外のテナントが存在しても既定テナントの admin が
// 通ることを見ています。件数に落ちた実装はこれで落ちます。
func TestTheGateDoesNotDependOnTheNumberOfTenants(t *testing.T) {
	if code := runPlatformOperatorGate(t, "admin", DefaultPlatformTenantID); code != http.StatusOK {
		t.Errorf("既定テナントの admin が status=%d で弾かれました。"+
			"**テナント件数を判定材料にすると、テナントが 2 件以上ある配備で"+
			"運用者ごと閉まります**", code)
	}
}

// 運用者のテナントが既定テナントでない配備のための上書き。
func TestPlatformTenantIDCanBeOverridden(t *testing.T) {
	const custom = "22222222-2222-2222-2222-222222222222"
	t.Setenv("PLATFORM_TENANT_ID", custom)

	if code := runPlatformOperatorGate(t, "admin", custom); code != http.StatusOK {
		t.Errorf("PLATFORM_TENANT_ID で指定したテナントの admin が status=%d で"+
			"弾かれました。**上書きが効いていません**", code)
	}
	if code := runPlatformOperatorGate(t, "admin", DefaultPlatformTenantID); code != http.StatusForbidden {
		t.Errorf("上書きしたのに既定テナントの admin が status=%d で通りました。"+
			"**上書きが加算になっていて、運用者が 2 テナントに増えています**", code)
	}
}

func TestPlatformTenantIDFallsBackToTheDefaultTenant(t *testing.T) {
	t.Setenv("PLATFORM_TENANT_ID", "   ")
	if got := platformTenantID(); got != DefaultPlatformTenantID {
		t.Errorf("空白だけの上書きで %q を返しました。**既定テナントに"+
			"戻らないと、誰も運用者になれません**", got)
	}
}

// runPlatformOperatorGate はミドルウェアだけを通した結果の HTTP status を返します。
func runPlatformOperatorGate(t *testing.T, role, tenant any) int {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(func(c *gin.Context) {
		if role != nil {
			c.Set("user_role", role)
		}
		if tenant != nil {
			c.Set("tenant_id", tenant)
		}
		c.Next()
	})
	r.Use(platformOperatorMiddleware())
	r.GET("/probe", func(c *gin.Context) { c.Status(http.StatusOK) })

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/probe", nil)
	r.ServeHTTP(w, req)
	return w.Code
}
