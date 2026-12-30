package api

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// **配備全体に効く設定は、プラットフォーム運用者だけが変えられること。**
//
// 以下の表はテナント列を持たず、全テナントで 1 つを共有します。守っていたのは
// `adminMiddleware()` —— **どのテナントの admin かを見ないゲート** —— だけ
// だったので、テナントを 2 つ以上持つ配備では、どの会社の管理者でも
//
//	tenants          全テナントの作成・変更・削除
//	sso_configs      全員のログイン先の IdP（client_secret を含む）
//	ldap_configs     bind パスワード
//	license_info     ライセンスの有効化・リセット、AI への送信の同意
//	system_settings  保守モード（全テナントを止める）
//	system_updates   プラットフォーム自体の更新の承認
//	agent_versions   全テナントの端末への更新の配布
//	rbac_roles       全テナント共通の役割→権限の対応
//	feature_flags / password_policies / settings（登録トークン）
//	mdm_integrations APNs 証明書・ABM・AE の資格情報
//
// を変えられました（台帳 P1-4「残」の 1 番）。テナント列を足すのではなく、
// 経路を運用者に限るのが正しい直し方です —— そもそも 1 つしか無いものなので。
//
// 単一テナント配備では運用者は既定テナントの admin なので、今の運用は
// 変わりません（判定そのものは backup_routes_platform_operator_test.go が見ます）。

var platformWideHandlerNames = []string{
	"s.handlers.tenants.List",
	"s.handlers.tenants.Create",
	"s.handlers.tenants.Update",
	"s.handlers.tenants.Delete",
	"s.handlers.MultiTenant.ListTenants",
	"s.handlers.MultiTenant.CreateTenant",
	"s.handlers.MultiTenant.UpdateTenant",
	"s.handlers.MultiTenant.DeleteTenant",
	"s.handlers.MultiTenant.UpdateQuota",
	"s.handlers.sso.ListConfigs",
	"s.handlers.sso.CreateConfig",
	"s.handlers.sso.UpdateConfig",
	"s.handlers.sso.DeleteConfig",
	"s.handlers.LDAP.GetConfig",
	"s.handlers.LDAP.SaveConfig",
	"s.handlers.LDAP.SyncUsers",
	"s.handlers.License.ActivateLicense",
	"s.handlers.License.ResetLicense",
	"s.handlers.License.PutAIOptIn",
	"s.handlers.SystemSettings.BulkUpdate",
	"s.handlers.SystemSettings.Update",
	"s.handlers.SystemUpdates.ApproveSystemUpdate",
	"s.handlers.SystemUpdates.UpdateSystemUpdateSettings",
	"s.handlers.AutoUpdate.RegisterVersion",
	"s.handlers.AutoUpdate.SavePolicy",
	"s.handlers.AutoUpdate.TriggerAll",
	"s.handlers.PlatformUpgrade.CreateUpgradePackage",
	"s.handlers.PlatformUpgrade.CreateSchedule",
	"s.handlers.DataRetention.ListPolicies",
	"s.handlers.DataRetention.PurgePreview",
	"s.handlers.DataRetention.Purge",
	"s.handlers.DataRetention.UpdatePolicy",
	"s.handlers.RBAC.CreateRole",
	"s.handlers.RBAC.UpdatePermissions",
	"s.handlers.FeatureFlag.Create",
	"s.handlers.FeatureFlag.Toggle",
	"s.handlers.PasswordPolicy.Update",
	"s.handlers.settings.Update",
	"s.handlers.settings.RegenerateToken",
	// mdm_integrations: 種類ごとに配備全体で 1 行の APNs / ABM / AE の資格情報
	"s.handlers.MDMIntegration.List",
	"s.handlers.MDMIntegration.Update",
	"s.handlers.MDMIntegration.UploadCredentials",
	"s.handlers.MDMIntegration.Sync",
}

func TestPlatformWideSettingsAreGatedByPlatformOperator(t *testing.T) {
	t.Skip("公開版にテナント管理などの全体設定の経路は無い")
	g := scanRouterGroups(t, platformWideHandlerNames)

	var missing []string
	groups := map[string]bool{}
	for _, h := range platformWideHandlerNames {
		grp, found := g.registeredOn[h]
		if !found {
			t.Errorf("`%s` の登録が見つかりません。**経路が消えたか、この走査から外れました**", h)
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
			"**配備全体の設定なので、他テナントの admin が全テナントに効く変更を出せます**", m)
	}

	// 走査はグループを**変数名**で引きます。同じ名前のグループが別の場所にあると、
	// そちらのミドルウェアを借りて緑になります（`admin` は 20 か所ある）。
	// ここで見るグループは 1 か所でしか作られていないことを確かめます。
	src := allNonTestSources(t)
	for grp := range groups {
		re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(grp) + ` :?= \w+\.Group\(`)
		if n := len(re.FindAllString(src, -1)); n != 1 {
			t.Errorf("グループ変数 `%s` が %d か所で作られています。**走査が別のグループの"+
				"ミドルウェアを見てしまう**ので、固有の名前にしてください", grp, n)
		}
	}
}

func allNonTestSources(t *testing.T) string {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("internal/api を読めません: %v", err)
	}
	var b strings.Builder
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("%s を読めません: %v", name, err)
		}
		b.WriteString(srcscan.Code(data)) // 注記を落とす（台帳 P4-22）
		b.WriteByte('\n')
	}
	return b.String()
}
