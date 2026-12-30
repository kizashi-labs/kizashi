package api

// registerRoutes をフルに通すためのハンドラ一式。
//
// registerRoutes には `if s.handlers.X != nil` のガードが 295 箇所あり、nil の
// ままだと対応するルート登録がまるごとスキップされる。全フィールドをゼロ値の
// 実体で埋めることで、登録経路を最後まで実行し「二重登録が無いか」を全ルートに
// ついて検証できる。
//
// このファイルは Handlers 構造体の全フィールドを列挙している。フィールドが
// 増減したらコンパイルエラーにはならないが、TestHandlers_AllFieldsPopulated が
// 検出する。
//
// ハンドラの中身は空で構わない。ルート登録はメソッド値を取るだけで呼び出さない
// ため、ゼロ値でも登録は成立する。

import (
	"reflect"
	"testing"

	"github.com/edr-platform/server/internal/api/handlers"
	"github.com/edr-platform/server/internal/ml"
)

// fullHandlers は全フィールドを非 nil で埋めた Handlers を返す。
func fullHandlers() *Handlers {
	return &Handlers{
		commercialHandlers: commercialFixture(),
		noncoreHandlers:    noncoreFixture(),
		agents:             &handlers.AgentHandler{},
		alerts:             &handlers.AlertHandler{},
		events:             &handlers.EventHandler{},
		auth:               &handlers.AuthHandler{},
		settings:           &handlers.SettingsHandler{},
		users:              &handlers.UsersHandler{},
		ingest:             &handlers.IngestHandler{},
		download:           &handlers.DownloadHandler{},
		sessions:           &handlers.SessionHandler{},
		emailMFA:           &handlers.EmailMFAHandler{},
		passwordPolicy:     &handlers.PasswordPolicyHandler{},
		passwordReset:      &handlers.PasswordResetHandler{},
		agentRules:         &handlers.AgentRulesHandler{},
		WebSocket:          &handlers.WebSocketHandler{},
		Docs:               &handlers.DocsHandler{},
		Dashboard:          &handlers.DashboardHandler{},
		Installer:          &handlers.InstallerHandler{},
		Cert:               &handlers.CertHandler{},
		AlertAction:        &handlers.AlertActionHandler{},
		EmailVerify:        &handlers.EmailVerificationHandler{},
		UserPreferences:    &handlers.UserPreferencesHandler{},
		DetailedHealth:     &handlers.DetailedHealthHandler{},
		AgentConfig:        &handlers.AgentConfigHandler{},
		DashboardStats:     &handlers.DashboardStatsHandler{},
		Session:            &handlers.SessionHandler{},
		PasswordPolicy:     &handlers.PasswordPolicyHandler{},
		MLAnalytics:        &ml.MLHandler{},
		Health:             &handlers.HealthHandler{},
		System:             &handlers.SystemHandler{},
		OpsReport:          &handlers.OpsReportHandler{},
		UserProfile:        &handlers.UserProfileHandler{},
	}
}

// TestHandlers_AllFieldsPopulated は fullHandlers が Handlers の全フィールドを
// 埋めていることを見る。
//
// Handlers にフィールドが増えたとき fullHandlers への追記を忘れても
// コンパイルエラーにはならず、そのハンドラのルート登録が黙ってスキップされる
// (registerRoutes の nil ガードに掛かる)。結果としてルータのテストが
// 「登録が通った」と報告しながら実際には検証していない状態になるため、
// リフレクションで取りこぼしを検出する。
func TestHandlers_AllFieldsPopulated(t *testing.T) {
	v := reflect.ValueOf(fullHandlers()).Elem()
	typ := v.Type()

	var missing []string
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		if f.Kind() != reflect.Ptr {
			continue
		}
		if f.IsNil() {
			missing = append(missing, typ.Field(i).Name)
		}
	}
	if len(missing) > 0 {
		t.Errorf("fullHandlers が埋めていないフィールドがある (%d 件): %v\n"+
			"router_handlers_fixture_test.go に追記すること", len(missing), missing)
	}
}
