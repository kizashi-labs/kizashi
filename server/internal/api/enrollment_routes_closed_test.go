package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/api/handlers"
)

// REST の登録申請は、閉じたまま戻さないこと。
//
// **テナントを跨いで効いていました（2026-12-10 に閉じた。#2377 とその続き）。**
//
//   - POST /api/v1/enrollment/request は認証が無く、申請がどの顧客のものかを
//     決める手がかりが無い。そこへ enrollment_rules（テナントの列が無い）の
//     有効な全行を当て、合えば agents の行を作って agent_id を返していた
//   - /admin/enrollment/rules の一覧・作成・削除もテナントで絞っておらず、
//     ある顧客の管理者のルールが全顧客の申請に効き、他社のルールを消せた
//   - /admin/enrollment/requests の一覧・承認・却下も同じ。表
//     agent_enrollment_requests にテナントの列が無く、承認は tenant_id の無い
//     agents の行（last_seen も NULL）を作っていた（台帳 P1-17 の穴の材料）
//   - 呼ぶ者は居なかった。`edr-agent --enroll` は gRPC の Enroll を使う。
//     検証 EC2 では両表とも 0 行だった（2026-12-10）
//
// 戻すなら、先に「認証の無い申請のテナントをどう決めるか」が要る。
// それを作らずに経路だけを戻すと、元の穴がそのまま戻る。

// closedEnrollmentRoutes は、登録されていてはいけない経路です。
var closedEnrollmentRoutes = []struct{ method, path string }{
	{http.MethodPost, "/api/v1/enrollment/request"},
	{http.MethodGet, "/api/v1/admin/enrollment/rules"},
	{http.MethodPost, "/api/v1/admin/enrollment/rules"},
	{http.MethodDelete, "/api/v1/admin/enrollment/rules/:id"},
	{http.MethodGet, "/api/v1/admin/enrollment/requests"},
	{http.MethodPost, "/api/v1/admin/enrollment/requests/:id/approve"},
	{http.MethodPost, "/api/v1/admin/enrollment/requests/:id/deny"},
}

func TestEnrollmentRESTRoutesAreNotRouted(t *testing.T) {
	h := fullHandlers()
	h.auth = &handlers.AuthHandler{JWTSecret: "enrollment-closed-test-secret"}
	s := NewServer(h, nil, nil, nil, nil)

	routes := s.router.Routes()
	// 前提: 経路の一覧が取れていること。取れていなければ、下の「無い」は
	// 何も言っていない。
	if len(routes) < 100 {
		t.Fatalf("登録された経路が %d 本しかありません。fullHandlers が崩れています", len(routes))
	}
	registered := map[string]bool{}
	for _, r := range routes {
		registered[r.Method+" "+r.Path] = true
		if strings.HasPrefix(r.Path, "/api/v1/admin/enrollment/") {
			t.Errorf("%s %s: /admin/enrollment/ の下に経路があります。"+
				"テナントを決められない REST の登録申請を扱う口です", r.Method, r.Path)
		}
	}
	for _, r := range closedEnrollmentRoutes {
		if registered[r.method+" "+r.path] {
			t.Errorf("%s %s が戻っています。テナントを跨いで登録を承認していた経路です", r.method, r.path)
		}
	}

	// 叩いて 404 であることも見る（認証の手前で 401 になる形でも「在る」）。
	req := httptest.NewRequest(http.MethodPost, "/api/v1/enrollment/request",
		strings.NewReader(`{"hostname":"WS-1","ip_address":"10.0.0.1","os_type":"linux","machine_id":"m-1"}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.router.ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("POST /api/v1/enrollment/request = %d、want 404: %s", w.Code, w.Body.String())
	}
}

// ハンドラが戻っていないこと。経路を閉じても、ハンドラが残っていれば
// 別の登録から呼べてしまう。
func TestEnrollmentRESTHandlerIsGone(t *testing.T) {
	if _, err := os.Stat("handlers/enrollment_handler.go"); err == nil {
		t.Error("handlers/enrollment_handler.go が戻っています。REST の登録申請は閉じました")
	} else if !os.IsNotExist(err) {
		t.Fatalf("stat: %v", err)
	}
}
