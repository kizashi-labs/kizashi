package middleware

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/edr-platform/server/internal/store"
)

type fakeTokenLookup struct {
	st  store.AgentTokenState
	err error
}

func (f fakeTokenLookup) AgentRESTTokenState(context.Context, string) (store.AgentTokenState, error) {
	return f.st, f.err
}

// 初回提示の記録は、この fake では数えません。記録されることは
// internal/api の DB 付きテスト（提示 → 以後 401）が実スキーマで見ています。
func (f fakeTokenLookup) MarkAgentRESTTokenUsed(context.Context, string) error { return nil }

func runAgentAuth(t *testing.T, lookup AgentTokenLookup, mode AgentRESTAuthMode) (int, bool) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	reached := false
	r.POST("/agents/:id/heartbeat", AgentRESTAuth(lookup, mode), func(c *gin.Context) {
		reached = true
		c.Status(http.StatusOK)
	})
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/agents/11111111-1111-1111-1111-111111111111/heartbeat", nil))
	return w.Code, reached
}

// 照合ができないときは通さない。通すと、DB が揺れた瞬間が抜け穴になる。
func TestAgentRESTAuth_LookupErrorFailsClosed(t *testing.T) {
	for _, mode := range []AgentRESTAuthMode{AgentRESTAuthEnforce, AgentRESTAuthMigrate} {
		code, reached := runAgentAuth(t, fakeTokenLookup{err: errors.New("db down")}, mode)
		if reached || code != http.StatusServiceUnavailable {
			t.Errorf("%s: 照合に失敗したのに通った (status=%d reached=%v)", mode, code, reached)
		}
	}
}

// 結線漏れ（store が無い）も通さない。
func TestAgentRESTAuth_NilLookupFailsClosed(t *testing.T) {
	code, reached := runAgentAuth(t, nil, AgentRESTAuthMigrate)
	if reached || code != http.StatusServiceUnavailable {
		t.Errorf("store 無しで通った (status=%d reached=%v)", code, reached)
	}
}

// migrate は「秘密値をまだ持たない端末」だけを通し、認証済みとは扱わない。
func TestAgentRESTAuth_MigratePassesLegacyUnauthenticated(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	var authed, reached bool
	r.POST("/agents/:id/heartbeat", AgentRESTAuth(fakeTokenLookup{st: store.AgentTokenState{Exists: true, Seen: true}}, AgentRESTAuthMigrate),
		func(c *gin.Context) { reached, authed = true, AgentAuthenticated(c) })
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/agents/11111111-1111-1111-1111-111111111111/heartbeat", nil))
	if !reached || authed {
		t.Errorf("migrate で既存端末: reached=%v authenticated=%v (true/false のはず)", reached, authed)
	}
	code, reached := runAgentAuth(t, fakeTokenLookup{st: store.AgentTokenState{Exists: true, Seen: true}}, AgentRESTAuthEnforce)
	if reached || code != http.StatusUnauthorized {
		t.Errorf("enforce で秘密値の無い端末が通った (status=%d)", code)
	}
}

// migrate でも、行の無い ID は通さない。通すと、ハートビートが行を作って
// 秘密値を発行し、その秘密値で「認証済みの端末」を名乗れてしまう
// （agent_heartbeat_unauth_test.go の TestHeartbeat_Migrate_UnknownAgentCannotBootstrapItself）。
func TestAgentRESTAuth_MigrateRejectsUnregisteredAgents(t *testing.T) {
	for _, mode := range []AgentRESTAuthMode{AgentRESTAuthMigrate, AgentRESTAuthEnforce} {
		for name, st := range map[string]store.AgentTokenState{
			"行の無い ID": {Exists: false},
			// 閉じた REST の登録承認・自動承認が作っていた行。誰も便りを受けていない
			"一度も便りの無い行": {Exists: true, Seen: false},
		} {
			code, reached := runAgentAuth(t, fakeTokenLookup{st: st}, mode)
			if reached || code != http.StatusUnauthorized {
				t.Errorf("%s: %sが通った (status=%d reached=%v)", mode, name, code, reached)
			}
		}
	}
}

func TestAgentRESTAuthModeFromEnv(t *testing.T) {
	cases := map[string]AgentRESTAuthMode{
		"":         AgentRESTAuthMigrate,
		"migrate":  AgentRESTAuthMigrate,
		"enforce":  AgentRESTAuthEnforce,
		" ENFORCE": AgentRESTAuthEnforce,
		// 綴り違いは緩い方に倒さない。
		"enfroce": AgentRESTAuthEnforce,
		"off":     AgentRESTAuthEnforce,
	}
	for v, want := range cases {
		t.Setenv("EDR_AGENT_REST_AUTH", v)
		if got := AgentRESTAuthModeFromEnv(); got != want {
			t.Errorf("EDR_AGENT_REST_AUTH=%q: %q (want %q)", v, got, want)
		}
	}
}

// UUID でない :id は照合の前に断る（DB の型エラーを 503 にしない）。
func TestAgentRESTAuth_MalformedIDIsUnauthorized(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	reached := false
	r.POST("/agents/:id/heartbeat", AgentRESTAuth(fakeTokenLookup{err: errors.New("must not be asked")}, AgentRESTAuthMigrate),
		func(c *gin.Context) { reached = true })
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/agents/not-a-uuid/heartbeat", nil))
	if reached || w.Code != http.StatusUnauthorized {
		t.Errorf("UUID でない :id: status=%d reached=%v (401/false のはず)", w.Code, reached)
	}
}

// ★ これが 2026-10-05 に実機で起きた締め出しの回帰テスト。
//
// api を新しい版に上げた直後、1.4.21 の Windows 2 台のハートビートが 15 分で
// 31 回 401 になった（`presented=false`）。順序はこうだった:
//
//  1. 秘密値を持たない端末が REST でハートビートを打つ
//  2. api は migrate で通し、その場で秘密値を 1 回だけ発行して応答に入れる
//  3. **その版の端末は、応答から秘密値を受け取って保存・提示する仕組みが無い**
//  4. 次からは DB に記録があるので HasToken が真。提示が無いので 401。以後ずっと
//
// 端末は「オフライン」に見え、last_seen が止まり、ソフトウェア一覧・スキャン
// 結果・ウォッチドッグ状態の報告も落ちる。**移行モードが移行できない端末を
// 締め出した。** 強制の判定を「発行したか」から「一度でも使えたか」へ移す。
func TestAgentRESTAuth_MigrateDoesNotLockOutAgentsThatNeverUsedTheirToken(t *testing.T) {
	// 発行済み・未提示。提示が無い（古い版の端末）。
	issuedNeverUsed := store.AgentTokenState{Exists: true, Seen: true, HasToken: true, TokenUsed: false}

	code, reached := runAgentAuth(t, fakeTokenLookup{st: issuedNeverUsed}, AgentRESTAuthMigrate)
	if !reached || code != http.StatusOK {
		t.Fatalf("migrate: 発行済みだが一度も提示していない端末を締め出した (status=%d reached=%v)。"+
			"これが実機で全端末のハートビートを止めた形", code, reached)
	}

	// enforce では閉じる。緩めるのは移行モードだけ。
	code, reached = runAgentAuth(t, fakeTokenLookup{st: issuedNeverUsed}, AgentRESTAuthEnforce)
	if reached || code != http.StatusUnauthorized {
		t.Errorf("enforce: 未提示の端末を通した (status=%d reached=%v)", code, reached)
	}
}

// 一度でも提示できた端末は、mode に関係なく閉じる。移行を済ませた端末を
// なりすましに開けたままにはしない。
func TestAgentRESTAuth_EnforcesOnceTheTokenHasBeenUsed(t *testing.T) {
	used := store.AgentTokenState{Exists: true, Seen: true, HasToken: true, TokenUsed: true}
	for _, mode := range []AgentRESTAuthMode{AgentRESTAuthMigrate, AgentRESTAuthEnforce} {
		code, reached := runAgentAuth(t, fakeTokenLookup{st: used}, mode)
		if reached || code != http.StatusUnauthorized {
			t.Errorf("%s: 提示済みの端末が、提示なしで通った (status=%d reached=%v)", mode, code, reached)
		}
	}
}

// 端末を :id 以外の名前で名乗る経路（/process-rules/agent/:agent_id）でも、
// その名前から ID を読むこと。:id を読むと c.Param が空になり、正規の端末も
// 含めて全部「invalid agent id」の 401 になる。
func TestAgentRESTAuthParam_ReadsTheNamedParameter(t *testing.T) {
	gin.SetMode(gin.TestMode)
	legacy := store.AgentTokenState{Exists: true, Seen: true}
	run := func(mode AgentRESTAuthMode) (int, bool, string) {
		r := gin.New()
		reached := false
		r.GET("/process-rules/agent/:agent_id", AgentRESTAuthParam(fakeTokenLookup{st: legacy}, mode, "agent_id"),
			func(c *gin.Context) { reached = true; c.Status(http.StatusOK) })
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/process-rules/agent/11111111-1111-1111-1111-111111111111", nil))
		return w.Code, reached, w.Body.String()
	}
	// migrate: トークン未提示の登録済み端末は通る（ID を読めていれば）。
	if code, reached, respBody := run(AgentRESTAuthMigrate); !reached || code != http.StatusOK {
		t.Errorf("migrate: 登録済み端末が通らなかった (status=%d): %s", code, respBody)
	}
	// enforce: 断るが、理由は「ID が不正」ではなく「トークンが要る」。
	code, reached, respBody := run(AgentRESTAuthEnforce)
	if reached || code != http.StatusUnauthorized {
		t.Errorf("enforce: 無トークンで通った (status=%d)", code)
	}
	if !strings.Contains(respBody, "agent token required") {
		t.Errorf("enforce: 断った理由 = %s（ID を読めていない）", respBody)
	}
}
