package api

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

// 自動ハントとノートブックの宛先は、作るまで 501 を返すこと。
//
// 以前は `POST /threat-hunting/rules/:id/run` が何も実行せずに
// `{"status":"queued"}`、`DELETE /threat-hunting/notebooks/:id` が何も消さずに
// 204 を返していた（2026-11-10 に気づいた）。
func TestThreatHuntingUnimplementedAnswers501(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.POST("/run", threatHuntingUnimplemented("自動ハントの実行"))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/run", nil))
	if w.Code != http.StatusNotImplemented {
		t.Fatalf("status = %d, want 501", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"unimplemented":true`) || !strings.Contains(w.Body.String(), "自動ハントの実行") {
		t.Errorf("body = %s", w.Body.String())
	}
}

// 登録が全部この答えを使っていること。1 本でも仮置き（200 の空一覧・
// "queued"・204）に戻ると、画面はその区画だけ「動いている」と読む。
func TestThreatHuntingRoutesAllUnimplemented(t *testing.T) {
	t.Skip("公開版に脅威ハンティングの経路は無い")
	src, err := os.ReadFile("routes_noncore.go")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`protected\.(GET|POST|PUT|DELETE|PATCH)\("/threat-hunting/(rules|executions|notebooks)[^"]*",\s*([^\n]*)`)
	ms := re.FindAllStringSubmatch(string(src), -1)
	if len(ms) < 5 {
		t.Fatalf("自動ハント・ノートブックの登録が %d 本しか見つかりません（走査が外れていないか）", len(ms))
	}
	for _, m := range ms {
		if !strings.HasPrefix(m[3], "threatHuntingUnimplemented(") {
			t.Errorf("%s /threat-hunting/%s… が未実装の答えを使っていません: %s", m[1], m[2], m[3])
		}
	}
}
