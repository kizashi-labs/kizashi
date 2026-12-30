package ml

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// /ml/ueba-scores は、要求者のテナントの点数を UEBASource から返す。
// api の記憶上のエンジン（/ml/seed の合成データだけが入る）を読んではいけない。
func TestUEBAScoresComeFromTheCallersTenant(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := NewBehavioralEngine()
	engine.UEBA.UpdateProfile("seed-user-001", "user", UserBehaviorFeatures{LoginHour: 2, IsOffHours: true, FailedLogins: 10})

	call := func(h *MLHandler, tenant string) (int, map[string]any) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Request = httptest.NewRequest(http.MethodGet, "/api/v1/admin/ml/ueba-scores", nil)
		if tenant != "" {
			c.Set("tenant_id", tenant)
		}
		h.GetUEBAScores(c)
		var body map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		return w.Code, body
	}

	h := NewMLHandler(engine)
	// 材料が無ければ 503。合成データには戻らない。
	if code, _ := call(h, "tenant-a"); code != http.StatusServiceUnavailable {
		t.Errorf("材料なしで %d（503 を期待）", code)
	}

	var asked string
	h.SetUEBASource(func(_ context.Context, tenantID string, n int) ([]UserProfile, error) {
		asked = tenantID
		if n != 20 {
			t.Errorf("上限 %d（20 のはず）", n)
		}
		return []UserProfile{{EntityID: "agent-a1", EntityType: "agent", RiskScore: 42, AlertCount: 2.6}}, nil
	})
	// テナントの分からない要求は 400。
	if code, _ := call(h, ""); code != http.StatusBadRequest {
		t.Errorf("テナント無しで %d（400 を期待）", code)
	}

	code, body := call(h, "tenant-a")
	if code != http.StatusOK {
		t.Fatalf("status %d: %v", code, body)
	}
	if asked != "tenant-a" {
		t.Errorf("材料に渡したテナントが %q（tenant-a のはず）", asked)
	}
	scores, _ := body["scores"].([]any)
	if len(scores) != 1 {
		t.Fatalf("scores = %v", body["scores"])
	}
	first := scores[0].(map[string]any)
	if first["entity_id"] != "agent-a1" {
		t.Errorf("合成データ（seed-user-001）か別のものが出た: %v", first)
	}
	if first["alert_count"] != float64(3) {
		t.Errorf("alert_count = %v（2.6 を四捨五入して 3 のはず）", first["alert_count"])
	}

	h.SetUEBASource(func(context.Context, string, int) ([]UserProfile, error) {
		return nil, errors.New("db down")
	})
	if code, _ := call(h, "tenant-a"); code != http.StatusInternalServerError {
		t.Errorf("材料の失敗で %d（500 を期待）", code)
	}
}
