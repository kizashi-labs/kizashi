package detection

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/aiconsent"
)

type consentStore struct{ reads int }

func (s *consentStore) GetRecentEvents(string, int) ([]EventSummary, error) {
	s.reads++
	return nil, nil
}
func (s *consentStore) GetAlertHistory(string, int) ([]AlertSummary, error) {
	s.reads++
	return nil, nil
}

type hostRT struct{ hosts []string }

func (h *hostRT) RoundTrip(r *http.Request) (*http.Response, error) {
	h.hosts = append(h.hosts, r.URL.Host)
	// 中身は問わない（送ったかどうかだけを見る）。外へは出さない。
	return &http.Response{StatusCode: 500, Body: io.NopCloser(strings.NewReader("x")), Header: http.Header{}}, nil
}

func newConsentAgent(gate aiconsent.Gate) (*AIAgent, *consentStore, *hostRT) {
	st := &consentStore{}
	a := NewAIAgent("test-key", st, nil, nil)
	if gate != nil {
		a.SetConsent(gate)
	}
	rt := &hostRT{}
	a.httpClient = &http.Client{Transport: rt}
	return a, st, rt
}

// 検知エンジン（別プロセス）の AI エージェントは、同意が無ければ送らない。
// 以前は CLAUDE_API_KEY と EDR_AI_ENABLED だけで、アラートと端末の直近 20 件の
// イベントを Anthropic へ送っていた。
func TestAIAgentSendsNothingWithoutConsent(t *testing.T) {
	for _, c := range []struct {
		name string
		gate aiconsent.Gate
	}{
		{"同意なし", func(context.Context) bool { return false }},
		{"結線されていない", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, st, rt := newConsentAgent(c.gate)
			_, err := a.AnalyzeThreat(context.Background(), &Alert{ID: "a1", AgentID: "ag1"})
			if !errors.Is(err, aiconsent.ErrNotConsented) {
				t.Errorf("err = %v、ErrNotConsented を期待（engine はこれで失敗と見分ける）", err)
			}
			if len(rt.hosts) != 0 {
				t.Errorf("同意が無いのに外へ出ました: %v", rt.hosts)
			}
			if st.reads != 0 {
				t.Errorf("送らないのに端末のイベントを %d 回読みました", st.reads)
			}
		})
	}
}

func TestAIAgentSendsWithConsent(t *testing.T) {
	a, _, rt := newConsentAgent(func(context.Context) bool { return true })
	_, _ = a.AnalyzeThreat(context.Background(), &Alert{ID: "a1", AgentID: "ag1"})
	if len(rt.hosts) == 0 || rt.hosts[0] != "api.anthropic.com" {
		t.Errorf("同意があるのに送っていません（または宛先が違います）: %v", rt.hosts)
	}
}
