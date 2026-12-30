package aiconsent

import (
	"context"
	"errors"
	"testing"

	"github.com/edr-platform/server/internal/metrics"
	dto "github.com/prometheus/client_model/go"
)

// withheld は prometheus/testutil を使わずに読む（testutil は go.mod に無い
// 依存を引き込む。scheduler/endpoint_health_test.go と同じ理由）。
func withheld(path string) float64 {
	var m dto.Metric
	if err := metrics.AIExternalWithheld.WithLabelValues(path).Write(&m); err != nil {
		panic(err)
	}
	return m.GetCounter().GetValue()
}

func TestCheck_NoConsentWithholdsAndCounts(t *testing.T) {
	for _, c := range []struct {
		name string
		gate Gate
	}{
		{"同意なし", func(context.Context) bool { return false }},
		// 結線を忘れた経路は「同意あり」ではなく「同意なし」に倒れること。
		// 以前の背景経路はまさに、同意を渡されていないまま送っていた。
		{"結線されていない (nil)", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := withheld(PathInvestigation)
			err := Check(context.Background(), c.gate, PathInvestigation)
			if !errors.Is(err, ErrNotConsented) {
				t.Fatalf("Check = %v、ErrNotConsented を期待", err)
			}
			if got := withheld(PathInvestigation) - before; got != 1 {
				t.Errorf("送らなかった回数が %v 増えました（1 を期待）。数えないと、同意しない運用と経路が死んでいるのを区別できません", got)
			}
		})
	}
}

func TestCheck_ConsentPassesWithoutCounting(t *testing.T) {
	before := withheld(PathAITriage)
	if err := Check(context.Background(), func(context.Context) bool { return true }, PathAITriage); err != nil {
		t.Fatalf("同意があるのに Check = %v", err)
	}
	if got := withheld(PathAITriage) - before; got != 0 {
		t.Errorf("送ったのに「送らなかった」が %v 増えました", got)
	}
}

// Allowed は Check と同じ判定・同じ数え方（定期処理の入口が使う。ai_triage_scheduler）。
func TestAllowed_SameDecisionAndCountAsCheck(t *testing.T) {
	no := func(context.Context) bool { return false }
	yes := func(context.Context) bool { return true }
	for _, c := range []struct {
		name  string
		gate  Gate
		want  bool
		count float64
	}{
		{"同意なし", no, false, 1},
		{"結線されていない (nil)", nil, false, 1},
		{"同意あり", yes, true, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			before := withheld(PathAITriage)
			if got := Allowed(context.Background(), c.gate, PathAITriage); got != c.want {
				t.Fatalf("Allowed = %v, want %v", got, c.want)
			}
			if got := withheld(PathAITriage) - before; got != c.count {
				t.Errorf("送らなかった回数が %v 増えました（%v を期待）", got, c.count)
			}
		})
	}
}
