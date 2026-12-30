package behavioral

import (
	"testing"

	dto "github.com/prometheus/client_model/go"

	"github.com/edr-platform/server/internal/metrics"
)

// ベースラインが無い端末のプロセスは「判定していない」と数える。
//
// 実測 (2026-11-05, 検証 EC2): detection を入れ替えた直後、/tmp から起こした
// 未知プロセスが 2 回とも鳴らなかった。ベースラインはメモリにだけあり、
// 作り直しが終わる（起動から 13 分 40 秒）まで CheckProcessAnomaly は黙って nil を
// 返していた ——「未知のプロセスは無かった」と区別がつかない。
func TestCheckProcessAnomalyCountsChecksWithoutBaseline(t *testing.T) {
	engine := NewEngine(nil)
	before := checksWithoutBaseline(t)

	if a := engine.CheckProcessAnomaly("agent-none", "edrblprobe", "/tmp/edrblprobe"); a != nil {
		t.Fatal("ベースラインの無い端末で鳴った")
	}
	if got := checksWithoutBaseline(t) - before; got != 1 {
		t.Errorf("ベースライン無しで判定しなかった件数の増分 = %v, want 1", got)
	}

	// **対照。** ベースラインがあれば数えない（数えるのは「判定しなかった」ときだけ）。
	engine.mu.Lock()
	engine.baselines["agent-ready"] = &AgentBaseline{
		AgentID:          "agent-ready",
		TypicalProcesses: map[string]float64{"a": 1, "b": 1, "c": 1, "d": 1, "e": 1},
		TypicalDomains:   map[string]float64{},
		TypicalPorts:     map[int]float64{},
		Confidence:       100,
	}
	engine.mu.Unlock()
	before = checksWithoutBaseline(t)
	if a := engine.CheckProcessAnomaly("agent-ready", "edrblprobe", "/tmp/edrblprobe"); a == nil {
		t.Fatal("ベースラインのある端末で /tmp の未知プロセスが鳴らない（対照が成り立たない）")
	}
	if got := checksWithoutBaseline(t) - before; got != 0 {
		t.Errorf("ベースラインがあるのに「判定しなかった」と数えた（増分 %v）", got)
	}
}

func checksWithoutBaseline(t *testing.T) float64 {
	t.Helper()
	var m dto.Metric
	if err := metrics.BehavioralChecksWithoutBaseline.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}
