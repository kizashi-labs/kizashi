package metrics

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// 警報 EDRIngestionAgentTenantUnknown は「1 回でも増えたら鳴らす」。
// CounterVec のラベル付き系列は最初の Inc() まで現れないので、0 で作って
// おかないと、起動後の最初の 1 回は increase() に 0→1 として映らない
// （Codex の指摘、#2558）。数える前から 4 つの系列が出ていることを固定する。
func TestTenantLookupFailureSeriesExistBeforeTheFirstFailure(t *testing.T) {
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, mf := range mfs {
		if mf.GetName() != "edr_ingestion_tenant_lookup_failures_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "reason" {
					seen[l.GetValue()] = true
				}
			}
		}
	}
	for _, r := range []string{"db_unavailable", "db_error", "no_agent_row", "no_tenant"} {
		if !seen[r] {
			t.Errorf("reason=%q の系列が数える前に出ていません（最初の 1 回を increase() が見られない）", r)
		}
	}
}
