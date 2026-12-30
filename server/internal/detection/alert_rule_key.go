package detection

import (
	detectionrules "github.com/edr-platform/server/internal/detection/rules"
	"github.com/edr-platform/server/internal/store"
)

// detectorKey は Go の検知器の alerts.rule_key（detector:<名前>、台帳 P4-28）。
//
// 名前は**題名ではなく、変えない識別子**にする。題名は文言の直しで変わり、
// 変わると規則ごとの勘定（誤検知の調整）が新旧に割れる。
func detectorKey(name string) string { return store.AlertRuleKeyForDetector(name) }

// ruleKeyOfMatch は一致の鍵。検知器が付けた鍵を優先し、無ければ rules 表の id から導く。
func ruleKeyOfMatch(m *detectionrules.RuleMatch) string {
	return store.ResolveAlertRuleKey(m.RuleKey, m.RuleID)
}

// sigmaRuleKey は Sigma の一致の鍵。rules 表の規則は rule:<id>、Go の builtin は
// 行を持たないので builtin:<題名>（題名は sigma_builtins.go の title で、
// builtin どうしでは一意 —— 衝突の扱いは builtin_rulepack_collision_test.go）。
func sigmaRuleKey(m SigmaMatch) string {
	if m.RuleID != "" {
		return store.AlertRuleKeyForRule(m.RuleID)
	}
	return store.AlertRuleKeyForBuiltin(m.RuleTitle)
}
