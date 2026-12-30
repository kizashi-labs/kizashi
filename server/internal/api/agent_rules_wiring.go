package api

import "github.com/edr-platform/server/internal/api/handlers"

// setAgentRules は、署名済みルールバンドルの配布（台帳 P4-21）を繋ぐ。
//
// 本流と公開版の両方の WireNoncore から呼ぶ。以前は本流の wire_noncore.go にだけ
// 書いてあり、公開版はハンドラも端末側の受け取りも置き場の設定も持っているのに、
// 経路と版の知らせだけが無かった（2026-12-28）。
func (h *Handlers) setAgentRules(r *handlers.AgentRulesHandler) {
	h.agentRules = r
	// ハートビートが知らせる版は、**配布の口と同じ実体**から取る。
	// 別々に読むと、名乗る版と配る中身がずれる。
	if h.agents != nil {
		h.agents.RuleVersions = h.agentRules
	}
}
