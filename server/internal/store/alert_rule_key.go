package store

// alerts.rule_key の形（migration 578、台帳 P4-28）。
//
// alerts.rule_id は rules(id) への UUID の外部キーなので、`rules` 表に行を持つ
// 規則しか指せない。Go の builtin Sigma と Go の検知器・スケジューラは行を
// 持たないので、rule_id だけでは**どれが鳴らしたのかを辿れなかった**
// （実測 2026-12-06、検証 EC2、30 日: 10,275 件のうち 4,243 件 = 41.3%）。
//
// rule_key はすべての書き手が埋める（rule_id があれば導ける）。新しい書き手が
// 埋め忘れると detection/alert_rule_key_gate_test.go が落ちる。

const (
	// AlertRuleKeyRulePrefix は rules 表の規則。続くのは rules.id（rule_id と同じ）。
	AlertRuleKeyRulePrefix = "rule:"
	// AlertRuleKeyBuiltinPrefix は Go の builtin Sigma。続くのは Sigma の題名。
	AlertRuleKeyBuiltinPrefix = "builtin:"
	// AlertRuleKeyDetectorPrefix は Go の検知器・スケジューラ・取り込み口。
	AlertRuleKeyDetectorPrefix = "detector:"
	// AlertRuleKeyCustomPrefix はユーザー定義ルール（custom_alert_rules）。続くのはその id。
	// rules 表とは別の表なので rule_id には入れられない。
	AlertRuleKeyCustomPrefix = "custom:"
)

// AlertRuleKeyForCustom はユーザー定義ルール（custom_alert_rules.id）の鍵。
func AlertRuleKeyForCustom(id string) string { return AlertRuleKeyCustomPrefix + id }

// AlertRuleKeyForRule は rules 表の規則の鍵。
func AlertRuleKeyForRule(ruleID string) string { return AlertRuleKeyRulePrefix + ruleID }

// AlertRuleKeyForBuiltin は builtin Sigma の鍵。題名は sigma_builtins.go の title。
func AlertRuleKeyForBuiltin(title string) string { return AlertRuleKeyBuiltinPrefix + title }

// AlertRuleKeyForDetector は Go の検知器の鍵。名前は**題名ではなく、変えない識別子**
// にすること（題名は文言の直しで変わる。鍵が変わると規則ごとの勘定が割れる）。
func AlertRuleKeyForDetector(name string) string { return AlertRuleKeyDetectorPrefix + name }

// ResolveAlertRuleKey は保存する鍵を決める。明示の鍵を優先し、無ければ rule_id から導く。
// どちらも無ければ空（＝ゲートが捕まえるべき書き手）。
func ResolveAlertRuleKey(key, ruleID string) string {
	if key != "" {
		return key
	}
	if ruleID != "" {
		return AlertRuleKeyForRule(ruleID)
	}
	return ""
}

// AlertRuleKeySQL は INSERT の rule_key 欄に置く式。値は Go 側で ResolveAlertRuleKey を
// 通して**専用の引数で**渡すこと。
//
// 導き方（rule_id → rule:<id>）は Go 側の ResolveAlertRuleKey 1 か所に置く。SQL の
// 中で rule_id の引数を `$n::text` に流用して導く形も PostgreSQL 16 では通る
// （2026-12-07 に型を宣言しない PREPARE で確かめた）が、書き手ごとに SQL へ同じ規則を
// 写すと、写しの方だけが古くなる。
func AlertRuleKeySQL(keyParam string) string {
	return "NULLIF(" + keyParam + ", '')"
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
