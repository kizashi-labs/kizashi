package detection

import "fmt"

// ValidateSigmaRule reports whether yamlContent compiles as a Sigma rule.
//
// ─── なぜ書き込み時に検査するのか ────────────────────────────
//
// `rules` テーブルへの書き込み経路 (RuleHandler.Create / Update) は content を
// **一切検証せずに INSERT していた**。パースできない YAML が enabled=true で
// 保存され、気付ける手掛かりは server-api の起動ログに出る WARN 1 行だけ。
//
// 検証環境で実際にそうなっていた:
//
//	sigma_db: DB ルールのコンパイルに失敗しました(未評価)
//	  rule="Log and Evidence File Deletion"
//	  error=mapping key "CommandLine|contains" already defined at line 16
//
// 同じ選択の中に `CommandLine|contains` が 2 回書かれた YAML で、T1070.004
// (証跡削除) の検知が丸ごと効いていなかった。**画面上はルールが有効に見える。**
// 壊れていること自体が見えないのが、この形の一番の害である。
//
// ─── 同じパーサを通すこと ────────────────────────────────────
//
// 検証に別の実装 (yaml.Unmarshal だけ、など) を使うと、「検証は通るのにロードで
// 落ちる」という、直したつもりで直っていない状態を作る。ここは loadDBRule と
// 同じ parseSigmaYAML → compileSigmaCondition を通す。
//
// ─── これが保証しないこと ────────────────────────────────────
//
// **server-detect の RuleEngine は別のコンパイラである** (internal/detection/
// rules/rule_engine.go)。同じ `rules` テーブルを両サービスが別々の実装で評価する
// 構成なので (docs/検知ルールの二重管理とデプロイ.md)、ここを通ったルールが
// あちらでも通るとは限らない。ここが見るのは server-api 側の評価可能性である。
func ValidateSigmaRule(yamlContent string) error {
	rule, err := parseSigmaYAML(yamlContent)
	if err != nil {
		return fmt.Errorf("sigma: YAML を解析できません: %w", err)
	}
	if _, err := compileSigmaCondition(rule); err != nil {
		return fmt.Errorf("sigma: condition をコンパイルできません: %w", err)
	}
	return nil
}
