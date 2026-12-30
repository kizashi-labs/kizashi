package detection

import "testing"

// /etc/shadow のルールが「読み取り」だけに当たること。
//
// **このルールはファイル名しか見ていませんでした。** その結果、
// `/etc/shadow` に触れる file イベントなら何でも sev8 の
// "Suspicious Read of /etc/shadow" を出していました —— 書き込みでも、
// 操作が分からないイベントでも同じです。
//
// 実測 (2026-09-28、検証環境): 2 日で 183 件。すべてエージェント自身の FIM が
// 60 秒ごとにハッシュした読み取りで、pid も プロセス名も無く、操作は
// `FILE_ACTION_UNSPECIFIED` でした。エージェント側は IN_ACCESS 監視で
// 読み取りを拾っているのに、`fileAction()` に "access" の分岐が無く
// proto にも値が無かったので、**読み取りである事実がサーバに届いていません
// でした**（proto に FILE_ACTION_ACCESS を追加し、対応表にも足した）。
func TestShadowRuleFiresOnlyOnReads(t *testing.T) {
	ev := NewSigmaEvaluator()
	LoadBuiltinRules(ev)

	const title = "Suspicious Read of /etc/shadow"
	fires := func(event map[string]interface{}) bool {
		addPipelineSigmaAliases(event)
		for _, m := range ev.EvaluateEvent(event) {
			if m.RuleTitle == title {
				return true
			}
		}
		return false
	}

	t.Run("読み取りには当たる", func(t *testing.T) {
		if !fires(map[string]interface{}{
			"type":      "file",
			"path":      "/etc/shadow",
			"operation": "FILE_ACTION_ACCESS",
		}) {
			t.Error("読み取りで発火しません。読み取り監査 (T1087.001) が死にます")
		}
	})

	// **ここがこの修正の本体。** 操作が分からないイベントは「読み取り」ではない。
	t.Run("操作不明には当たらない", func(t *testing.T) {
		if fires(map[string]interface{}{
			"type":      "file",
			"path":      "/etc/shadow",
			"operation": "FILE_ACTION_UNSPECIFIED",
		}) {
			t.Error("操作不明のイベントで発火しました（誤検知 183 件の原因）")
		}
	})

	t.Run("書き込みには当たらない", func(t *testing.T) {
		if fires(map[string]interface{}{
			"type":      "file",
			"path":      "/etc/shadow",
			"operation": "FILE_ACTION_MODIFY",
		}) {
			t.Error("書き込みで「読み取り」の警報が出ました")
		}
	})

	// 操作の場が無いイベント（別センサ由来）でも鳴らないこと。
	t.Run("操作の場が無いときも当たらない", func(t *testing.T) {
		if fires(map[string]interface{}{
			"type": "file",
			"path": "/etc/shadow",
		}) {
			t.Error("操作を持たないイベントで発火しました")
		}
	})
}

// SSH 秘密鍵の読み取りルールも、読み取りだけに当たること。
//
// **/home はディレクトリ監視の対象なので、操作を見ないと ssh-keygen で鍵を
// 作る・書き換えるだけで「Read」が鳴ります**（/etc/shadow のルールと同じ欠陥）。
func TestSSHKeyRuleFiresOnlyOnReads(t *testing.T) {
	ev := NewSigmaEvaluator()
	LoadBuiltinRules(ev)

	const title = "SSH Private Key File Read"
	fires := func(op string) bool {
		event := map[string]interface{}{"type": "file", "path": "/home/u/.ssh/id_ed25519"}
		if op != "" {
			event["operation"] = op
		}
		addPipelineSigmaAliases(event)
		for _, m := range ev.EvaluateEvent(event) {
			if m.RuleTitle == title {
				return true
			}
		}
		return false
	}

	if !fires("FILE_ACTION_ACCESS") {
		t.Error("読み取りで発火しません。T1552.004 の読み取り監査が死にます")
	}
	for _, op := range []string{"FILE_ACTION_CREATE", "FILE_ACTION_MODIFY", "FILE_ACTION_UNSPECIFIED", ""} {
		if fires(op) {
			t.Errorf("operation=%q で「読み取り」の警報が出ました", op)
		}
	}
}
