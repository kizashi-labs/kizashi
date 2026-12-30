package detection

import "testing"

// TestAncestorImagesIsFieldSupported は、系統の項目が**フィールド対応と
// 認められている**ことを守る検査。
//
// なぜ要るか: `SupportedSigmaFields` は curate の有効化ゲートでもあり、
// **ここに無いフィールドを選ぶルールは「対応外」として遅延される**。
// つまり系統で除外を書いたルールが、無言で評価対象から外れる。
// 除外を足したのに誤検知が止まらない、という形になり、原因はルールの
// 外側にあるので追いにくい。
//
// 別名の対応表 (`addPipelineSigmaAliases`) と kitchen-sink の両方が
// 揃っていて初めて対応済みになるので、片方だけ足しても緑にならない。
func TestAncestorImagesIsFieldSupported(t *testing.T) {
	supported := SupportedSigmaFields()

	for _, f := range []string{"AncestorImages", "ancestorimages"} {
		if !supported[f] {
			t.Errorf("%q がフィールド対応に入っていません。"+
				"系統で除外を書いたルールは curate に「対応外」と判定され、"+
				"有効化されないまま静かに死にます", f)
		}
	}

	// 取り込みが書く生のキーが、Sigma の名前に届いていること。
	// **どちらの綴りからも届く必要がある**: 取り込みは結合した `ancestry` と
	// 配列の `ancestor_images` を両方書き、前者を Sigma が見る。
	for _, raw := range []string{"ancestry", "ancestor_images"} {
		event := map[string]interface{}{"type": "process", "image_path": "/usr/bin/curl"}
		if raw == "ancestry" {
			event[raw] = "/bin/sh /usr/bin/python3"
		} else {
			event[raw] = []interface{}{"/bin/sh", "/usr/bin/python3"}
		}
		addPipelineSigmaAliases(event)
		if _, ok := event["AncestorImages"]; !ok {
			t.Errorf("%q が AncestorImages に別名付けされていません。"+
				"エージェントは載せているのにルールから見えません", raw)
		}
	}
}

// TestAncestryExclusionMatchesOnTheJoinedForm は、除外が**結合した文字列**の
// 上で一致することを確かめる。
//
// 配列のまま評価器に渡すと `contains` が当たらない実装もあるため、取り込みは
// `env_vars` / `environment` と同じ形で結合形も書いている。ここが崩れると、
// 系統は届いているのに除外だけ効かない —— **イベントを見ると値が入っている
// ので、原因がルール側だと気づきにくい**。
func TestAncestryExclusionMatchesOnTheJoinedForm(t *testing.T) {
	ev := NewSigmaEvaluator()
	const rule = `
title: Ancestry Exclusion Probe
status: experimental
level: low
logsource:
  category: process_creation
detection:
  tool:
    Image|endswith: /curl
  cloud_agent:
    AncestorImages|contains: /var/lib/amazon/ssm/
  condition: tool and not cloud_agent
`
	if err := ev.LoadRule(rule); err != nil {
		t.Fatalf("規則の読み込みに失敗: %v", err)
	}

	fire := func(ancestry interface{}) bool {
		event := map[string]interface{}{
			"type": "process", "image_path": "/usr/bin/curl", "command_line": "curl x",
		}
		if ancestry != nil {
			event["ancestry"] = ancestry
		}
		addPipelineSigmaAliases(event)
		return len(ev.EvaluateEvent(event)) > 0
	}

	if !fire(nil) {
		t.Fatal("系統の無いイベントで鳴りません。検査の土台が壊れています")
	}
	if !fire("/bin/bash /usr/sbin/nginx") {
		t.Error("無関係な系統で鳴りません。除外が広すぎます")
	}
	if fire("/bin/sh /usr/bin/python3 /var/lib/amazon/ssm/i-0582/document/orchestration/x/PatchLinux/_script.sh") {
		t.Error("SSM の系統でも鳴っています。結合形の上で除外が効いていません")
	}
}
