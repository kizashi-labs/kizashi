package store

import (
	"os"
	"regexp"
	"sort"
	"testing"
)

// サーバが publish したコマンドが、**端末まで届く経路を持っていること。**
//
// 経路は 3 段あり、どこか 1 段でも欠けると**黙って捨てられます**:
//
//	internal/store      commands.<id>.<種別> へ publish
//	cmd/ingestion       NATS を購読し、relay の switch で種別ごとに Enqueue
//	internal/ingestion  commandToProto が ServerCommand に詰めて端末へ流す
//
// **欠けても誤りになりません。** relay の switch には default が無く、
// 知らない種別は err が nil のまま抜けて `relayed command` と記録されて
// いました —— 誰にも届いていないのに、ログだけが成功を示します
// （2026-10-20 に default を足しました）。
//
// この検査はその 3 段を突き合わせます。新しいコマンドを足すときは、
// publish だけでなく中継と詰め替えも足してください。

var publishSubjectRe = regexp.MustCompile(`Publish\("commands\." *\+ *agentID *\+ *"\.([a-z_]+)"`)

// knownUnrelayed は、**いま届いていない**と分かっている種別。
//
// 減らす向きにだけ動かすこと。足すのは「届かないものを増やした」という
// ことなので、理由を書くこと。
//
// **2026-10-20 に空になりました。**
//
//   - `apply_policy` —— relay に case と購読を足した。これが無いあいだ、
//     ポリシー配布はどの端末にも届いていなかった
//   - `delete_file` —— 口ごと消した。relay にも commandToProto にも case が
//     無く、そもそも**エージェントにファイル削除の受け口が無い**
//     （proto の ServerCommand にその命令が無い）。唯一の呼び出し元だった
//     rollback は QuarantineFile に付け替えた（元の場所から移動するので
//     「取り除く」目的は満たし、控えが残る）
var knownUnrelayed = map[string]string{}

func TestEveryPublishedCommandHasARouteToTheAgent(t *testing.T) {
	rules, err := os.ReadFile("rules.go")
	if err != nil {
		t.Fatalf("read rules.go: %v", err)
	}
	bridge, err := os.ReadFile("../../cmd/ingestion/main.go")
	if err != nil {
		t.Fatalf("read bridge: %v", err)
	}
	proto, err := os.ReadFile("../ingestion/handler.go")
	if err != nil {
		t.Fatalf("read handler: %v", err)
	}

	matches := publishSubjectRe.FindAllStringSubmatch(string(rules), -1)
	seen := map[string]bool{}
	var types []string
	for _, m := range matches {
		if !seen[m[1]] {
			seen[m[1]] = true
			types = append(types, m[1])
		}
	}
	sort.Strings(types)

	// **走査が届いていること。** 0 件は「全部通った」ではなく
	// 「1 行も読めていない」—— 書き方が変われば黙って素通りします。
	if len(types) < 6 {
		t.Fatalf("publish しているコマンド種別が %d 件しか見つかりません（%v）。"+
			"**走査が届いていない緑**です。正規表現を直してください", len(types), types)
	}

	// **消えた種別の記録を残さない。** publish されなくなった種別が
	// knownUnrelayed に残っていると、「既知だから」で永久に見逃される枠が
	// 増えていきます。
	for typ, why := range knownUnrelayed {
		if !seen[typ] {
			t.Errorf("knownUnrelayed の `%s` は、もう publish されていません。"+
				"記録を消してください（%s）", typ, why)
		}
	}

	for _, typ := range types {
		quoted := `"` + typ + `"`
		relayed := regexp.MustCompile(`case ` + regexp.QuoteMeta(quoted) + `:`).Match(bridge)
		subscribed := regexp.MustCompile(`"commands\.\*\.` + regexp.QuoteMeta(typ) + `"`).Match(bridge)
		packed := regexp.MustCompile(`case ` + regexp.QuoteMeta(quoted) + `:`).Match(proto)

		why, known := knownUnrelayed[typ]
		ok := relayed && subscribed && packed
		switch {
		case ok && known:
			t.Errorf("%s は届くようになっています。knownUnrelayed から消してください（記録: %s）", typ, why)
		case !ok && known:
			t.Logf("既知の未到達: %s —— %s", typ, why)
		case !ok:
			t.Errorf("**`%s` は publish されていますが端末に届きません。**\n"+
				"  cmd/ingestion の relay に case: %v\n"+
				"  プレーン NATS の購読対象: %v\n"+
				"  commandToProto に case: %v\n"+
				"欠けても誤りにならず、ログは `relayed command` と出ます",
				typ, relayed, subscribed, packed)
		}
	}
}

// 中継の switch に default があること。
//
// **無いあいだ、落としたコマンドが「中継した」と記録されていました。**
func TestTheBridgeDoesNotClaimToRelayWhatItDropped(t *testing.T) {
	bridge, err := os.ReadFile("../../cmd/ingestion/main.go")
	if err != nil {
		t.Fatalf("read bridge: %v", err)
	}
	if !regexp.MustCompile(`(?s)switch cmdType \{.*?\n\t+default:`).Match(bridge) {
		t.Fatal("**relay の switch に default がありません。** 知らない種別は " +
			"err が nil のまま抜けて `relayed command` と記録されます —— " +
			"誰にも届いていないのに、ログだけが成功を示します")
	}
}
