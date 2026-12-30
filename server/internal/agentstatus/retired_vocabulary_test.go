package agentstatus_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/agentstatus"
)

// **`agents.status` を手書きで並べた箇所を留めます。**
//
// 実測 (2026-09-29): `agents.status` を絞る本番の箇所が 17 あり、
// **`'deleted'` を考慮していたのは 1 つだけ**でした。落とす向きで
// 壊れ方が変わります:
//
//	NOT IN に落とす  →  削除済みの端末を生きているものとして扱う
//	                    （自動更新の配布対象・UEBA の分析対象に入る）
//	IN     に落とす  →  集計から消える（オフライン数に数えられない）
//
// 実害が測れたのは `detection/heartbeat_monitor.go` で、削除済みの端末
// 2 台が 10 分ごとにオフラインアラートを作り続け、30 日で **1,354 件**に
// なっていました（同じ description の行が 878 件）。ここは
// `agentstatus.RetiredSQL` へ寄せてあります。
//
// **残りは分類ではなく欠陥の記録です。直したら表から消してください。**

const scanRoot = "../.."

// handWritten は、まだ手書きのまま残っている箇所。
// **鍵は path、値はその file に残っている手書きの数**です。行番号を鍵に
// すると、無関係な編集で落ちます。
var handWritten = map[string]int{
	"internal/api/router.go": 1, // IN 側
}

// _RETIRED は `'offline'` と `'inactive'` を並べた綴りを探します。
// **この 2 つはどの綴りにも現れます** —— `'deleted'` や `'isolated'` は
// 落ちている側なので、それを鍵にすると落ちた箇所こそ拾えません。
var _RETIRED = regexp.MustCompile(`'offline'\s*,\s*'inactive'|'inactive'\s*,\s*'offline'`)

func TestRetiredSQLMatchesRetired(t *testing.T) {
	var want []string
	for _, s := range agentstatus.Retired {
		want = append(want, "'"+s+"'")
	}
	if got := agentstatus.RetiredSQL; got != strings.Join(want, ",") {
		t.Errorf("RetiredSQL = %q, Retired から作ると %q。**食い違うと、"+
			"Go 側で除外した status が SQL では素通りします**",
			got, strings.Join(want, ","))
	}
	if !agentstatus.IsRetired("deleted") {
		t.Error("IsRetired(\"deleted\") が false です。**これが今回の不具合そのものです**")
	}
	if agentstatus.IsRetired("online") {
		t.Error("IsRetired(\"online\") が true です")
	}
}

func TestHandWrittenAgentStatusIsRatcheted(t *testing.T) {
	found := map[string]int{}
	err := filepath.Walk(scanRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		// **語彙を定義している file 自身は数えません。** ここには並びが
		// 書いてあって当然で、数えると「直しても消えない 1 件」が残ります。
		if strings.Contains(filepath.ToSlash(path), "internal/agentstatus/") {
			return nil
		}
		b, readErr := os.ReadFile(filepath.Clean(path))
		if readErr != nil {
			// **握りつぶしません。** 読めない file を飛ばすと、その分だけ
			// 走査から消えて件数が減り、直したように見えます。
			return readErr
		}
		n := len(_RETIRED.FindAllString(string(b), -1))
		if n == 0 {
			return nil
		}
		rel := strings.TrimPrefix(filepath.ToSlash(path), filepath.ToSlash(scanRoot)+"/")
		found[rel] = n
		return nil
	})
	if err != nil {
		t.Fatalf("走査できません: %v", err)
	}

	// **0 件で緑になる形を許しません。**
	if len(found) == 0 {
		t.Fatal("手書きの箇所を 1 つも見つけられていません。走査が壊れていると、" +
			"この検査は何も見ずに緑を返します（表が空になったら、この行ごと消してください）")
	}

	var keys []string
	for k := range found {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		want, listed := handWritten[k]
		switch {
		case !listed:
			t.Errorf("%s に `agents.status` の手書きが %d 件あります。表にありません。\n"+
				"  **`agentstatus.RetiredSQL` を使ってください。** 手で並べると "+
				"'deleted' が落ちます —— 実測 (2026-09-29) では 17 箇所中 16 箇所が"+
				"落としており、heartbeat_monitor では 30 日で 1,354 件の重複"+
				"アラートになっていました", k, found[k])
		case found[k] > want:
			t.Errorf("%s の手書きが %d 件に増えています（表は %d 件）。"+
				"**増やさないでください**", k, found[k], want)
		case found[k] < want:
			t.Errorf("%s の手書きが %d 件に減っています（表は %d 件）。"+
				"直したなら表も %d に下げてください —— **古い上限は、"+
				"次に増えたときに気づけなくします**", k, found[k], want, found[k])
		}
	}

	for _, k := range keys {
		delete(handWritten, k)
	}
	for k := range handWritten {
		t.Errorf("表に %s がありますが、手書きが見つかりません。"+
			"直したなら表から消してください", k)
	}
}
