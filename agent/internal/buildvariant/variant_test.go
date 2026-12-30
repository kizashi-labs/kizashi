package buildvariant

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestSuffixMatchesName pins the relationship between Name and Suffix, because
// the two are used in different places that must agree: Name goes on the
// update-check query, Suffix reconstructs the published filename. If they ever
// disagree the agent asks for one build and verifies the checksum of another.
//
// The test is tag-agnostic on purpose — it runs under every build variant and
// asserts the invariant rather than a specific value, so adding a variant does
// not require editing it.
func TestSuffixMatchesName(t *testing.T) {
	if Name == "" {
		if Suffix() != "" {
			t.Errorf("Suffix() = %q, want %q for the default build", Suffix(), "")
		}
		return
	}
	if want := "-" + Name; Suffix() != want {
		t.Errorf("Suffix() = %q, want %q", Suffix(), want)
	}
}

// allowedVariantsPath is where the server keeps the set of variants it will
// serve. agent は別モジュールなので import できず、以前ここには値の写しが
// 「同期を保つこと」というコメント付きで置かれていた。**その手動同期こそが
// 壊れる**（windows の prevention 版を足したとき、実際にここが最初に落ちた）ので、
// 写しを持たずにサーバのソースを読む。
const allowedVariantsPath = "../../../server/internal/api/handlers/download_handler.go"

var allowedVariantsRe = regexp.MustCompile(`var allowedVariants = map\[string\]bool\{([^}]*)\}`)

// serverAllowedVariants extracts the variant names the server accepts.
func serverAllowedVariants(t *testing.T) map[string]bool {
	t.Helper()
	// ★ 読めないときは skip せず落とす。読めないことを緑にすると、このガードは
	// 必要なとき（＝誰かが変種を足したとき）に限って黙る。
	b, err := os.ReadFile(allowedVariantsPath)
	if err != nil {
		t.Fatalf("サーバ側の allowedVariants を読めない (%s): %v\n"+
			"agent 単独のツリーで実行している場合は、モノレポのルートから実行すること。",
			allowedVariantsPath, err)
	}
	m := allowedVariantsRe.FindSubmatch(b)
	if m == nil {
		t.Fatalf("%s から allowedVariants を抽出できない。定義の書式が変わったなら、"+
			"この正規表現も追随させること。", allowedVariantsPath)
	}
	out := map[string]bool{}
	for _, part := range strings.Split(string(m[1]), ",") {
		k, _, ok := strings.Cut(strings.TrimSpace(part), ":")
		if !ok {
			continue
		}
		out[strings.Trim(strings.TrimSpace(k), `"`)] = true
	}
	if len(out) == 0 {
		t.Fatalf("allowedVariants を解釈できたが中身が空になった: %q", m[1])
	}
	return out
}

// TestNameIsAKnownVariant guards against a typo in a new variant_*.go file.
// The value must be one the server's allowedVariants accepts, or the agent
// self-updates into a permanent 400 loop.
func TestNameIsAKnownVariant(t *testing.T) {
	known := serverAllowedVariants(t)
	if !known[Name] {
		t.Errorf("build variant %q is not in the server's accepted set %v; "+
			"add it to allowedVariants in %s too", Name, known, allowedVariantsPath)
	}
}

// 逆向きも見る。サーバが受け付ける変種のうち、agent 側に対応する
// variant_*.go が無いものがあれば、それは「配れるが誰も名乗らない」名前で、
// 配布物だけが増えて更新経路が繋がらない状態になる。
//
// このテストはタグごとに1つの Name しか見えないので、集合の網羅は確認できない。
// 確認できるのは「サーバの集合が空でなく、既定の "" を含むこと」——それでも、
// 定義ごと消えたり書式が変わったりしたことは捕まえられる。
func TestServerAcceptsTheDefaultVariant(t *testing.T) {
	known := serverAllowedVariants(t)
	if !known[""] {
		t.Error(`サーバの allowedVariants に既定ビルド "" が無い。既定ビルドの端末が更新できなくなる`)
	}
}
