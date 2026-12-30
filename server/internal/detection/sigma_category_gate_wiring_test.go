package detection

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// ゲートのスイッチが、Sigma を評価するサービスに compose から届くこと。
//
// **検査の対象は Go ではなく compose です。** この repo は同じ形の欠陥を
// 繰り返しています —— AUTO_ISOLATE_EXEMPT が api に配られておらず除外検査が
// 丸ごとスキップされていた件、UPDATER_HEALTH_URLS / UPDATER_DUMP_KEEP が
// .env に書いても届かなかった件、EDR_RULEPACK_DIR が配られずルールパックの
// 読み込み経路が一度も動いていなかった件。
//
// いずれも「コードは正しい・変数名も合っている・.env にも書いてある」のに
// 効かない形で、コードを読んでも見つかりません。
//
// このスイッチが届かないと、運用者は .env に EDR_SIGMA_CATEGORY_GATE=1 と
// 書いて「有効にした」と思い込み、実際は shadow のまま —— あるいは戻したい
// ときに戻せません。
//
// 判定の作りについて: サービス名を固定で列挙せず、**Sigma 評価器を組み立てる
// cmd を見つけて、その全部に配線を要求します。** 列挙を固定すると、サービスが
// 増えたときの更新漏れで検査がすり抜けます —— それはこの検査が防ごうとして
// いる欠陥と同じ形です。
func TestComposePassesCategoryGateToSigmaServices(t *testing.T) {
	root := repoRootForCategoryTest(t)

	cmds, err := filepath.Glob(filepath.Join(root, "server", "cmd", "*", "main.go"))
	if err != nil || len(cmds) == 0 {
		t.Fatalf("server/cmd/*/main.go が見つかりません: %v", err)
	}

	// Sigma 評価器を実際に走らせる常駐サービスを探す。ルールを読み込むだけの
	// 検証用 CLI (validate-rules) は常駐しないので対象外。
	var readers []string
	for _, c := range cmds {
		b, err := os.ReadFile(c)
		if err != nil {
			t.Fatalf("読み込みに失敗: %s: %v", c, err)
		}
		s := string(b)
		if strings.Contains(s, "detection.LoadBuiltinRules") ||
			strings.Contains(s, "detection.NewAlertPipeline") {
			readers = append(readers, filepath.Base(filepath.Dir(c)))
		}
	}
	if len(readers) == 0 {
		t.Fatal("Sigma 評価器を組み立てる cmd が 1 つも見つかりません。" +
			"評価の置き場所が変わったなら、この検査も一緒に見直すこと")
	}

	composeBytes, err := os.ReadFile(filepath.Join(root, "docker-compose.yml"))
	if err != nil {
		t.Fatalf("docker-compose.yml を読めません: %v", err)
	}
	blocks := composeServiceBlocksForGate(srcscan.Code(composeBytes))
	if len(blocks) < 5 {
		t.Fatalf("compose のサービスを %d 個しか切り出せていません。"+
			"**走査が届いていない緑**です", len(blocks))
	}

	for _, cmd := range readers {
		checked := 0
		for svc, body := range blocks {
			if svc != cmd && !strings.HasPrefix(svc, cmd+"-") {
				continue
			}
			checked++
			// サービス定義ごと継承しているブロックは、継承元が同じ検査を受ける。
			if gateMergeKeyRe.MatchString(body) {
				continue
			}
			if !strings.Contains(body, categoryGateEnvVar+":") {
				t.Errorf("compose のサービス %q に %s がありません。"+
					"cmd/%s は Sigma を評価するので、このスイッチが届かないと "+
					"**.env に書いても shadow のままで、戻すこともできません**",
					svc, categoryGateEnvVar, cmd)
			}
		}
		if checked == 0 {
			t.Errorf("cmd/%s は Sigma を評価しますが、対応する compose のサービスが"+
				"見つかりません。サービス名が変わったならこの対応付けを直すこと", cmd)
		}
	}
}

// compose が配る既定値が「有効」側であること。
//
// **この検査が守っているのは Go ではなく compose の既定値です。**
//
// P4-9 の既定 ON は、2026-09-04（#996）から 2026-12-05 までは compose の
// `${EDR_SIGMA_CATEGORY_GATE:-1}` だけが作っていました（Go 側の既定は OFF）。
// その間 compose を経由しない配備（`deploy/docker-compose.prod.yml`・Helm）は
// 黙って shadow で動いていたので、いまは Go 側の既定も ON です
// （TestCategoryGateDefaultsOn）。**それでもこの検査は残します** —— compose が
// `:-0` に書き換わると、Go の既定に関係なく全配備が shadow に戻るからです。
// （`:-`（空）に戻っても、いまは Go の既定で ON になります。）
//
// この repo は既定値が黙って戻る事故を繰り返しています。実際、検証環境で
// ゲートを有効化した 3 時間 40 分後に別のデプロイが .env を書き換えて
// スイッチが空に戻り、**エラーもログも出ないまま 13 時間気付きませんでした**。
// `:-1` が `:-` に戻る編集は diff 上 1 文字で、レビューでも見落とせます。
// 戻ったときに落ちるものが無ければ、また同じことが起きます。
//
// 意図的に shadow へ戻すときは、この検査も一緒に直すこと —— それが
// 「既定を変えた」という意思表示になります。
func TestComposeDefaultsCategoryGateToEnforcing(t *testing.T) {
	root := repoRootForCategoryTest(t)

	composeBytes, err := os.ReadFile(filepath.Join(root, "docker-compose.yml"))
	if err != nil {
		t.Fatalf("docker-compose.yml を読めません: %v", err)
	}

	m := categoryGateDefaultRe.FindStringSubmatch(string(composeBytes))
	if m == nil {
		t.Fatalf("compose に %s の値が見つかりません。"+
			"**走査が届いていない緑**です —— 書き方が変わったならこの検査も直すこと",
			categoryGateEnvVar)
	}

	// 既定値は `:-` の後ろ。`${VAR:-1}` は「未設定または空」のとき 1 になる。
	// `:-0` だと Go 側の既定に関係なく shadow に戻る。
	def := strings.TrimSpace(m[1])
	if !categoryGateEnvSetValue(def) {
		t.Errorf("compose の %s の既定値が %q で、ゲートが有効になりません。"+
			"**compose の既定が shadow を配ると、Go の既定 ON は効きません。**"+
			"戻すのが意図なら、この検査も一緒に直すこと",
			categoryGateEnvVar, def)
	}
}

// categoryGateDefaultRe は `EDR_SIGMA_CATEGORY_GATE: ${EDR_SIGMA_CATEGORY_GATE:-…}`
// の既定値部分を取り出す。`:-`（空既定）も 1 件として拾えるように `*` にしてある
// —— ここを `+` にすると、まさに直したい「空に戻った」形だけが
// **一致せず素通り**して緑になる。
var categoryGateDefaultRe = regexp.MustCompile(
	`\$\{` + categoryGateEnvVar + `:-([^}]*)\}`)

// categoryGateEnvSetValue は categoryGateEnvSet と同じ解釈を、env var ではなく
// 渡された文字列に対して行う。compose の既定値を「製品と同じ読み方」で判定する
// ため —— 判定を書き写すと、解釈が変わったときに片方だけ古くなる。
func categoryGateEnvSetValue(v string) bool {
	t := os.Getenv(categoryGateEnvVar)
	defer os.Setenv(categoryGateEnvVar, t)
	os.Setenv(categoryGateEnvVar, v)
	return categoryGateEnvSet()
}

// composeServiceBlocksForGate は「2スペース字下げのキー」をサービス境界として
// 本文を切る。アンカー付きの `  detection: &detection-base` も境界として拾う
// —— 取りこぼすと隣のサービスの設定を飲み込んで「ある」と誤判定する。
var composeServiceReForGate = regexp.MustCompile(`(?m)^  ([a-z0-9_-]+):(?:[ \t].*)?$`)

// gateMergeKeyRe はサービス直下の YAML マージキー。environment の中の
// `      <<: *common-env` とは字下げで区別する。
var gateMergeKeyRe = regexp.MustCompile(`(?m)^    <<: \*`)

func composeServiceBlocksForGate(compose string) map[string]string {
	locs := composeServiceReForGate.FindAllStringSubmatchIndex(compose, -1)
	out := make(map[string]string, len(locs))
	for i, loc := range locs {
		name := compose[loc[2]:loc[3]]
		end := len(compose)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		out[name] = compose[loc[0]:end]
	}
	return out
}
