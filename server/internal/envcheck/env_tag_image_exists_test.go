package envcheck

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// ★**稼働中のコンテナ同士を比べても、`.env` が先に進んだ状態は見えない。**
//
//	実測 (2026-11-18、18 分間、検証 EC2):
//	  .env      API/INGEST/DETECT/UPDATER_IMAGE_TAG = local-075daaaf
//	  イメージ   local-075daaaf は updater の分しか焼けていない
//	  コンテナ   4 つとも local-baed88f5 で healthy
//
// 焼きが SSM の待ち時間（既定 300 秒）で落ち、`.env` だけが先に進んでいた。
// `service-build-drift.sh` は稼働中の 4 つを突き合わせるので **OK** を出し、
// `config-drift.sh` は `.env` を見ない。**誰かが `up -d api` を打てば api は
// 起動できなかったが、どの道具も何も言わなかった。**
//
// 稼働中の世代と `.env` は別の問いである。前者は「いま動いている物が揃って
// いるか」、後者は「次に `up -d` したら何が起きるか」。
//
// この検査は 4 つを固定する。
func TestTheEnvTagsAreCheckedAgainstRealImages(t *testing.T) {
	root := repoRoot(t)
	sh, err := srcscan.ReadCode(filepath.Join(root, "scripts", "service-build-drift.sh"))
	if err != nil {
		t.Fatalf("service-build-drift.sh: %v", err)
	}

	// 1. `.env` を読んでタグを取り出すこと。場所は EDR_REPO の慣例に合わせ、
	//    EDR_ENV_FILE で上書きできる（drift-textfile.sh と同じ形）。
	//
	// ★**全文を見る検査では駄目だった。** 最初に書いたこの節は
	// `strings.Contains(sh, "EDR_ENV_FILE")` と `strings.Contains(sh, "_IMAGE_TAG=")`
	// の 2 つで、**どちらも、その働きを消しても緑のまま**だった:
	//
	//   - `ENV_FILE=` の既定値から EDR_ENV_FILE を外しても、案内の文面
	//     「EDR_ENV_FILE で指定できます」が同じ文字列を持っていた
	//   - タグを読む行を消しても、報告の文面 `${prefix}_IMAGE_TAG=$tag` が
	//     同じ文字列を持っていた
	//
	// どちらも変異を当てるまで気づけなかった。**報告の文面ではなく、働いて
	// いる行を見る。**
	var takesEnvFileFromEnv, readsEnvFile, asksForTheTag bool
	for l := range strings.SplitSeq(sh, "\n") {
		if strings.Contains(l, `ENV_FILE="`) && strings.Contains(l, "EDR_ENV_FILE") {
			takesEnvFileFromEnv = true
		}
		// 読み取り（read_env_tag の中）。
		if strings.Contains(l, "$ENV_FILE") && strings.Contains(l, "grep") {
			readsEnvFile = true
		}
		// 呼び出し（サービスごとのタグを求める所）。
		if strings.Contains(l, "read_env_tag") && strings.Contains(l, "_IMAGE_TAG") &&
			!strings.HasPrefix(strings.TrimSpace(l), "read_env_tag()") {
			asksForTheTag = true
		}
	}
	if !takesEnvFileFromEnv {
		t.Error("service-build-drift.sh の ENV_FILE が EDR_ENV_FILE を見ていない。" +
			"定期実行では道具が /usr/local/lib/edr へ写されるので、" +
			".env の場所を渡せないと読めない")
	}
	if !readsEnvFile {
		t.Error("service-build-drift.sh に、$ENV_FILE を grep で読む行が無い。" +
			".env のタグを読まないと、次に up -d したときに何が起きるかを測れない")
	}
	if !asksForTheTag {
		t.Error("service-build-drift.sh が read_env_tag に *_IMAGE_TAG を渡していない。" +
			"読む関数があっても、サービスごとのタグを求めていなければ照合しない")
	}

	// 2. タグが**実体を持つか**を確かめること。タグの文字列だけを比べても、
	//    イメージが無い状態は捕まらない（まさにそれが起きた）。
	if !strings.Contains(sh, "docker image inspect") {
		t.Error("service-build-drift.sh が docker image inspect でイメージの実在を見ていない。" +
			".env のタグに実体が無くても気づけない")
	}
	if !strings.Contains(sh, "実体がありません") {
		t.Error("service-build-drift.sh が、.env のタグに実体が無いことを言っていない")
	}

	// 3. 実体はあるが動いている物と違う（入れ替えが途中）も言うこと。
	//    次の up -d や再起動で、誰も意図していない世代に変わる。
	if !strings.Contains(sh, "入れ替えが途中です") {
		t.Error("service-build-drift.sh が、.env と動いている物の食い違いを言っていない。" +
			"実体があっても、次の up -d で世代が変わる")
	}

	// 4. ★**読めないときに黙らないこと。** .env を照合できていないのに OK の
	//    1 行だけを読むと、「照合した」と「照合できなかった」の区別が付かない。
	//    この道具は同じ戒めを「タグからの推定です」で既に持っている。
	for _, want := range []string{
		"タグと実体の照合はしていません",
		"照合は一部できていません",
	} {
		if !strings.Contains(sh, want) {
			t.Errorf("service-build-drift.sh が %q と言っていない。"+
				"測れていないことを黙ると、測定結果に見える", want)
		}
	}

	// 5. ★**NG の説明が取り違えられないこと。** 「世代を読めないサービスが
	//    あります」は、`.env` が原因の NG にも付いてしまう経路にあった。
	//    読む人を別の調査へ送るので、条件に .env の 2 つを入れる。
	if !strings.Contains(sh, "[ $env_missing -eq 0 ] && [ $env_ahead -eq 0 ]") {
		t.Error("「世代を読めないサービスがあります」を出す条件に .env の判定が入っていない。" +
			".env が原因の NG に誤った説明が付き、読む人を別の調査へ送る")
	}

	// 6. ★**参照の文字列ではなくイメージ ID を比べること。**
	//
	// Codex のレビュー (#1993) の指摘。同じタグで焼き直すと、`.Config.Image` の
	// 文字列は一致したままで**中身が変わる** —— 次の up -d で入れ替わるのに
	// この検査が OK を出す（捕まえたいずれそのもの）。逆に、別のタグが同じ
	// イメージを指しているだけなら入れ替わらないので、文字列で比べると誤報。
	// deploy/scripts/check-image-drift.sh が既に `.Image` と `.Id` を比べている。
	for _, want := range []string{"{{.Image}}", "{{.Id}}"} {
		if !strings.Contains(sh, want) {
			t.Errorf("service-build-drift.sh が %s を読んでいない。"+
				"参照の文字列で比べると、同じタグで焼き直した中身の違いを見逃す", want)
		}
	}
	if !strings.Contains(sh, `"$target_id" != "$running_id"`) {
		t.Error("service-build-drift.sh が、.env の指す物と動いている物を" +
			"**イメージ ID** で比べていない")
	}

	// 7. ★**compose と同じ落ち方をすること。**
	//
	// Codex のレビュー (#1993) の指摘。compose は
	// `${API_IMAGE_TAG:-${IMAGE_TAG:-latest}}` なので、`.env` が共通の
	// IMAGE_TAG だけを置く構成（.env.example がその形を載せている）では
	// サービスごとの変数が空になる。そこで黙って飛ばすと、**共通タグが実体の
	// 無い世代を指していても照合せずに OK を出す。**
	if !strings.Contains(sh, "tag=$(read_env_tag IMAGE_TAG)") {
		t.Error("service-build-drift.sh が、サービスごとの変数が空のときに" +
			"共通の IMAGE_TAG へ落ちていない（compose は落ちる）")
	}

	// 8. ★**コンテナ名を推測していないこと。**
	//
	// 名前は docker-compose.yml の `container_name:` が決める。最初に書いた
	// この検査は frontend を `kizashi-frontend` と置いていたが、実物は
	// **edr-frontend** で、検証 EC2 では**毎回「照合できません」を出すだけ**
	// だった（2026-11-18 実測）。永久に出る注意書きは、読む人をその注意書き
	// そのものに慣れさせるので、測れていないより悪い。
	compose, err := srcscan.ReadCode(filepath.Join(root, "docker-compose.yml"))
	if err != nil {
		t.Fatalf("docker-compose.yml: %v", err)
	}
	pairs := regexp.MustCompile(`\b[A-Z]+:((?:kizashi|edr)-[a-z0-9-]+)`).FindAllStringSubmatch(sh, -1)
	if len(pairs) < 5 {
		t.Fatalf("service-build-drift.sh から <接頭辞>:<コンテナ名> の組を %d 件しか取れない。"+
			"この検査の前提が崩れたので、取り方を直すこと", len(pairs))
	}
	for _, m := range pairs {
		if m[1] == "kizashi-updater" {
			continue // 公開版は updater を同梱しない
		}
		if !strings.Contains(compose, "container_name: "+m[1]) {
			t.Errorf("service-build-drift.sh が %q を見ているが、docker-compose.yml に"+
				" `container_name: %s` が無い。名前を推測すると、実機では毎回"+
				"「照合できません」を出すだけになる", m[1], m[1])
		}
	}
}

// ★**`.env` の値の形は 1 つではない。**
//
// Codex のレビュー (#1993) が `API_IMAGE_TAG="local-abcdef12"` を指摘した ——
// 引用符を残すと `repo:"local-abcdef12"` を探して**実体が無いと誤報する**。
// この repo は引用符付きを実際に使える形として扱っている
// （server/internal/updater/image_tags.go が `strings.Trim(..., "\"'")` で外し、
// image_tags_test.go が固定している）。
//
// 読み方そのものは scripts/service_build_drift_test.sh が測る（引用符・CRLF・
// 前後の空白・後の行が勝つ・共通と個別の取り違え）。ここから呼ぶのは、
// **PR の CI で実際に走らせる**ため。scripts/*_test.sh を回す経路は
// heartbeat.yml（定期実行）しかなく、PR では走らない。
func TestTheEnvTagParsingIsExercised(t *testing.T) {
	root := repoRoot(t)
	script := filepath.Join(root, "scripts", "service_build_drift_test.sh")
	if _, err := os.Stat(script); err != nil {
		t.Fatalf("scripts/service_build_drift_test.sh が無い: %v", err)
	}

	bash, err := exec.LookPath("bash")
	if err != nil {
		// ★黙って skip しないこと。Linux（CI）で bash が無いのは異常。
		if runtime.GOOS == "windows" {
			t.Skipf("bash が見つかりません（Windows）。CI の Linux では走ります: %v", err)
		}
		t.Fatalf("bash が見つかりません: %v", err)
	}

	out, err := exec.Command(bash, script).CombinedOutput() //nolint:gosec // fixed repo-relative path
	if err != nil {
		t.Errorf(".env の読み方の試験が落ちました: %v\n%s", err, out)
	}
}
