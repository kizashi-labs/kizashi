package envcheck

// **公開版（Kizashi）の対を、本流リポジトリ側で突き合わせる。**
//
// `compose_passthrough_test.go` は「`.env.example` が設定できると言う変数を
// compose が実際に渡しているか」を見る。**公開版でも正しく鳴る** ——
// この検査群はそのまま公開版に入るからである。**しかし公開版の CI を
// 誰も見ていない。** だから本流の PR では気づけない。
//
// 実測 (2026-11-12): 公開版の `.env.example` は 63 件を宣言し、公開版に残る
// Go は 112 件を読み、公開版に残る compose は 130 件を渡していた。
// **差は 14 件** —— `SMTP_*`（5）・`TENANT_MASTER_KEY`・`NVD_API_KEY`・
// `NVD_LOOKUP_ENABLED`・`DIGEST_RECIPIENTS`・`ENABLE_PPROF`・
// `OTEL_EXPORTER_OTLP_ENDPOINT`・`DARKWEB_ALERT_*`（3）。
//
// **`SMTP_*` / `TENANT_MASTER_KEY` / `NVD_API_KEY` は、
// `compose_passthrough_test.go` の冒頭が「2026-09-14 に 18 件見つけて直した」と
// 書いている名前そのものである。** 本流の `docker-compose.yml` は 13 件すべて
// 渡しており、**overlay にだけ入っていなかった** —— 公開口が #1349 で
// 取り残されたのと同じ形（台帳 P1-21）。
//
// ## 公開版の「見え方」をどう組み立てるか
//
//	scripts/public-snapshot/EXCLUDE.txt   除外（末尾 / はディレクトリ、! は再包含）
//	scripts/public-snapshot/overlay/      上書き適用（make-snapshot.sh 手順 3）
//
// つまり公開版の `docker-compose.yml` と `.env.example` は **overlay の中身**で、
// `server/` の Go も一部が overlay 版に差し替わる。ここではファイルを写さず、
// **「どの実ファイルを読むか」の対応表**を作って同じ走査を通す。

// ## ★この検査は公開版では走らせない（Codex の指摘、2026-11-12）
//
// **このファイル自身は公開版にコピーされる**（`server/internal/envcheck/` は
// 除外されていない）。しかし `EXCLUDE.txt` は `scripts/public-snapshot/` を
// ディレクトリごと外すので、公開版には読むべき入力が無い。素のままだと
// `readExcludeRules` が `t.Fatalf` し、**公開版の CI が env の配線を 1 つも
// 見ないまま落ちる。**
//
// **#1886 で `compose_bind_test.go` に入れた判定と同じ形を踏んだ。** 同じ
// `exportedTree` を使って公開版では skip する。**これは逃げではない** ——
// 公開版の中では `compose_passthrough_test.go` が**その版の対をそのまま**
// 突き合わせる（promised は overlay の `.env.example`、delivered は overlay の
// `docker-compose.yml`）。つまり公開版での検査は元から在り、ここで組み立てて
// いるのは**本流から公開版を覗く**ための見え方である。

import (
	"bufio"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const overlayPrefix = "scripts/public-snapshot/overlay/"

// publicPairExempt — 公開版だけの免除。**理由を書くこと。**
//
// 本流側の免除（`composeEnvExempt`）も併せて効く。いまは本流の
// `API_PORT` だけで足りている。
var publicPairExempt = map[string]string{}

// 負の対照。見つからなければ「問題なし」ではなく「組み立てられていない」。
const (
	publicViewFloor      = 2000 // 実測 2026-11-12: 2,753 件
	publicOverlayFloor   = 20   // 実測 2026-11-12: 31 件
	publicPromisedFloor  = 40   // 実測 2026-11-12: 63 件
	publicReadFloor      = 80   // 実測 2026-11-12: 112 件
	publicDeliveredFloor = 40   // 実測 2026-11-12: 130 件
)

type excludeRules struct {
	dirs  []string
	files map[string]bool
	keep  map[string]bool
}

// readExcludeRules は EXCLUDE.txt を make-snapshot.sh と同じ規則で読む。
//
//	末尾 /   そのディレクトリ配下すべて
//	先頭 !   再包含（除外したディレクトリの中から拾い直す）
//	その他   完全一致
func readExcludeRules(t *testing.T, root string) excludeRules {
	t.Helper()
	path := filepath.Join(root, "scripts", "public-snapshot", "EXCLUDE.txt")
	fh, err := os.Open(path)
	if err != nil {
		t.Fatalf("%s を読めません: %v", path, err)
	}
	defer func() { _ = fh.Close() }()

	out := excludeRules{files: map[string]bool{}, keep: map[string]bool{}}
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "!"):
			out.keep[strings.TrimPrefix(line, "!")] = true
		case strings.HasSuffix(line, "/"):
			out.dirs = append(out.dirs, line)
		default:
			out.files[line] = true
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("%s の読み取りに失敗: %v", path, err)
	}
	if len(out.dirs)+len(out.files) < 50 {
		t.Fatalf("EXCLUDE.txt の規則が %d 件しか読めていません。**読み方が壊れています**",
			len(out.dirs)+len(out.files))
	}
	return out
}

func (e excludeRules) excluded(rel string) bool {
	if e.keep[rel] {
		return false
	}
	if e.files[rel] {
		return true
	}
	for _, d := range e.dirs {
		if strings.HasPrefix(rel, d) {
			return true
		}
	}
	return false
}

// exportedView は「公開版での相対パス → 読むべき実ファイル」を返す。
func exportedView(t *testing.T, root string) (view map[string]string, overlayCount int) {
	t.Helper()
	rules := readExcludeRules(t, root)
	view = map[string]string{}
	overlay := map[string]string{}

	skipDir := map[string]bool{
		".git": true, "node_modules": true, ".claude": true,
		"vendor": true, "dist": true, ".next": true,
	}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			if skipDir[info.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		relOS, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		rel := filepath.ToSlash(relOS)
		if sub, ok := strings.CutPrefix(rel, overlayPrefix); ok {
			overlay[sub] = path
			return nil
		}
		if rules.excluded(rel) {
			return nil
		}
		view[rel] = path
		return nil
	})
	if err != nil {
		t.Fatalf("走査に失敗: %v", err)
	}
	// overlay が最後に勝つ（make-snapshot.sh の手順 3 と同じ順）。
	maps.Copy(view, overlay)
	return view, len(overlay)
}

func TestThePublicEditionPassesWhatItsEnvExamplePromises(t *testing.T) {
	root := repoRoot(t)
	skipInsideThePublicEdition(t, root)
	view, overlayCount := exportedView(t, root)

	if len(view) < publicViewFloor {
		t.Fatalf("公開版の見え方が %d 件しか組み立てられていません（下限 %d、実測 2,753 件）。"+
			"**組み立てが壊れています** —— この状態では差を 0 件と読めません",
			len(view), publicViewFloor)
	}
	if overlayCount < publicOverlayFloor {
		t.Fatalf("overlay が %d 件しか見つかりません（下限 %d、実測 31 件）。"+
			"**上書きを適用できていません** —— 本流の値で判定してしまいます",
			overlayCount, publicOverlayFloor)
	}
	// **公開版では本流の値を読んでいないこと。** 上書きが効いていなければ、
	// この検査は本流の対を二度測るだけになる。
	if got := view[".env.example"]; got != filepath.Join(root, filepath.FromSlash(overlayPrefix+".env.example")) {
		t.Fatalf(".env.example が overlay の版になっていません（%s）。"+
			"**上書きが効いていません**", got)
	}

	promised := keysFromEnvExample(t, view[".env.example"])
	if len(promised) < publicPromisedFloor {
		t.Fatalf("公開版の .env.example から %d 件しか読めていません（下限 %d、実測 63 件）。"+
			"**走査が壊れています**", len(promised), publicPromisedFloor)
	}

	read := keysReadByPublicCode(t, view)
	if len(read) < publicReadFloor {
		t.Fatalf("公開版に残るコードが読む変数が %d 件しか見えません（下限 %d、実測 112 件）。"+
			"**走査が壊れています** —— envReadIdioms に綴りが足りていませんか",
			len(read), publicReadFloor)
	}

	delivered := keysDeliveredByPublicCompose(t, view)
	if len(delivered) < publicDeliveredFloor {
		t.Fatalf("公開版の compose が渡す変数が %d 件しか見えません（下限 %d、実測 130 件）。"+
			"**走査が壊れています**", len(delivered), publicDeliveredFloor)
	}

	var missing []string
	for k := range promised {
		if !read[k] || delivered[k] {
			continue
		}
		if _, ok := composeEnvExempt[k]; ok {
			continue
		}
		if _, ok := publicPairExempt[k]; ok {
			continue
		}
		missing = append(missing, k)
	}
	sort.Strings(missing)

	for _, k := range missing {
		t.Errorf("公開版: %s は overlay の .env.example が「設定できる」と言い、"+
			"公開版に残るコードも読んでいますが、**公開版の compose は渡していません**。"+
			"設定した側からは「.env に書いたのに効かない」としか見えません。"+
			"overlay の docker-compose.yml に `%s: ${%s:-}` を足すか、"+
			"渡さなくてよい理由を publicPairExempt に書いてください。"+
			"**本流だけ直して overlay を忘れる形が繰り返されています**（台帳 P1-21）",
			k, k, k)
	}
}

// **免除の名前が実在すること。** 消えた名前を免除に残すと、同じ名前で
// 作り直したときに素通りする。
func TestPublicPairExemptionsStillApply(t *testing.T) {
	root := repoRoot(t)
	skipInsideThePublicEdition(t, root)
	view, _ := exportedView(t, root)
	promised := keysFromEnvExample(t, view[".env.example"])
	for k, why := range publicPairExempt {
		if strings.TrimSpace(why) == "" {
			t.Errorf("publicPairExempt の %s に理由がありません", k)
		}
		if !promised[k] {
			t.Errorf("publicPairExempt の %s は公開版の .env.example にもう在りません。"+
				"免除から外してください", k)
		}
	}
}

// **判定が実際に鳴ること。** 上の検査は走査が壊れても 0 件（＝緑）を返しうる
// ので、既知の形で鳴るのを確かめる。
func TestThePublicPairRuleFires(t *testing.T) {
	promised := map[string]bool{"ZZ_PUB": true, "ZZ_OK": true}
	read := map[string]bool{"ZZ_PUB": true, "ZZ_OK": true}
	delivered := map[string]bool{"ZZ_OK": true}

	var missing []string
	for k := range promised {
		if !read[k] || delivered[k] {
			continue
		}
		missing = append(missing, k)
	}
	if len(missing) != 1 || missing[0] != "ZZ_PUB" {
		t.Fatalf("判定が鳴っていません: %v", missing)
	}
}

// skipInsideThePublicEdition — 公開版のツリーでは skip する。
//
// 判定は `compose_bind_test.go` の `exportedTree` と同じ（`EXCLUDE.txt` の
// 有無。`scripts/public-snapshot/` が在るのに `EXCLUDE.txt` だけ無いという
// どちらでもない状態は、そちらが落とす）。
//
// ★**本流では絶対に skip しないこと。** skip が本流にも効くと、この検査は
// 「いつも緑」になり、14 件の再発を誰も見ない。だから判定を自前で持たず、
// 既にある 1 つを使う。
func skipInsideThePublicEdition(t *testing.T, root string) {
	t.Helper()
	if exportedTree(t, root) {
		t.Skip("公開版のツリーなので skip します（EXCLUDE.txt が無い）。" +
			"公開版の中では compose_passthrough_test.go が、その版の " +
			".env.example と docker-compose.yml をそのまま突き合わせます")
	}
}

func keysFromEnvExample(t *testing.T, path string) map[string]bool {
	t.Helper()
	if path == "" {
		t.Fatalf("公開版の .env.example が見つかりません")
	}
	return envExampleKeys(t, path)
}

func keysReadByPublicCode(t *testing.T, view map[string]string) map[string]bool {
	t.Helper()
	alt := strings.Join(escapeAll(envReadIdioms), "|")
	re := regexp.MustCompile(`(?:` + alt + `)\("([A-Z][A-Z0-9_]*)"`)
	out := map[string]bool{}
	for rel, src := range view {
		if !strings.HasPrefix(rel, "server/") || !strings.HasSuffix(rel, ".go") {
			continue
		}
		b, err := os.ReadFile(src)
		if err != nil {
			// **黙って飛ばさない。** 読めないファイルの読み出しは走査から消える。
			t.Fatalf("%s（%s）を読めません: %v", rel, src, err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			out[m[1]] = true
		}
	}
	return out
}

// keysDeliveredByPublicCompose — 公開版のルート直下の compose が渡す変数。
//
// **`compose_passthrough_test.go` の `composeEnvKeys` と同じ範囲・同じ
// 正規表現にそろえている**（ルート直下の `docker-compose*.yml`）。そうでないと
// 本流と公開版の判定が別物になり、差が「直したか」なのか「測り方が違うか」
// なのか区別できない。
func keysDeliveredByPublicCompose(t *testing.T, view map[string]string) map[string]bool {
	t.Helper()
	re := regexp.MustCompile(`(?m)^\s+([A-Z][A-Z0-9_]*):\s`)
	out := map[string]bool{}
	found := 0
	for rel, src := range view {
		if strings.Contains(rel, "/") {
			continue // ルート直下だけ
		}
		if !strings.HasPrefix(rel, "docker-compose") || !strings.HasSuffix(rel, ".yml") {
			continue
		}
		found++
		b, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("%s（%s）を読めません: %v", rel, src, err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			out[m[1]] = true
		}
	}
	if found == 0 {
		t.Fatalf("公開版のルート直下に docker-compose*.yml が 1 本もありません。" +
			"**組み立てが壊れています**")
	}
	return out
}
