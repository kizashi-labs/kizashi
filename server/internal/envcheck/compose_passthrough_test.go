package envcheck

// **`.env.example` が「設定できる」と言っている変数を、compose が実際に
// コンテナへ渡しているか。**
//
// 渡していないと、設定した側からは「.env に書いたのに効かない」としか見えない。
// コードは正しく「未設定」と報告し、壊れているのは配線だけで、直す相手は Go では
// なく compose になる。
//
// この形は 2026-09-05 に SMTP_* で一度見つかっている
// （internal/notification/compose_smtp_env_test.go）。そのときは SMTP だけを
// 塞ぎ、**一般化しなかった**。結果、2026-09-14 に同じ形で 18 件が見つかった:
//
//	NVD_API_KEY        CPE 照合のレート上限が上がらない（一巡 1 日 → 10 日）
//	CLAUDE_API_KEY     AI 一次対応が動かない
//	TENANT_MASTER_KEY  テナント鍵を包めない
//	WAZUH_* (4)        SIEM 連携が丸ごと効かない
//	ES_* (4)           ログ転送が効かない
//	VIRUSTOTAL_API_KEY ファイル評価が効かない
//	ほか AUDIT_RETAIN_DAYS / EDR_BUSINESS_TZ / API_PORT / OTEL / UPDATER_HEALTH_URL
//
// **見つけ方にも落とし穴がある。** `os.Getenv(` だけを探すと 7 件しか見えない。
// この repo には `getEnv(` `getEnvInt(` `mustEnv(` `envOrDefault(` などの
// ヘルパが 7 種あり、合わせて数えると 18 件になる。走査は綴りを取りこぼす。

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// envReadIdioms — この repo で環境変数を読む書き方。
//
// **列挙で固定しているが、固定していること自体を下の検査が見張る** ——
// 実際に使われている綴りがここに無ければ落ちる。
var envReadIdioms = []string{
	"os.Getenv", "os.LookupEnv",
	"getEnv", "getEnvInt", "getEnvFloat", "getEnvDefault",
	"mustEnv", "envOrDefault",
}

// composeEnvExempt — compose が渡さなくてよい変数と、その理由。
//
// 例外を作る前に、まず「読んでいるサービスに渡す」を考えること。
// 渡して困る変数はほとんど無い（使われないだけ）。渡さない判断をしたときだけ、
// ここに理由とともに置く。
//
// 空であることが走査の壊れを隠さないよう、件数の下限は別に見ている
// （promised / read / delivered のどれかが極端に少なければ Fatal で止まる）。
var composeEnvExempt = map[string]string{
	// compose ではこの変数を**compose 自身が**公開の対応付けに使う
	// （`"${API_BIND}:${API_PORT:-8080}:8080"`）。設定すれば効くので、
	// 「.env に書いたのに効かない」にはならない —— 効くのはホスト側だけ。
	//
	// **コンテナに渡してはいけない。** 渡すと cmd/api がその値をコンテナ内の
	// listen ポートとして使い、対応付けのコンテナ側と healthcheck（どちらも
	// 8080 固定）と食い違う。実測 (2026-10-08, API_PORT=8090):
	//
	//	公開         host 8090 -> container 8080
	//	env API_PORT 8090        ← アプリは 8090 で待つ
	//	healthcheck  localhost:8080/healthz
	//
	// 健全性検査が失敗してコンテナが unhealthy になり、
	// `depends_on: service_healthy` の下流も起動しない。
	// `compose_host_port_test.go` がこの形の再発を留めている。
	//
	// **helm では意味が違う。** あちらは API_PORT をコンテナに渡し、
	// それが listen ポートになる（`config.apiPort`）。containerPort は別の値
	// （`server.port`）から来ていて、**2 つが揃っている必要がある**。
	// 実測 (2026-10-11): どちらも 8080 で一致している。
	"API_PORT": "compose 自身が公開の対応付けに使う。コンテナに渡すと listen と healthcheck が食い違う",
}

func TestComposePassesWhatTheEnvExamplePromises(t *testing.T) {
	root := repoRoot(t)

	promised := envExampleKeys(t, filepath.Join(root, ".env.example"))
	if len(promised) < 50 {
		// **負の対照。** `.env.example` が読めていないと 0 件になり、
		// 差分も 0 件になって緑で返る。
		t.Fatalf(".env.example から %d 件しか読めていません（実測 99 件）。"+
			"**走査が壊れています** —— 0 件の差分は「全部渡っている」ではありません",
			len(promised))
	}

	read := envKeysReadByCode(t, filepath.Join(root, "server"))
	if len(read) < 80 {
		t.Fatalf("コードが読む変数が %d 件しか見えません（実測 162 件）。"+
			"**走査が壊れています** —— envReadIdioms に綴りが足りていませんか", len(read))
	}

	delivered := composeEnvKeys(t, root)
	if len(delivered) < 50 {
		t.Fatalf("compose が渡す変数が %d 件しか見えません（実測 116 件超）。"+
			"**走査が壊れています**", len(delivered))
	}

	var missing []string
	for k := range promised {
		if !read[k] || delivered[k] {
			continue
		}
		if _, ok := composeEnvExempt[k]; ok {
			continue
		}
		missing = append(missing, k)
	}
	sort.Strings(missing)

	for _, k := range missing {
		t.Errorf("%s は .env.example が「設定できる」と言い、コードも読んでいますが、"+
			"**どの compose ファイルもコンテナに渡していません**。"+
			"設定した側からは「.env に書いたのに効かない」としか見えません。"+
			"読んでいるサービスの environment に `%s: ${%s:-}` を足すか、"+
			"渡さなくてよい理由を composeEnvExempt に書いてください", k, k, k)
	}
}

// **例外の宛先が実在すること。** 直した変数の例外が残ると、次に同じ名前が
// 生えたときに黙って通る。
func TestComposeEnvExemptionsStillApply(t *testing.T) {
	root := repoRoot(t)
	promised := envExampleKeys(t, filepath.Join(root, ".env.example"))
	delivered := composeEnvKeys(t, root)

	for k := range composeEnvExempt {
		if !promised[k] {
			t.Errorf("%s の例外が残っていますが、.env.example にその変数はもうありません。"+
				"**消した分は例外からも消してください**", k)
		}
		if delivered[k] {
			t.Errorf("%s は compose が渡すようになりました。例外から消してください"+
				"（**消し忘れると、次に同じ変数が落ちても気づけません**）", k)
		}
	}
}

// 判定そのものが動くこと。通常状態では上のループは 1 度も回らない。
func TestThePassthroughRuleFires(t *testing.T) {
	promised := map[string]bool{"A": true, "B": true, "C": true}
	read := map[string]bool{"A": true, "B": true}
	delivered := map[string]bool{"B": true}
	exempt := map[string]string{}

	var missing []string
	for k := range promised {
		if !read[k] || delivered[k] {
			continue
		}
		if _, ok := exempt[k]; ok {
			continue
		}
		missing = append(missing, k)
	}
	sort.Strings(missing)

	// A: 約束され、読まれ、渡されない → 違反
	// B: 渡されている → 違反でない
	// C: 読まれていない → 違反でない（使われていない変数まで要求しない）
	if len(missing) != 1 || missing[0] != "A" {
		t.Errorf("判定 = %v, want [A]。**この検査が違反を挙げられません**", missing)
	}

	exempt["A"] = "理由"
	missing = nil
	for k := range promised {
		if !read[k] || delivered[k] {
			continue
		}
		if _, ok := exempt[k]; ok {
			continue
		}
		missing = append(missing, k)
	}
	if len(missing) != 0 {
		t.Errorf("例外が効いていません: %v", missing)
	}
}

// **使われている綴りが envReadIdioms に入っていること。**
// 入っていないと、その書き方で読む変数が丸ごと走査から消える。
func TestEnvReadIdiomsCoverWhatTheCodeActuallyUses(t *testing.T) {
	root := repoRoot(t)
	// `xxx("UPPER_CASE"` の形を総当たりで拾い、関数名を集める。
	re := regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_.]*)\("[A-Z][A-Z0-9_]{2,}"\)`)
	known := map[string]bool{}
	for _, s := range envReadIdioms {
		known[s] = true
	}

	// 環境変数を**書く**側は対象外。読み出しの走査に入れる意味が無い。
	writers := map[string]bool{"os.Setenv": true, "os.Unsetenv": true, "t.Setenv": true}

	counts := map[string]int{}
	walkGoFiles(t, filepath.Join(root, "server"), func(path string, src []byte) {
		for _, m := range re.FindAllStringSubmatch(string(src), -1) {
			fn := m[1]
			if writers[fn] {
				continue
			}
			if strings.Contains(strings.ToLower(fn), "env") || fn == "os.Getenv" {
				counts[fn]++
			}
		}
	})

	for fn, n := range counts {
		// 5 回以上使われている「env」を含む呼び出しは、環境変数の読み出しとみて
		// まず間違いない。少数の偶然のヒットで落とさないための下限。
		if n >= 5 && !known[fn] {
			t.Errorf("%s が %d 箇所で使われていますが envReadIdioms にありません。"+
				"**この綴りで読む変数は走査から丸ごと漏れます**（`os.Getenv` だけを"+
				"見て 18 件中 7 件しか見つけられなかったのが、まさにこれです）", fn, n)
		}
	}
}

// ── 走査 ────────────────────────────────────────────────────────────────────

var envExampleKeyRe = regexp.MustCompile(`(?m)^([A-Z][A-Z0-9_]*)=`)

func envExampleKeys(t *testing.T, path string) map[string]bool {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf(".env.example を読めません: %v", err)
	}
	out := map[string]bool{}
	for _, m := range envExampleKeyRe.FindAllStringSubmatch(string(b), -1) {
		out[m[1]] = true
	}
	return out
}

func envKeysReadByCode(t *testing.T, dir string) map[string]bool {
	t.Helper()
	alt := strings.Join(escapeAll(envReadIdioms), "|")
	re := regexp.MustCompile(`(?:` + alt + `)\("([A-Z][A-Z0-9_]*)"`)

	out := map[string]bool{}
	walkGoFiles(t, dir, func(path string, src []byte) {
		for _, m := range re.FindAllStringSubmatch(string(src), -1) {
			out[m[1]] = true
		}
	})
	return out
}

// composeEnvKeys — 全 compose ファイルが environment で渡す変数。
//
// **1 ファイルだけ見ない。** overlay で渡しているものを見落とすと、
// 違反でないものを違反として挙げる。
func composeEnvKeys(t *testing.T, root string) map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(root, "docker-compose*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("docker-compose*.yml が見つかりません: %v", err)
	}
	// `      NAME: ${NAME:-...}` と `      NAME: 値` の両方を拾う。
	re := regexp.MustCompile(`(?m)^\s+([A-Z][A-Z0-9_]*):\s`)
	out := map[string]bool{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("%s を読めません: %v", f, err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			out[m[1]] = true
		}
	}
	return out
}

func walkGoFiles(t *testing.T, dir string, fn func(path string, src []byte)) {
	t.Helper()
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		b, readErr := os.ReadFile(path)
		if readErr != nil {
			// **黙って飛ばさない。** 読めないファイルがあると、その中の
			// 読み出しが走査から消える。
			t.Fatalf("%s を読めません: %v", path, readErr)
		}
		fn(path, b)
		return nil
	})
	if err != nil {
		t.Fatalf("走査に失敗: %v", err)
	}
}

func escapeAll(xs []string) []string {
	out := make([]string, 0, len(xs))
	for _, x := range xs {
		out = append(out, regexp.QuoteMeta(x))
	}
	return out
}

// repoRoot — このパッケージから見たリポジトリのルート。
func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("cwd: %v", err)
	}
	// server/internal/envcheck → ../../..
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "docker-compose.yml")); err != nil {
		t.Fatalf("リポジトリのルートを特定できません（%s に docker-compose.yml が無い）", root)
	}
	return root
}
