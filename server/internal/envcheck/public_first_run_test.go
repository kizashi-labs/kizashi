package envcheck

// 公開版を README どおりに入れた人が起動できること、既定で外へ接続しないこと。
//
// 実測 (2026-12-29): 公開版の compose は NATS の資格 4 つを `${X:?…}` で必須に
// しているのに、公開版の .env.example にも README にも 1 つも載っておらず、
// 手順どおりに進めた人の `docker compose up` は必ず止まった。
// scripts/check_env_example.py は overlay を見ない（本流の .env.example と
// 比べる道具なので）。public_pair_test.go は「.env.example に在るのに渡して
// いない」向きだけを見るので、逆向きのこれは素通りした。
//
// 同じ日に、README が「既定で外向きの接続を一切開きません」と約束しているのに、
// compose が NVD・CISA・Ubuntu への照会を既定で有効にしていたのも見つかった。

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

var (
	requiredComposeVar = regexp.MustCompile(`\$\{([A-Z][A-Z0-9_]*):?\?`)
	envActiveLine      = regexp.MustCompile(`(?m)^([A-Z][A-Z0-9_]*)=(.*)$`)
)

// publicOutboundLookups は、有効にすると api が外部へ照会を出す切り替えです。
var publicOutboundLookups = []string{
	"NVD_LOOKUP_ENABLED",
	"KEV_SYNC_ENABLED",
	"DISTRO_FIX_CHECK_ENABLED",
	"DARKWEB_MONITOR_ENABLED",
}

func requiredVars(compose string) map[string]bool {
	out := map[string]bool{}
	for _, m := range requiredComposeVar.FindAllStringSubmatch(compose, -1) {
		out[m[1]] = true
	}
	return out
}

// firstRunProblems は、必須の変数のうち利用者へ案内していないものを返します。
// README は英語と日本語の 2 節があるので、2 回以上出ていることを求めます。
func firstRunProblems(required map[string]bool, env map[string]string, readme string) []string {
	var out []string
	for k := range required {
		if _, ok := env[k]; !ok {
			out = append(out, k+": 公開版の .env.example に行がありません")
		}
		if strings.Count(readme, "`"+k+"`") < 2 {
			out = append(out, k+": 公開版の README の英語・日本語の起動手順の両方に書いてください")
		}
	}
	return out
}

func activeEnv(text string) map[string]string {
	out := map[string]string{}
	for _, m := range envActiveLine.FindAllStringSubmatch(text, -1) {
		out[m[1]] = strings.TrimSpace(m[2])
	}
	return out
}

func readPublicFirstRun(t *testing.T) (compose string, env map[string]string, readme string) {
	t.Helper()
	root := repoRoot(t)
	skipInsideThePublicEdition(t, root)
	view, _ := exportedView(t, root)

	compose, err := srcscan.ReadCodeOf(view["docker-compose.yml"])
	if err != nil {
		t.Fatal(err)
	}
	readme, err = srcscan.ReadCodeOf(view["README.md"])
	if err != nil {
		t.Fatal(err)
	}
	// 行頭の `NAME=` だけを読むので、注記（# で始まる行）は当たらない。
	b, err := os.ReadFile(view[".env.example"])
	if err != nil {
		t.Fatal(err)
	}
	return compose, activeEnv(strings.ReplaceAll(string(b), "\r\n", "\n")), readme
}

func TestThePublicEditionTellsYouEveryRequiredVariable(t *testing.T) {
	compose, env, readme := readPublicFirstRun(t)
	required := requiredVars(compose)
	if len(required) < 5 {
		t.Fatalf("公開版の compose から必須の変数が %d 件しか読めません（実測 5 件）。走査が壊れています", len(required))
	}
	for _, p := range firstRunProblems(required, env, readme) {
		t.Errorf("%s。このままだと、手順どおりに入れた人の `docker compose up` が止まります", p)
	}
}

func TestThePublicEditionOpensNoOutboundLookupsByDefault(t *testing.T) {
	compose, env, _ := readPublicFirstRun(t)
	for _, k := range publicOutboundLookups {
		if !strings.Contains(compose, k+": ${"+k+":-false}") {
			t.Errorf("公開版の compose の %s の既定が false ではありません。"+
				"README は「既定で外向きの接続を一切開きません」と約束しています", k)
		}
		if v, ok := env[k]; !ok || v != "false" {
			t.Errorf("公開版の .env.example の %s が false ではありません（%q）", k, v)
		}
	}
}

// 判定が実際に鳴ること。
func TestTheFirstRunRuleFires(t *testing.T) {
	required := requiredVars("a: ${ZZ_OK:?x}\nb: ${ZZ_MISSING:?x}\nc: ${ZZ_OPTIONAL:-1}")
	if len(required) != 2 {
		t.Fatalf("必須の変数の読み取りが違います: %v", required)
	}
	got := firstRunProblems(required, activeEnv("ZZ_OK=\n# ZZ_MISSING=\n"), "`ZZ_OK` … `ZZ_OK`")
	if len(got) != 2 {
		t.Fatalf("判定が鳴っていません: %v", got)
	}
}
