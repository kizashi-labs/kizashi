package store

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// **セッションに残す設定と、トランザクション単位の接続プーラは両立しません。**
//
// テナントの絞り込みは PostgreSQL の RLS が行い、その入力は接続の
// セッション変数 `app.tenant_id` 1つです（`prepareConnForTenant`）。
// 第3引数の `false` は「セッション有効」で、**そうでないと、設定した
// Exec の暗黙のトランザクションが終わった時点で消え、同じ要求の続きの
// クエリからは見えません** —— `postgres.go` のコメントにその通り
// 書いてあります。
//
// 実測 (2026-08-12)。PostgreSQL 16 と pgbouncer 1.22 を立て、
// `Connect()` が組み立てるプールと同じ形（`PrepareConn` =
// `prepareConnForTenant`）で、テナント A の要求を 200 回:
//
//	直接つないだとき            見えた行 1 が 200 回
//	pgbouncer 経由（transaction） 見えた行 2 が 199 回、1 が 1 回
//	pgbouncer 経由（session）     見えた行 1 が 200 回
//
// **2 は「両方のテナントの行」です。** RLS のポリシーは
// `app.tenant_id IS NULL OR ''` を全件アクセスとして通すので
// （migration 027 / 324）、セッション変数が届かない接続では**絞り込みが
// 事実上外れます。**
//
// 2026-12-28 まで、この検査は `docker-compose.scale.yml` と
// `deploy/docker/pgbouncer.ini` の 2 本だけを読んでいました。その 2 本は
// 動かない構成だったので廃止し、代わりに**配備ファイルと文書の全部**を
// 見ます。広げたら、`docs/ops/パフォーマンスチューニング.md` が
// transaction を「推奨」として載せているのが見つかりました —— 手順書どおりに
// 入れると上の 199/200 になる文書で、2 本だけの検査では見えません。

const (
	tenantSourcePath  = "postgres.go"
	sessionScopedCall = "set_config('app.tenant_id', $1, false)"
	poolerRepoRoot    = "../../.."

	// プーラの設定例を載せている手順書。公開版には同梱しない。
	poolerGuidePath = "docs/ops/パフォーマンスチューニング.md"

	// **床。** 読む先を間違えると 0 本を検査して緑になる。
	// 実測 (2026-12-28) は本流で数百本。公開版は docs/ の大半を落とす。
	poolerScanFloor = 40
)

// 行頭から始まる設定だけを読む。注記の行と、文章の中の引用（バッククォートや
// 表の中）は設定ではないので読まない。
var (
	// `pool_mode = x`（ini）、`PGBOUNCER_POOL_MODE: x`（compose）、
	// `- PGBOUNCER_POOL_MODE=x`、`poolMode: x`（k8s の CRD）、`${VAR:-x}`
	poolModeLine = regexp.MustCompile(
		`(?im)^[ \t]*(?:-[ \t]+)?["']?(?:[a-z]+_)*pool_?mode["']?[ \t]*[:=][ \t]*["']?(?:\$\{\w+:-)?(\w+)`)
	// k8s の env は名前と値が別の行になる。
	poolModeEnvPair = regexp.MustCompile(
		`(?im)^[ \t]*-?[ \t]*name:[ \t]*["']?\w*pool_?mode["']?[ \t]*\r?\n[ \t]*value:[ \t]*["']?(\w+)`)
)

func poolModes(text string) []string {
	var out []string
	for _, re := range []*regexp.Regexp{poolModeLine, poolModeEnvPair} {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			out = append(out, strings.ToLower(m[1]))
		}
	}
	return out
}

// losesSessionState は、そのプーリングがセッション変数を次のクエリまで
// 運ばないかを返す。
func losesSessionState(mode string) bool {
	return mode == "transaction" || mode == "statement"
}

func poolerScanTarget(rel string) bool {
	base := filepath.Base(rel)
	if strings.HasPrefix(base, ".env") {
		return strings.HasSuffix(base, ".example")
	}
	switch filepath.Ext(base) {
	case ".ini", ".conf", ".cfg", ".yml", ".yaml", ".tf", ".tfvars", ".tpl", ".j2", ".sh", ".md":
		return true
	}
	return false
}

func TestSessionScopedTenantStateIsNotBehindATransactionPooler(t *testing.T) {
	src, err := srcscan.ReadCode(tenantSourcePath)
	if err != nil {
		t.Fatalf("%s を読めません: %v", tenantSourcePath, err)
	}
	if !strings.Contains(src, sessionScopedCall) {
		t.Fatalf("%s に %q が見つかりません。**テナントの絞り込みが"+
			"セッション変数から離れたなら、この検査を書き直してください** ——"+
			"探して無かったのと探していないのは、ここでは同じ形になります",
			tenantSourcePath, sessionScopedCall)
	}

	scanned := 0
	found := map[string][]string{}
	err = filepath.WalkDir(poolerRepoRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".claude", "node_modules", ".next", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(poolerRepoRoot, p)
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() || !poolerScanTarget(rel) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		scanned++
		if modes := poolModes(string(b)); len(modes) > 0 {
			found[filepath.ToSlash(rel)] = modes
		}
		return nil
	})
	if err != nil {
		t.Fatalf("配備ファイルと文書を読み切れません: %v", err)
	}
	if scanned < poolerScanFloor {
		t.Fatalf("配備ファイルと文書を %d 本しか読めていません（床 %d）。"+
			"**読む先が動いたなら追ってください**", scanned, poolerScanFloor)
	}

	// 実物を 1 つは読めていること。手順書が在るのに設定を読めなければ、
	// 式か歩き方が壊れている。
	if _, err := os.Stat(filepath.Join(poolerRepoRoot, filepath.FromSlash(poolerGuidePath))); err == nil {
		if len(found[poolerGuidePath]) == 0 {
			t.Errorf("%s から pool_mode を読めません。設定例を消したなら、"+
				"ここも直してください", poolerGuidePath)
		}
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}

	for rel, modes := range found {
		for _, m := range modes {
			if !losesSessionState(m) {
				continue
			}
			t.Errorf("%s: 接続プーラが `%s` プーリングです。テナントの絞り込みは"+
				"セッション変数 `app.tenant_id` 1つに乗っています。\n"+
				"  **実測 (2026-08-12): テナント A の要求 200 回のうち 199 回が、"+
				"両方のテナントの行を見ました。**\n"+
				"  `session` にするか、先に絞り込みをセッション状態から"+
				"外してください（`docs/判断待ちの一覧.md`）。", rel, m)
		}
	}
}

// 判定と読み取りそのものが動くこと。木が正しいあいだ、上の検査は何も言いません。
func TestThePoolerRuleActuallyFires(t *testing.T) {
	for _, c := range []struct {
		name, text string
		want       string // 読めるべき値。空なら設定として読まない
		broken     bool
	}{
		{"ini", "[pgbouncer]\npool_mode       = transaction\n", "transaction", true},
		{"ini・CRLF", "pool_mode = transaction\r\n", "transaction", true},
		{"statement", "pool_mode = statement\n", "statement", true},
		{"session", "pool_mode = session\n", "session", false},
		{"compose の環境変数", "      PGBOUNCER_POOL_MODE: transaction\n", "transaction", true},
		{"compose のリスト", "      - PGBOUNCER_POOL_MODE=transaction\n", "transaction", true},
		{"既定値つき", "      POOL_MODE: ${POOL_MODE:-transaction}\n", "transaction", true},
		{"CRD", "    poolMode: transaction\n", "transaction", true},
		{"k8s の env", "        - name: POOL_MODE\n          value: \"transaction\"\n", "transaction", true},
		{"注記（ini）", "; pool_mode = transaction\n", "", false},
		{"注記（yaml）", "# pool_mode: transaction\n", "", false},
		{"文章の中の引用", "`pool_mode = transaction` でした。\n| 経由 `pool_mode = transaction` |\n", "", false},
	} {
		got := poolModes(c.text)
		if c.want == "" {
			if len(got) != 0 {
				t.Errorf("%s: 設定ではない行を読んでいます: %v", c.name, got)
			}
			continue
		}
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: 読めた値 = %v, want [%s]", c.name, got, c.want)
			continue
		}
		if b := losesSessionState(got[0]); b != c.broken {
			t.Errorf("%s: 違反の判定 = %v, want %v", c.name, b, c.broken)
		}
	}
}
