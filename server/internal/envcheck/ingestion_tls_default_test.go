package envcheck

// **取り込み口（9091）の既定は mTLS。ただし既存の配備は切らない**（台帳 P1-13）。
//
// compose の `${INGESTION_TLS_ENABLED:-…}` を、3 通りの `.env` で実際に解き、
// ingestion と api が使う読み方（config.IngestionTLS）に通して確かめる:
//
//	.env に値が無い（既存の配備。以前の .env.example はコメントアウト）  平文を続ける
//	.env.example を写した（新しい配備）                                  mTLS
//	INGESTION_TLS_ENABLED=false を明示                                   平文
//
// ★**compose の既定を `true` にしてはいけない理由**: 既存の配備は `.env` に値を
// 持たないので、版を上げただけで ingestion が mTLS で上がり、CA を持たない
// 全端末が切れる（手順書 §6: 一度切れた端末は勝手には戻らない）。
// ★**`false` に戻してはいけない理由**: 「書かれていない」と「平文を選んだ」が
// 区別できなくなり、平文が明示なしに続く形に戻る。
//
// 本流は本流の対を、公開版（Kizashi）は overlay の対を見る。公開版の中では
// overlay がそのまま根に来るので、根の対だけを見る。

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/cert"
	"github.com/edr-platform/server/internal/config"
	"github.com/edr-platform/server/internal/srcscan"
)

// `  TLS_ENABLED: ${INGESTION_TLS_ENABLED:-legacy-unset}` の形（注記の行は除いて読む）。
var tlsEnabledEntry = regexp.MustCompile(`^\s*(TLS_ENABLED|INGESTION_TLS_ENABLED):\s*(.*?)\s*$`)

// `${INGESTION_TLS_ENABLED:-X}` / `${INGESTION_TLS_ENABLED-X}`。
var tlsEnabledExpr = regexp.MustCompile(`^"?\$\{INGESTION_TLS_ENABLED(:?-)([^}]*)\}"?$`)

type tlsPair struct {
	name    string
	compose string
	example string
}

func ingestionTLSPairs(t *testing.T) []tlsPair {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))
	pairs := []tlsPair{{
		name:    "本流",
		compose: filepath.Join(root, "docker-compose.yml"),
		example: filepath.Join(root, ".env.example"),
	}}
	if !exportedTree(t, root) {
		ov := filepath.Join(root, filepath.FromSlash(overlayPrefix))
		pairs = append(pairs, tlsPair{
			name:    "公開版（overlay）",
			compose: filepath.Join(ov, "docker-compose.yml"),
			example: filepath.Join(ov, ".env.example"),
		})
	}
	return pairs
}

// composeTLSExprs は compose が TLS_ENABLED（ingestion）と INGESTION_TLS_ENABLED（api）に
// 渡す式を返す。
func composeTLSExprs(t *testing.T, path string) map[string][]string {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- リポジトリ内の固定パス
	if err != nil {
		t.Fatalf("%s を読めません: %v", path, err)
	}
	out := map[string][]string{}
	for _, l := range srcscan.CodeLines(b) {
		if m := tlsEnabledEntry.FindStringSubmatch(l.Text); m != nil {
			out[m[1]] = append(out[m[1]], m[2])
		}
	}
	return out
}

// resolve は compose の `${VAR:-def}` / `${VAR-def}` を env で解く。
func resolve(t *testing.T, expr string, env map[string]string) string {
	t.Helper()
	m := tlsEnabledExpr.FindStringSubmatch(expr)
	if m == nil {
		t.Fatalf("INGESTION_TLS_ENABLED を素通しする式ではありません: %q "+
			"（固定値を書くと .env で切り替えられない。以前の公開版は \"false\" 固定だった）", expr)
	}
	v, ok := env["INGESTION_TLS_ENABLED"]
	if m[1] == ":-" && v == "" {
		return m[2]
	}
	if m[1] == "-" && !ok {
		return m[2]
	}
	return v
}

// readEnvExample は注記を除いた KEY=VALUE を読む。
func readEnvExample(t *testing.T, path string) map[string]string {
	t.Helper()
	b, err := os.ReadFile(path) // #nosec G304 -- リポジトリ内の固定パス
	if err != nil {
		t.Fatalf("%s を読めません: %v", path, err)
	}
	env := map[string]string{}
	for _, l := range srcscan.CodeLines(b) {
		k, v, ok := strings.Cut(strings.TrimSpace(l.Text), "=")
		if ok && k != "" {
			env[k] = strings.TrimRight(v, "\r")
		}
	}
	return env
}

func modeFor(t *testing.T, value string) config.IngestionTLSMode {
	t.Helper()
	t.Setenv("EDR_TEST_COMPOSED_TLS", value)
	m, err := config.IngestionTLS("EDR_TEST_COMPOSED_TLS")
	if err != nil {
		t.Fatalf("compose が渡す %q を読めません（ingestion も api も起動しない）: %v", value, err)
	}
	return m
}

func TestIngestionTLSDefault_NewIsMTLS_ExistingIsNotCut(t *testing.T) {
	for _, p := range ingestionTLSPairs(t) {
		t.Run(p.name, func(t *testing.T) {
			exprs := composeTLSExprs(t, p.compose)
			// ingestion（TLS_ENABLED）と api（INGESTION_TLS_ENABLED）の両方に渡ること。
			// 片方だけだと、api が平文のインストーラを配るか、その逆になる。
			for _, key := range []string{"TLS_ENABLED", "INGESTION_TLS_ENABLED"} {
				if len(exprs[key]) == 0 {
					t.Fatalf("%s: %s が compose にありません", p.compose, key)
				}
			}
			example := readEnvExample(t, p.example)

			for _, sc := range []struct {
				name string
				env  map[string]string
				want config.IngestionTLSMode
				why  string
			}{
				{"既存の配備（.env に値が無い）", map[string]string{}, config.IngestionTLSOffLegacyUnset,
					"mTLS に倒れれば CA を持たない全端末が切れ、false なら「平文を選んだ」と区別できない"},
				{"既存の配備（空の行が残っている）", map[string]string{"INGESTION_TLS_ENABLED": ""}, config.IngestionTLSOffLegacyUnset,
					"空の行も「書かれていない」と同じに扱わないと、同じく全端末が切れる"},
				{"新しい配備（.env.example を写した）", example, config.IngestionTLSOn,
					"新しい配備が平文で立つ（P1-13 の「既定は平文」）"},
				{"平文を明示", map[string]string{"INGESTION_TLS_ENABLED": "false"}, config.IngestionTLSOffExplicit,
					"明示した平文が効かない"},
				{"mTLS を明示（検証環境）", map[string]string{"INGESTION_TLS_ENABLED": "true"}, config.IngestionTLSOn,
					"検証環境（.env が true）が平文に落ちる"},
			} {
				for key, list := range exprs {
					for _, e := range list {
						if got := modeFor(t, resolve(t, e, sc.env)); got != sc.want {
							t.Errorf("%s: %s の %s が %v（want %v）—— %s", sc.name, p.compose, key, got, sc.want, sc.why)
						}
					}
				}
			}

			// 新しい配備は mTLS で**立つ**こと: ingestion は TLS_CERT_FILE が空なら
			// INGESTION_TLS_HOSTS が無いと起動を止める（cmd/ingestion/tls.go）。
			hosts, err := cert.ParseTLSHosts(example["INGESTION_TLS_HOSTS"])
			if err != nil || len(hosts) == 0 {
				t.Errorf("%s の INGESTION_TLS_HOSTS が空か読めません（%v）: mTLS の ingestion が起動しない", p.example, err)
			}
		})
	}
}
