// Package rulebundle verifies and applies the署名済みルールバンドル on the endpoint.
//
// 設計は docs/design/ルール配布設計.md 3-4。サーバ側は
// server/internal/rulebundle（別モジュールなので import できない）。
//
// **版の計算は両側で一致していなければなりません。** ずれると、端末は
// 正しいバンドルを「版が違う」として捨て、しかも**取りに来続けます**。
// 一致は proto/rulebundle/golden_vector.json で両側が自分を検査します。
//
// ここが守ること:
//
//   - **検証に通ったものだけ**をディスクへ置く
//   - 落ちたときは**前の版で走り続ける**。空のルール集合に置き換えない
//     （取得できない＝検知を止める、にしない）
//   - 告げられた版と中身の版が違うものは捨てる（再生攻撃）
package rulebundle

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// SchemaVersion は Bundle の形。知らない版は捨てます。
const SchemaVersion = 1

// RulesPublicKeyPEM は、ルールバンドル専用の検証鍵。
//
// **更新物の鍵（vendorsig.VendorPublicKey）を流用しません。** あちらは
// エージェント更新のマニフェストを認証する鍵で、共用すると「ルールを
// 公開する権限」が「任意のバイナリに署名する権限」になります
// （docs/design/ルール配布設計.md 3-3）。
//
// サーバ側（server/internal/rulebundle/signing_key.go）と同じ値であることを
// cross_module_test.go が確かめます。
const RulesPublicKeyPEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEVyK+awU3l6F9gCzwfqcMLuE90dn5
qb4o1BZZLzQ/A38QvscIcmUL6I8VUx8y0JjtxKmF2HHiLkXPiIHGS+jfCg==
-----END PUBLIC KEY-----`

// Rule is one YARA rule as the endpoint receives it.
type Rule struct {
	Name     string   `json:"name"`
	Content  string   `json:"content"`
	Severity string   `json:"severity"`
	Tags     []string `json:"tags,omitempty"`
}

// Bundle is what the endpoint downloads and verifies.
type Bundle struct {
	SchemaVersion int    `json:"schema_version"`
	Version       string `json:"version"`
	GeneratedAt   string `json:"generated_at"`
	YARA          []Rule `json:"yara"`
}

var (
	// ErrBadSignature は署名が合わないこと。
	ErrBadSignature = errors.New("rulebundle: 署名が合いません")
	// ErrVersionMismatch は署名は通ったが版が食い違うこと。
	ErrVersionMismatch = errors.New("rulebundle: 告げられた版と中身の版が違います")
)

// ParsePublicKey reads the embedded rule-signing public key.
// publicKeyPEM は ParsePublicKey が実際に読む鍵。
//
// **本物は上の定数 RulesPublicKeyPEM です。** ここを変数にしてあるのは、
// 端末側の通し検査（rule_bundle_e2e_test.go）が使い捨ての鍵で「正しい
// バンドル」を作れるようにするためだけです —— 本物の秘密鍵は手元にも
// サーバにも無いので、埋め込んだ鍵で通る署名を検査の中では作れません。
//
// **既定が本物であることは、別の鍵で署名した物が弾かれること
// （TestAForeignKeyIsRejected）と、サーバ側と一致すること
// （TestEmbeddedKeyMatchesTheServer）が押さえています。**
var publicKeyPEM = RulesPublicKeyPEM

func ParsePublicKey() (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		return nil, errors.New("rulebundle: 公開鍵の PEM ブロックがありません")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("rulebundle: 公開鍵を解釈できません: %w", err)
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("rulebundle: 公開鍵が ECDSA ではありません")
	}
	return ec, nil
}

// ComputeVersion hashes the rule set exactly as the server does.
//
// **サーバの server/internal/rulebundle.version と 1 バイトも違ってはいけません。**
// 名前で並べ替えてから、{schema_version, yara} だけを JSON にして SHA-256。
// generated_at は入れません（同じ中身なら同じ版＝取り直しが起きない）。
func ComputeVersion(rules []Rule) (string, error) {
	sorted := make([]Rule, len(rules))
	copy(sorted, rules)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	payload, err := json.Marshal(struct {
		SchemaVersion int    `json:"schema_version"`
		YARA          []Rule `json:"yara"`
	}{SchemaVersion, sorted})
	if err != nil {
		return "", fmt.Errorf("rulebundle: 版を計算できません: %w", err)
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), nil
}

// RuleBoundary は一式の行と行の間に挟む注記（scanner.RuleBoundary と同じ文字列）。
//
// **端末は一式を 1 本の文字列に連結して読む。** 1 つの行が開いた `/*` で
// 終わると、以前は後ろの行が次の `*/` まで黙って注記になった（2026-12-08、
// packers の Borland の行が SharedStrings を含む 181 本の見出しを飲み込んでいた）。
// 境は YARA としても正しい注記で、開いた `/*` があればここで閉じる。走査器は
// 境で字句を区切り、境をまたいだ注記・括弧を、その行の誤りとして数える。
const RuleBoundary = "/* edr:rule-boundary */"

// JoinRuleText は行を境（RuleBoundary）で区切って 1 本にする。
func JoinRuleText(parts ...string) string {
	return strings.Join(parts, "\n"+RuleBoundary+"\n")
}

// RuleText concatenates the bundle's rules into what the YARA scanner loads.
func (b *Bundle) RuleText() string {
	var sb strings.Builder
	for i, r := range b.YARA {
		if i > 0 {
			sb.WriteString("\n" + RuleBoundary + "\n")
		}
		sb.WriteString(r.Content)
	}
	return sb.String()
}

// MemoryTag marks a rule the operator has cleared for the always-on memory scan.
//
// **印の無いルールはメモリ走査に載せません。** ファイル用のルールは純 Go の
// エンジンで任意の実行可能メモリに当てると過剰に一致し、JIT の RWX ページで
// 誤検知が溢れます（agent/cmd/agent/memscan.go の runMemoryScanService）。
// 大小文字は区別しません。
const MemoryTag = "memory"

// MemoryRules returns the rules tagged for the memory scanner.
func (b *Bundle) MemoryRules() []Rule {
	var out []Rule
	for _, r := range b.YARA {
		for _, t := range r.Tags {
			if strings.EqualFold(strings.TrimSpace(t), MemoryTag) {
				out = append(out, r)
				break
			}
		}
	}
	return out
}

// MemoryRuleText concatenates MemoryRules the way RuleText does.
func (b *Bundle) MemoryRuleText() string {
	return (&Bundle{YARA: b.MemoryRules()}).RuleText()
}

// generatedAt parses the signed generated_at field.
func (b *Bundle) generatedAt() (time.Time, error) {
	return time.Parse(time.RFC3339, b.GeneratedAt)
}
