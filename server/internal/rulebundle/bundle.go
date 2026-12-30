// Package rulebundle builds the signed rule bundle that endpoints fetch.
//
// 設計は docs/design/ルール配布設計.md（台帳 P4-21）。要点だけ:
//
//   - 端末は「引きに行く」。本文をコマンドに載せない（量に上限が無い）
//   - 版は**中身のハッシュ**。採番だと巻き戻した版が「新しい」ことになる
//   - 署名は**更新物とは別の鍵**。同じ鍵を使うと、ルールを公開する権限が
//     エージェント更新に署名する権限になる
//
// **この層は署名しない。** 秘密鍵をサーバに置かない方針（台帳
// issue_signing_has_no_audit_trail）はここでも守る。組み立てと版の計算まで
// を担い、署名は鍵のある機械で `edr-cli rules publish` が行う。
package rulebundle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// SchemaVersion は Bundle の形。端末は知らない版を受け取ったら捨てる。
const SchemaVersion = 1

// Rule is one YARA rule as endpoints receive it.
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

	// Cycles は、どの順に並べても解けない参照の循環（名前の組）。署名する列
	// にも配る列にも入れない（Marshal に出ない）。公開する人に知らせるためだけ。
	Cycles [][]string `json:"-"`
}

// Build assembles a bundle and computes its version.
//
// **version は中身だけから決まる。** generated_at を含めると、同じ中身を
// 作り直すたびに別の版になり、端末が何度も取り直す。逆に含めないので、
// 中身が同じなら何度組み立てても同じ版＝取り直しは起きない。
//
// 並び順も版に効く。DB の返す順に依存すると、同じ中身で版が変わる。
// 版は名前で並べ替えてから数える（端末の ComputeVersion も同じ）。
//
// **配る順は名前順ではなく、参照先が先に来る順**（orderByReference）。端末は
// 一式を連結して読み、先に定義されたルールしか参照できないため。版は名前順で
// 数えるので配る順は版に効かない。並べ替えたときは目印（orderMarker）を足して
// 版を変え、名前順の一式を導入済みの端末にも取り直させる。
func Build(rules []Rule, now time.Time) (*Bundle, error) {
	byName := sortedByName(rules)
	ordered, cycles := orderByReference(byName)
	if !sameOrder(byName, ordered) {
		// 版は名前順で数えるので、並べ替えただけでは版が変わらない。
		// 名前順の一式を導入済みの端末は「同じ版」として取り直さず（304）、
		// 並べ替えが届かない。並べ替えたときだけ目印を入れて版を変える。
		ordered = append([]Rule{orderMarker}, ordered...)
	}
	version, err := version(ordered)
	if err != nil {
		return nil, err
	}
	return &Bundle{
		SchemaVersion: SchemaVersion,
		Version:       version,
		GeneratedAt:   now.UTC().Format(time.RFC3339),
		YARA:          ordered,
		Cycles:        cycles,
	}, nil
}

// orderMarker は、一式を依存順に並べ替えたことを版に効かせる目印のルール。
//
// **版は名前順で数える**（端末の ComputeVersion と同じ。変えると配布済みの
// 端末が正しい一式を捨てる）ので、配る順は版に効かない。名前順のまま公開
// した一式を導入済みの端末は、並べ替えた一式を「同じ版」として取りに来ない。
// 中身に目印を足して版を変える。並べ替えの規則を変えるときは名前の版を上げる。
//
// private で条件が false なので、一致も報告もしない（#2265 より前の走査器は
// private の印を残さないが、false は一致しないので同じ）。
var orderMarker = Rule{
	Name:     "EDR_Bundle_Dependency_Order_v1",
	Content:  "private rule EDR_Bundle_Dependency_Order_v1 { condition: false }",
	Severity: "low",
}

func sameOrder(a, b []Rule) bool {
	for i := range a {
		if a[i].Name != b[i].Name {
			return false
		}
	}
	return true
}

func sortedByName(rules []Rule) []Rule {
	sorted := make([]Rule, len(rules))
	copy(sorted, rules)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	return sorted
}

// version hashes the rule set (and nothing else), in name order whatever
// order rules come in.
func version(rules []Rule) (string, error) {
	rules = sortedByName(rules)
	payload, err := json.Marshal(struct {
		SchemaVersion int    `json:"schema_version"`
		YARA          []Rule `json:"yara"`
	}{SchemaVersion, rules})
	if err != nil {
		return "", fmt.Errorf("rulebundle: 版を計算できません: %w", err)
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), nil
}

// Marshal renders the bundle exactly as it will be signed and served.
//
// **署名するバイト列と配るバイト列は同じでなければならない。** 作り直すと
// 鍵の順や空白が変わり、検証だけが落ちる。署名も配信もこの関数を通す。
func (b *Bundle) Marshal() ([]byte, error) {
	raw, err := json.Marshal(b)
	if err != nil {
		return nil, fmt.Errorf("rulebundle: 書き出せません: %w", err)
	}
	return raw, nil
}
