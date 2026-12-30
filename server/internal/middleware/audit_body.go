package middleware

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"

	"github.com/edr-platform/server/internal/secretfield"
)

// auditBodyLimit — 1 行に残す本文の上限。
//
// ★**この上限は「切ったあとも JSON として読めること」と組である。** 以前は
// `body[:500] + "..."` と素の文字列として切っていたので、**保存された本文は
// JSON として壊れていた** —— 実測 (2026-12-02、検証 EC2): 本文のある 306 行の
// うち 8 行が 503 バイトで切られており、`/api/v1/settings` の 4 行は 14 番目の
// `server_grpc_url` が途中で終わっていた。`(request_body)::jsonb` でキャストすると
// `invalid input syntax for type json` で落ちる。**監査ログを機械で読もうと
// した人は「読めない」に当たる。**
const auditBodyLimit = 500

// auditBody は、控えを作る材料。
type auditBody struct {
	head        []byte // 先頭（最大 auditPeekLimit バイト）
	cut         bool   // head が本文の全部ではない（続きがある・読み切れなかった）
	contentType string // 送り手の申告。**そのまま写さない**（auditMediaType）
	declared    int64  // 送り手の申告した長さ。分からなければ負
}

// redactAuditBody は監査ログに残す本文を作る。
//
//  1. 経路が資格情報そのものを運ぶなら、丸ごと落とす（/auth/・password）
//  2. JSON なら、**項目名**が秘密の値だけを伏せ字にする（入れ子も辿る）。
//     項目名の付かない値は、秘密かどうかを判定できないので残さない
//  3. 上限を超える JSON・途中で切れた JSON は、**項目名の一覧**に落とす
//  4. それ以外は中身を残さず、**種類と長さ**だけにする
//
// ★**2 が経路の列挙を置き換える。** 経路で守ると、秘密を運ぶ経路が増える
// たびに漏れる（`internal/secretfield` の冒頭に実測がある）。項目名で守れば、
// 新しい経路でも同じ綴りなら網にかかる。
//
// ★**3 で値ではなく項目名を残すのは、それが監査の中身だからである。**
// 「どの鍵を送ったか」は読める必要がある —— P5-46 の実機確認は、まさに
// この一覧（14 鍵が毎回送られている）を読んで成立した。丸ごと `[redacted]`
// にすると、その確認はできなくなっていた。
//
// ★**4 で中身を探さないのは、項目名が無ければ見分けようがないからである。**
// 以前は秘密らしい綴りを探し、無ければ先頭 500 バイトを残していた。PEM の
// 秘密鍵や、本文が共有秘密そのものの SCEP の登録は、その綴りを含まない。
//
// 戻り値は 1 の印を除いて必ず JSON なので、妥当な UTF-8 で NUL を含まない。
// どちらかを破ると PostgreSQL が断り、**監査の行が丸ごと欠ける**。
func redactAuditBody(path string, b auditBody) string {
	if sensitiveAuditPath(path) {
		return "[redacted]"
	}
	if len(b.head) == 0 {
		return ""
	}
	if b.cut {
		if names, ok := cutJSONFieldNames(b.head); ok {
			return fieldSummary(names)
		}
		return omittedSummary(b)
	}

	parsed, ok := parseJSONContainer(b.head)
	if !ok {
		return omittedSummary(b)
	}
	if out := marshalAuditBody(maskSecretValues(parsed, false)); len(out) <= auditBodyLimit {
		return out
	}
	return fieldSummary(topLevelFieldNames(parsed))
}

// parseJSONContainer は、本文が JSON のオブジェクトか配列として最後まで読める
// ときだけ ok を返す。素の文字列や数値は、項目名が無いので数えない。
func parseJSONContainer(body []byte) (parsed any, ok bool) {
	err := json.Unmarshal(body, &parsed)
	switch parsed.(type) {
	case map[string]any, []any:
		return parsed, err == nil
	}
	return nil, false
}

// fieldSummary は項目名の一覧を、auditBodyLimit に収まる所まで入れる。
// 文字列の途中では切らない（JSON と UTF-8 のどちらも壊れるため）。
func fieldSummary(names []string) string {
	fields := []string{}
	size := len(`{"_truncated":true,"_fields":[]}`)
	for _, name := range names {
		if size += len(marshalAuditBody(name)) + 1; size > auditBodyLimit { // +1 は区切りの ,
			break
		}
		fields = append(fields, name)
	}
	sort.Strings(fields)
	return marshalAuditBody(auditFieldSummary{Truncated: true, Fields: fields})
}

// cutJSONFieldNames は、途中で切れた JSON の上の階層の項目名を、読めなくなる
// 所まで順に返す。ok は「ここまでは JSON として読める」。最初の文字だけでは
// 決めない —— `[` で始まる設定ファイルや `{` で始まるただの文章があり、
// それを JSON とみなすと中身の一部を項目名として残してしまう。
func cutJSONFieldNames(head []byte) (names []string, ok bool) {
	var whole json.RawMessage
	probe := json.NewDecoder(bytes.NewReader(head))
	switch err := probe.Decode(&whole); {
	case err == nil:
		// 値が 1 つ終わった。後ろに空白以外が続くなら、全体は JSON ではない。
		if _, err := probe.Token(); !errors.Is(err, io.EOF) {
			return nil, false
		}
	case !errors.Is(err, io.ErrUnexpectedEOF):
		return nil, false
	}

	dec := json.NewDecoder(bytes.NewReader(head))
	switch tok, err := dec.Token(); {
	case err != nil:
		return nil, false // 途中で切れた素の文字列など
	case tok == json.Delim('['):
		return nil, true // 配列。上の階層に項目名は無い
	case tok != json.Delim('{'):
		return nil, false
	}
	for dec.More() {
		tok, _ := dec.Token() // 失敗なら tok は nil。項目名の途中で切れている
		name, isName := tok.(string)
		if !isName {
			break
		}
		names = append(names, name)
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			break
		}
	}
	return names, true
}

// auditOmittedBody — 中身を残せない本文の代わりに残す形。
//
// 長さは、分かり方で項目名を変える。**控えに読んだ長さを全長と書かない。**
type auditOmittedBody struct {
	Omitted  bool   `json:"_omitted"`
	Type     string `json:"_type"`
	Bytes    *int64 `json:"_bytes,omitempty"`          // 最後まで読んで数えた長さ
	Declared *int64 `json:"_declared_bytes,omitempty"` // 送り手の申告（Content-Length）
	AtLeast  *int64 `json:"_bytes_at_least,omitempty"` // 全長は不明。読めた分だけ
}

func omittedSummary(b auditBody) string {
	s := auditOmittedBody{Omitted: true, Type: auditMediaType(b.contentType)}
	n := int64(len(b.head))
	switch {
	case !b.cut:
		s.Bytes = &n
	case b.declared >= n:
		s.Declared = &b.declared
	default:
		s.AtLeast = &n
	}
	return marshalAuditBody(s)
}

func marshalAuditBody(v any) string {
	out, err := json.Marshal(v)
	if err != nil {
		return "[redacted]" // 作れないものは残さない
	}
	return string(out)
}

// auditMediaTypes — 控えに書いてよい種類。
//
// Content-Type は送り手が自由に書けるので、秘密・制御文字・長大な値が入り得る。
// **値を写さず、この一覧にある名前だけを書く。** 無ければ "other"。
var auditMediaTypes = map[string]bool{
	"application/json":                  true,
	"application/octet-stream":          true,
	"application/pkcs8":                 true,
	"application/x-pem-file":            true,
	"application/x-pkcs12":              true,
	"application/x-www-form-urlencoded": true,
	"application/x-yaml":                true,
	"application/xml":                   true,
	"application/yaml":                  true,
	"application/zip":                   true,
	"application/gzip":                  true,
	"multipart/form-data":               true,
	"text/csv":                          true,
	"text/plain":                        true,
	"text/xml":                          true,
	"text/yaml":                         true,
	"text/x-yaml":                       true,
}

func auditMediaType(contentType string) string {
	if contentType == "" {
		return "none"
	}
	name, _, _ := strings.Cut(contentType, ";")
	name = strings.ToLower(strings.TrimSpace(name))
	if auditMediaTypes[name] {
		return name
	}
	return "other"
}

// auditFieldSummary — 本文が上限を超えたときに残す形。値は持たない。
type auditFieldSummary struct {
	Truncated bool     `json:"_truncated"`
	Fields    []string `json:"_fields"`
}

// maskSecretValues は、秘密の項目名の値だけを伏せ字に置き換えた写しを返す。
//
// **入れ子を辿る。** 通知チャンネルの `smtp_password` は `config` の中に
// あり、上の階層だけ見る実装では素通りする（実測の 8 行がこれ）。
//
// named は、v が項目名の下にあるか。**項目名の付かない文字列と数値は伏せる** ——
// 配列だけの本文（`["…"]`）は、名前で判定する網をそのまま通り抜ける。
func maskSecretValues(v any, named bool) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			if secretfield.Name(k) && !isEmptyValue(val) {
				out[k] = secretfield.Redacted
				continue
			}
			out[k] = maskSecretValues(val, true)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			out[i] = maskSecretValues(val, named)
		}
		return out
	case string, float64:
		if !named && !isEmptyValue(t) {
			return unnamedValue
		}
		return v
	default:
		return v
	}
}

// unnamedValue は、項目名が無いので残さなかった値の印。秘密と決まったわけでは
// ないので、secretfield.Redacted（「設定されている」）とは分ける。
const unnamedValue = "__unnamed__"

// isEmptyValue — 空の値は伏せない。
//
// 伏せると「設定されている」と読めてしまう。`RedactedSecret` の注記が
// 「空文字にしてはいけない」と言っているのと同じ理由を逆から見たもので、
// **空に伏せ字を置くのは「入っている」という嘘になる。** 実測の
// `claude_api_key` はまさに空（`settings` 表の長さ 0）だった。
func isEmptyValue(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	default:
		return false
	}
}

// topLevelFieldNames は上の階層の項目名を並べて返す（ソート済み）。
func topLevelFieldNames(v any) []string {
	m, ok := v.(map[string]any)
	if !ok {
		return nil
	}
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}
