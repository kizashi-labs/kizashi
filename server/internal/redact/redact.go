// Package redact は、ログや trace に出す前に URL から秘密を伏せる。
//
// ★**WebSocket はヘッダを付けられないので、トークンはクエリで来る。**
// ブラウザの WebSocket API には Authorization を載せる手段が無いため、
// `/ws/alerts?token=<JWT>` の形で渡している。これ自体は仕様上避けられない。
// 避けられるのは**それをそのままログへ書くこと**。
//
// 実測 (2026-11-12、検証 EC2): api のアクセスログに有効な管理者 JWT が
// 平文で並んでいた。
//
//	[GIN] … | 200 | 59.94s | … | GET "/ws/alerts?token=eyJhbGciOiJIUzI1NiI…"
//
// `docker logs kizashi-api` を読める人は、その JWT をそのまま使える
// （role=admin、exp まで有効）。ログは Loki やファイルへ流れ、バックアップにも
// 入るので、消すのは実際には難しい。
package redact

import (
	"net/url"
	"sort"
	"strings"
)

// Placeholder — 伏せた値の代わりに出す文字列。
const Placeholder = "***"

// sensitiveQueryKeys — 値を伏せるクエリの名前（小文字で比較する）。
//
// ★**増やすときは実際に使われている名前を確かめること。** 使われていない
// 名前を並べても何も守らないし、使われているのに抜けていると平文で出る。
var sensitiveQueryKeys = map[string]struct{}{
	"token":         {},
	"access_token":  {},
	"refresh_token": {},
	"id_token":      {},
	"api_key":       {},
	"apikey":        {},
	"key":           {},
	"secret":        {},
	"password":      {},
	"passwd":        {},
	"pwd":           {},
	"code":          {},
	"signature":     {},
	"sig":           {},
}

// IsSensitiveQueryKey は name を伏せるべきかを返す（大小は区別しない）。
func IsSensitiveQueryKey(name string) bool {
	_, ok := sensitiveQueryKeys[strings.ToLower(name)]
	return ok
}

// Query は生のクエリ文字列から、秘密の値だけを伏せて返す。
//
// ★**解析に失敗したときは、クエリを丸ごと伏せる。** 壊れたクエリを
// 「伏せる名前が見つからなかった」として素通しすると、そこに入っている
// トークンが出る。読めないものは安全側に倒す。
func Query(raw string) string {
	if raw == "" {
		return ""
	}
	vals, err := url.ParseQuery(raw)
	if err != nil {
		// 名前と値の対応が読めない。1 つでも秘密がありえるなら全部伏せる。
		return Placeholder
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		keys = append(keys, k)
	}
	// 並びを決める（ログの差分を読めるようにするため。url.Values は順序を持たない）
	sort.Strings(keys)

	var b strings.Builder
	for _, k := range keys {
		for _, v := range vals[k] {
			if b.Len() > 0 {
				b.WriteByte('&')
			}
			b.WriteString(url.QueryEscape(k))
			b.WriteByte('=')
			if IsSensitiveQueryKey(k) && v != "" {
				b.WriteString(Placeholder)
			} else {
				b.WriteString(url.QueryEscape(v))
			}
		}
	}
	return b.String()
}

// PathWithQuery は "パス?クエリ" の形（gin のログが渡す形）を受けて、
// クエリ側の秘密だけを伏せて返す。
func PathWithQuery(p string) string {
	i := strings.IndexByte(p, '?')
	if i < 0 {
		return p
	}
	q := Query(p[i+1:])
	if q == "" {
		return p[:i]
	}
	return p[:i] + "?" + q
}

// URL は絶対 URL / 相対 URL の文字列から、クエリの秘密を伏せて返す。
// trace の属性（http.url）に入れる前に通す。
func URL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		// 解析できない。クエリらしき部分があるなら安全側に倒す。
		return PathWithQuery(raw)
	}
	if u.RawQuery == "" {
		return raw
	}
	u.RawQuery = Query(u.RawQuery)
	return u.String()
}
