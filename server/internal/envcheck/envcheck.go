// Package envcheck は `.env` の値が docker compose に渡る前に変形しないかを見る。
//
// **api 側では検出できません。** コンテナに届くのは展開後の値だけで、それが
// 運用者の書いた値と同じかどうかを知る手がかりがありません。検出できるのは
// compose に渡す前、つまりホスト上だけです。
//
// 2026-09-05 の実害（検証EC2）: `ADMIN_PASSWORD` に `$` を含む 12 文字を書いた
// ところ、compose が `$名前` を未定義の変数参照として展開し、コンテナには
// **7 文字**が届いた。api はその 7 文字をハッシュ化して保存し、ログには
//
//	ADMIN_PASSWORD_RESET=true のため admin@example.com のパスワードを
//	.env の値で上書きし、ロックを解除しました rows=1
//
// と出た。**上書きは確かに起きており、ログもハッシュも「成功」だった。**
// それでもログインは 401 で、外形は「パスワードが違う」としか見えない。
//
// **「上書きが起きたこと」と「意図した値が入ったこと」は別の問い。**
package envcheck

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// Severity は指摘の重さ。
type Severity string

const (
	// SeverityError — 秘密系のキー。ずれると「認証だけ失敗する」形になり、
	// 原因に辿り着くのが極端に難しい。
	SeverityError Severity = "error"
	// SeverityWarn — それ以外。ずれても多くは起動時に気づける。
	SeverityWarn Severity = "warn"
)

// Finding は 1 件の指摘。
type Finding struct {
	Line     int
	Key      string
	Severity Severity
	Reason   string
	Hint     string
}

// secretKeyParts — 値がずれたときに「認証だけ失敗する」形になるキー。
//
// **前方一致でも後方一致でもなく「含む」で見ます。** この repo の綴りは
// `PASSWORD` / `SMTP_PASSWORD` / `JWT_SECRET` / `API_KEY` と揺れており、
// 一覧に足し忘れた綴りが素通りするのがいちばん怖い形です。
var secretKeyParts = []string{"PASSWORD", "PASS", "SECRET", "TOKEN", "KEY", "CREDENTIAL"}

func isSecretKey(key string) bool {
	k := strings.ToUpper(key)
	for _, p := range secretKeyParts {
		if strings.Contains(k, p) {
			return true
		}
	}
	return false
}

// Check は `.env` の中身を読み、compose に渡ると変形する値を返す。
//
// **値そのものは Finding に入れません。** 秘密が診断出力・端末履歴・
// チケットに漏れるのを防ぐためで、これは #994 と同じ理由です
// （「権限がある」と「見せてよい」は別の問い）。
func Check(r io.Reader) ([]Finding, error) {
	var out []Finding
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	line := 0
	for sc.Scan() {
		line++
		raw := sc.Text()
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		eq := strings.Index(raw, "=")
		if eq < 0 {
			continue
		}
		key := strings.TrimSpace(raw[:eq])
		val := raw[eq+1:]
		if key == "" {
			continue
		}

		sev := SeverityWarn
		if isSecretKey(key) {
			sev = SeverityError
		}
		add := func(reason, hint string) {
			out = append(out, Finding{Line: line, Key: key, Severity: sev, Reason: reason, Hint: hint})
		}

		// `$$` は compose の正式なエスケープなので、それを除いてから `$` を探す。
		// **先に `$$` を落とさないと、正しく書いてある値まで指摘してしまう。**
		if strings.Contains(strings.ReplaceAll(val, "$$", ""), "$") {
			add("値に `$` が含まれます。docker compose が変数参照として展開し、"+
				"未定義なら空文字に置き換わります（黙って別の値になります）",
				"`$` を含まない値にするか、`$$` と書いてください")
		}
		if strings.Contains(val, "#") {
			add("値に `#` が含まれます。行コメントとして切り落とされることがあります",
				"引用符で囲むか、`#` を含まない値にしてください")
		}
		if q := quoteMismatch(val); q != "" {
			add(q, "引用符を値の一部にしたい場合はエスケープしてください")
		}
		if val != strings.TrimSpace(val) {
			add("値の前後に空白があります。compose が落とすか、意図せず含まれます",
				"前後の空白を取り除いてください")
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf(".env の読み取りに失敗しました: %w", err)
	}
	return out, nil
}

// quoteMismatch は引用符が片側だけ付いている値を見つける。
func quoteMismatch(val string) string {
	v := strings.TrimSpace(val)
	if len(v) < 1 {
		return ""
	}
	for _, q := range []string{`"`, `'`} {
		hasPrefix := strings.HasPrefix(v, q)
		hasSuffix := strings.HasSuffix(v, q) && len(v) > 1
		if hasPrefix != hasSuffix {
			return fmt.Sprintf("引用符 %s が片側だけに付いています。compose の解釈と食い違います", q)
		}
	}
	return ""
}

// HasError は Finding に error 相当が含まれるかを返す。
func HasError(fs []Finding) bool {
	for _, f := range fs {
		if f.Severity == SeverityError {
			return true
		}
	}
	return false
}
