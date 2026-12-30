package redact

// command.go — 端末のイベントを保存する前に、コマンドに書かれた秘密の値を伏せる。
//
// 実測 (2026-12-25、検証 EC2): 運用者が `curl -H "Authorization: Bearer <PAT>"` と
// 打った行が、events に 8 件・alerts に 8 件、値のまま残っていた。うち 1 種類は
// 現用のトークンで、アラートの詳細を開ける人なら誰でも読めた。
//
// 決めごと:
//
//   - 伏せるのは**値だけ**。コマンド名・オプション名・`github_pat_` のような接頭辞は
//     残す（検知ルールと調査が読むのはそちら）。
//   - 検知は伏せた後の文字列を見る。だから、**コマンドの中身になりうる値は伏せない**
//     （`--token=$(curl …)`・パス・URL）。伏せると、攻撃者がそこへ書くだけで
//     検知から隠れられる。
//   - 形で分かるものだけを拾う。`net user bob P@ss /add` のように、どれが秘密かが
//     コマンドの文法でしか分からないものは残る。

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
)

// shape は秘密の形 1 つ。hints（小文字）のどれも含まない文字列には当たりようが
// ないので、正規表現を走らせない。ほとんどのイベントは 1 本も走らせずに抜ける。
type shape struct {
	hints []string
	re    *regexp.Regexp
}

func newShape(re string, hints ...string) shape {
	return shape{hints: hints, re: regexp.MustCompile(re)}
}

func (p shape) mayMatch(lower string) bool {
	for _, h := range p.hints {
		if strings.Contains(lower, h) {
			return true
		}
	}
	return false
}

// tokenShapes — 発行元が決めた形だけで秘密と分かるもの。$1 を残して後ろを伏せる。
var tokenShapes = []shape{
	newShape(`\b(github_pat_|gh[pousr]_)[A-Za-z0-9_]{20,}`, "github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
	newShape(`\b(glpat-)[A-Za-z0-9_-]{16,}`, "glpat-"),
	newShape(`\b(npm_)[A-Za-z0-9]{30,}`, "npm_"),
	newShape(`\b(xox[abeoprs]-|xapp-)[A-Za-z0-9-]{10,}`, "xox", "xapp-"),
	newShape(`(hooks\.slack\.com/(?:services|workflows|triggers)/)[A-Za-z0-9/_-]+`, "hooks.slack.com"),
	newShape(`\b([sr]k_live_|whsec_)[A-Za-z0-9]{10,}`, "k_live_", "whsec_"),
	newShape(`\b(sk-(?:ant|proj)-)[A-Za-z0-9_-]{16,}`, "sk-ant-", "sk-proj-"),
	newShape(`\b(AIza)[A-Za-z0-9_-]{35}`, "aiza"),
	newShape(`\b(eyJ)[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`, "eyj"),
	newShape(`(-----BEGIN [A-Z ]*PRIVATE KEY-----)[^-]+`, "private key-----"),
}

// secretValue — 値 1 つ。引用符の中か、空白・区切りまで。
const secretValue = `("[^"\s]+"|'[^'\s]+'|[^\s"';|&<>\\]+)`

// namedSecrets — 名前から秘密と分かるもの。$1 が名前の側、$2 が値。
var namedSecrets = []shape{
	newShape(`(?i)(authorization["']?\s*[:=]\s*["']?(?:(?:bearer|basic|token|digest|negotiate)\s+)?)`+secretValue, "authorization"),
	newShape(`(?i)(x-(?:aws-ec2-metadata-token|api-key|auth-token|vault-token)["']?\s*:\s*["']?)`+secretValue, "x-aws-ec2-metadata-token", "x-api-key", "x-auth-token", "x-vault-token"),
	newShape(`(?i)((?:^|[\s"'])--?(?:password|passwd|pass|pwd|token|api[-_]?key|secret|client[-_]secret|access[-_]token|auth[-_]token|secret[-_]key)(?:\s+|=))`+secretValue, "-pass", "-pwd", "-token", "-api-", "-api_", "-apikey", "-secret", "-client", "-access", "-auth"),
	newShape(`(?i)((?:\$(?:\w+[:.])*)?\b[a-z0-9_]*(?:password|passwd|secret|token|api_?key|access_key|private_key)["']?\s*=\s*)`+secretValue, "password", "passwd", "secret", "token", "key"),
	// curl は 1 行に何組でも書ける（--next）ので、オプションごとに 1 つずつ当てる。
	newShape(`(?i)(\s(?:-[a-z]*u\s*|--(?:proxy-)?user[\s=])["']?[^\s:"']+:)`+secretValue, "curl"),
	newShape(`(\bsshpass\s+-p\s*)`+secretValue, "sshpass"),
	newShape(`(\bmysql(?:dump|admin)?\s(?:[^|;&]*?\s)??-p)`+secretValue, "mysql"),
	newShape(`(?i)(\bconvertto-securestring\s+(?:-string\s+)?)("[^"\s]+"|'[^'\s]+')`, "convertto-securestring"),
}

// urlUserinfo — scheme://user:pass@host の pass。
var urlUserinfo = newShape(`(://[^\s/:@"']*:)[^\s/@"']+@`, "@")

// Command は、コマンド行やスクリプトの文字列から秘密の値だけを伏せて返す。
// 何度通しても同じ結果になる。
func Command(s string) string {
	lower := strings.ToLower(s) // 伏せても目印は増えないので、最初の 1 回でよい
	for _, p := range tokenShapes {
		if p.mayMatch(lower) {
			s = p.re.ReplaceAllString(s, "${1}"+Placeholder)
		}
	}
	if urlUserinfo.mayMatch(lower) {
		s = urlUserinfo.re.ReplaceAllString(s, "${1}"+Placeholder+"@")
	}
	for _, p := range namedSecrets {
		if p.mayMatch(lower) {
			s = replaceNamed(p.re, s)
		}
	}
	return s
}

func replaceNamed(re *regexp.Regexp, s string) string {
	locs := re.FindAllStringSubmatchIndex(s, -1)
	if locs == nil {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range locs {
		name, val := s[m[2]:m[3]], s[m[4]:m[5]]
		if !isLiteralSecret(name, val) {
			continue
		}
		b.WriteString(s[last:m[4]])
		if q := val[:1]; q == `"` || q == `'` {
			b.WriteString(q + Placeholder + q)
		} else {
			b.WriteString(Placeholder)
		}
		last = m[5]
	}
	b.WriteString(s[last:])
	return b.String()
}

// runnable は、実行するものの名前（コマンドレットかプログラムのファイル）。変数に入れて
// 後で動かせるので、引用符の中でも伏せない。
var runnable = regexp.MustCompile(`(?i)^(?:[a-z]+-[a-z]+|.*\.(?:exe|dll|ps1|psm1|bat|cmd|vbs|js|hta|sh|py))$`)

// isLiteralSecret は、val がそのまま秘密として使われる値か。展開・パス・URL・
// 次のオプションは秘密ではなく、検知と調査が読むべきもの。
func isLiteralSecret(name, val string) bool {
	// .NET のアセンブリ名（PublicKeyToken=31bf3856ad364e35）は公開の値。
	if strings.HasSuffix(strings.ToLower(strings.TrimRight(name, " \t=")), "publickeytoken") {
		return false
	}
	v := strings.Trim(val, `"'`)
	if v == val && strings.Contains(name, "=") {
		// 引用符の無い代入の右辺は、式かもしれない。PowerShell の変数への代入なら
		// 必ず式で（$token=Invoke-Mimikatz）、ほかの言語でも呼び出しは式。
		if strings.HasPrefix(name, "$") || strings.Contains(v, "(") {
			return false
		}
	}
	if runnable.MatchString(v) {
		return false
	}
	if v == "" || strings.HasPrefix(v, Placeholder) || strings.HasSuffix(v, Placeholder) {
		return false
	}
	// 設定の 0/1 や真偽（FilterAdministratorToken=0 など）は、伏せると証拠が消える。
	switch strings.ToLower(v) {
	case "true", "false", "null", "none":
		return false
	}
	if len(v) < 3 {
		return false
	}
	if strings.ContainsAny(v[:1], "-/~.()@%{[$=") || v[1] == ':' {
		return false
	}
	return !strings.Contains(v, "$(") && !strings.Contains(v, "`") && !strings.Contains(v, "://")
}

// mayHoldSecret は、どれかの形に当たる可能性があるか。
func mayHoldSecret(s string) bool {
	lower := strings.ToLower(s)
	if urlUserinfo.mayMatch(lower) {
		return true
	}
	for _, list := range [][]shape{tokenShapes, namedSecrets} {
		for _, p := range list {
			if p.mayMatch(lower) {
				return true
			}
		}
	}
	return false
}

// JSON は、JSON の中の文字列の値すべてに Command を当てて返す。
// 伏せるものが無ければ、渡されたバイト列をそのまま返す。
func JSON(raw []byte) []byte {
	if !mayHoldSecret(string(raw)) {
		return raw
	}
	out, err := maskJSON(raw)
	if err == nil {
		return out
	}
	// JSON として扱えない。元のまま返さず、形で分かるトークンだけは伏せる。
	for _, p := range tokenShapes {
		raw = p.re.ReplaceAll(raw, []byte("${1}"+Placeholder))
	}
	return raw
}

func maskJSON(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // 64 ビットの整数を float64 で丸めない
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("JSON の後ろに続きがあります")
	}
	changed := false
	v = walkStrings(v, &changed)
	if !changed {
		return raw, nil
	}
	return json.Marshal(v)
}

func walkStrings(v any, changed *bool) any {
	switch t := v.(type) {
	case string:
		r := Command(t)
		if r != t {
			*changed = true
		}
		return r
	case map[string]any:
		for k, x := range t {
			t[k] = walkStrings(x, changed)
		}
	case []any:
		for i, x := range t {
			t[i] = walkStrings(x, changed)
		}
	}
	return v
}
