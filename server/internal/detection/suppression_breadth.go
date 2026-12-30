package detection

import (
	"fmt"
	"regexp"
	"strings"
)

// 抑制ルールの「広さ」の判定。
//
// ── なぜこれが要るか ──
//
// 2026-08-14 まで、AlertPipeline は抑制ルールを見ていなかった（#760 で結線した）。
// リアルタイムのアラートはほぼ全部そちらが作るので、**運用者から見ると抑制ルールを
// 作っても何も止まらなかった**。この状態が続くと自然に起きることがある:
//
//	「効かないので、もっと広い条件にしてみる」
//
// 効かない原因は条件の狭さではなく結線の欠落だったので、広げても当然効かない。
// つまり **本番には「効かない前提で広げられたルール」が残っている可能性がある**。
// 結線した瞬間に、それが本当にアラートを消し始める。
//
// これは #760 が作った新しいリスクである。抑制が効くようになったこと自体は正しいが、
// 「効かない前提で溜まった設定が一斉に有効になる」副作用は測っていない。
// FP ソークの環境には抑制ルールが 0 件なので、そこでは何も見えない。
//
// ── 判定を 1 箇所に置く理由 ──
//
// この分類は 2 箇所から使う:
//
//	SuppressionMatcher.load()    catch-all を弾き、wide を警告する（実行時）
//	edr-cli suppressions audit   デプロイ前に運用者が棚卸しする（人間向け）
//
// 別々に実装すると「CLI では警告が出ないのにエンジンは弾く」（あるいは逆）が起きる。
// 抑制は「効いたり効かなかったりする」が最も分かりにくい機能なので、
// **人が見る判断とエンジンが下す判断を同じコードにする**。

// SuppressionBreadth はひとつの抑制ルールがどれだけ広く当たり得るかの分類。
type SuppressionBreadth int

const (
	// SuppressionNarrow は対象を絞れているルール。
	SuppressionNarrow SuppressionBreadth = iota
	// SuppressionWide は当たり得るが、絞り込みの手掛かりを 1 つも持たないルール。
	// 適用はするが警告する。
	SuppressionWide
	// SuppressionCatchAll は事実上すべてのアラートに当たるルール。**適用しない**。
	SuppressionCatchAll
)

func (b SuppressionBreadth) String() string {
	switch b {
	case SuppressionNarrow:
		return "narrow"
	case SuppressionWide:
		return "wide"
	case SuppressionCatchAll:
		return "catch-all"
	default:
		return "unknown"
	}
}

// maxAlertSeverity is the upper bound the alerts table enforces
// (migrations/001_init_schema.sql: CHECK (severity BETWEEN 1 AND 10)).
// A SeverityMax at or above it excludes nothing.
const maxAlertSeverity = 10

// hostnameRegexProbes are deliberately dissimilar hostnames used to detect a
// hostname_regex that narrows nothing.
//
// 正規表現は「短い＝広い」が成り立たない。`.*` は 2 文字で全部に当たり、
// `(?i)^(k8s-node-|kube-|ci-runner-|.*-build-|docker-host-|containerd-)` は
// 60 文字を超えるが狭い。長さで測ると必ず間違える。
//
// そこで**当ててみる**。互いに何も共有しない 3 つのホスト名すべてに一致する
// パターンは、現実のフリートでも全ホストに当たると見なす。`.*`・`^`・`(?i)`・
// `.` はここで落ちる。逆に `-dev-` や `^k8s-node-` は落ちない。
//
// これは推定であって証明ではない。判定を誤る方向は「広いのに narrow と言う」
// ではなく「狭いのに広いと言う」——警告が 1 行増えるだけで、アラートは消えない。
var hostnameRegexProbes = []string{"prod-db-01", "zz9-alpha", "Q"}

// minCommandLineFragment is the shortest command-line substring treated as a
// real condition. Command lines are long free-form strings, so a short fragment
// matches almost everything — the same failure mode as a one-character rule_name,
// but reached at a longer length.
const minCommandLineFragment = 8

// ClassifySuppression returns how broadly a rule can match, with a human-readable
// reason. The reason is written for the operator who has to decide whether to keep
// the rule, so it says what the rule will swallow — not which check tripped.
//
// 判定の骨組みは 2 段:
//
//   - **退化した条件** … 書かれてはいるが何も絞れないもの。1 文字の部分文字列、
//     全技法に前方一致する "T"、上限そのものの severity_max=10 など。
//     すべての条件が退化していれば catch-all で、これは条件ゼロと同じ意味を持つ。
//   - **具体的な条件** … 実際に絞れるもの。ひとつも無ければ wide。
//
// 閾値は「その条件が現実の値集合をどれだけ割るか」で決めてある。RuleName と
// Hostname は部分文字列一致、MITRETechnique は前方一致、AgentID は完全一致——
// 一致の仕方が違うので、同じ文字数でも絞り込みの強さは違う。
func ClassifySuppression(r SuppressionRule) (SuppressionBreadth, string) {
	ruleName := strings.TrimSpace(r.RuleName)
	hostname := strings.TrimSpace(r.Hostname)
	hostRe := strings.TrimSpace(r.HostnameRegex)
	tech := strings.ToUpper(strings.TrimSpace(r.MITRETechnique))
	agentID := strings.TrimSpace(r.AgentID)
	cmdline := strings.TrimSpace(r.CommandLine)
	parent := strings.TrimSpace(r.ParentProcess)
	dnsq := strings.TrimSuffix(strings.TrimSpace(r.DNSQuery), ".")
	fileHash := strings.TrimSpace(r.FileHash)

	var populated, degenerate []string

	if ruleName != "" {
		populated = append(populated, "rule_name")
		// 部分文字列一致。1 文字はほぼ全てのルール名に含まれる。
		if len(ruleName) <= 1 {
			degenerate = append(degenerate,
				fmt.Sprintf("rule_name=%q は 1 文字の部分文字列で、ほぼ全てのルール名に含まれる", ruleName))
		}
	}
	if hostname != "" {
		populated = append(populated, "hostname")
		if len(hostname) <= 1 {
			degenerate = append(degenerate,
				fmt.Sprintf("hostname=%q は 1 文字の部分文字列で、ほぼ全てのホスト名に含まれる", hostname))
		}
	}
	if hostRe != "" {
		populated = append(populated, "hostname_regex")
		switch re := compileHostnameRegex(hostRe); {
		case re == nil:
			// コンパイルできないパターンは matches() で一致しないので
			// 「何も絞らない」ではなく「何にも当たらない」。ただし
			// **条件として数えない**: これ 1 本だけのルールを narrow と
			// 呼ぶと、直した瞬間に何が起きるかが見えなくなる。
			degenerate = append(degenerate,
				fmt.Sprintf("hostname_regex=%q はコンパイルできない（このルールは何も抑制しない）", hostRe))
		case matchesAllProbes(re):
			degenerate = append(degenerate,
				fmt.Sprintf("hostname_regex=%q は互いに無関係なホスト名すべてに一致する。ホストを絞っていない", hostRe))
		}
	}
	if tech != "" {
		populated = append(populated, "mitre_technique")
		// 前方一致。"T" は技法を持つ全アラートに当たる。
		if tech == "T" {
			degenerate = append(degenerate,
				`mitre_technique="T" は前方一致なので、技法を持つ全アラートに当たる`)
		}
	}
	if cmdline != "" {
		populated = append(populated, "command_line_contains")
		// 部分文字列一致。コマンドラインは長い自由文字列なので、短い断片は
		// 事実上どのコマンドにも含まれる（"e" や "-" や "exe" など）。
		// rule_name より閾値を上げてあるのはそのため。
		if len(cmdline) < minCommandLineFragment {
			degenerate = append(degenerate,
				fmt.Sprintf("command_line_contains=%q は %d 文字未満の断片で、ほぼ全てのコマンドラインに含まれる",
					cmdline, minCommandLineFragment))
		}
	}
	if parent != "" {
		populated = append(populated, "parent_process")
		// 後方一致。".exe" のような拡張子だけの指定は Windows の全プロセスに当たる。
		if len(parent) <= 1 || strings.HasPrefix(parent, ".") {
			degenerate = append(degenerate,
				fmt.Sprintf("parent_process=%q は後方一致として絞り込みにならない", parent))
		}
	}
	if dnsq != "" {
		populated = append(populated, "dns_query_suffix")
		// ラベル境界つき後方一致。**ラベルが 1 つだけの条件は、その名前空間
		// ごと当たる** —— `com` は `.com` の全ドメインに、`local` は mDNS の
		// 全名前に当たる。長さでは測れない（`io` は 2 文字で広く、
		// `edr.10-0-0-1.nip.io` は長くて狭い）ので、**ドットの有無で測る**。
		//
		// 平坦な内部名（`dc01` など）を 1 ラベルで書いた運用はこれで警告に
		// 当たるが、**外れる方向が「警告が 1 行増える」側**になっている ——
		// 逆（TLD 全体の抑制を narrow と呼ぶ）はアラートが消える。
		if !strings.Contains(dnsq, ".") {
			degenerate = append(degenerate,
				fmt.Sprintf("dns_query_suffix=%q はラベルが 1 つだけで、その名前空間の全ドメインに当たる", dnsq))
		}
	}
	if fileHash != "" {
		populated = append(populated, "file_hash")
		// 完全一致。ただし md5 / sha1 / sha256 の長さの 16 進でなければ、
		// どの事象のハッシュとも一致しない（何も抑制しない）。条件としては数えない。
		if !isHexHash(fileHash) {
			degenerate = append(degenerate,
				fmt.Sprintf("file_hash=%q は md5 / sha1 / sha256 の形ではない（このルールは何も抑制しない）", fileHash))
		}
	}
	if r.SeverityMax > 0 {
		populated = append(populated, "severity_max")
		if r.SeverityMax >= maxAlertSeverity {
			degenerate = append(degenerate,
				fmt.Sprintf("severity_max=%d は alerts の上限（%d）以上なので、何も除外しない",
					r.SeverityMax, maxAlertSeverity))
		}
	}
	if agentID != "" {
		populated = append(populated, "agent_id")
		// 完全一致なので退化し得ない。
	}

	if len(populated) == 0 {
		return SuppressionCatchAll, "条件がひとつも書かれていない。全てのアラートを消す"
	}
	if len(degenerate) == len(populated) {
		return SuppressionCatchAll,
			"書かれている条件が全て絞り込みにならない: " + strings.Join(degenerate, " / ")
	}

	// 具体的な条件がひとつでもあれば narrow。無ければ wide。
	specific := specificConditions(ruleName, hostname, hostRe, tech, agentID, r.SeverityMax)
	if isHexHash(fileHash) {
		// ファイルの中身 1 つに閉じる。agent_id が 1 台に閉じるのと同じ強さ。
		specific = append(specific, "file_hash（ファイルの中身 1 つに限定）")
	}
	if len(specific) > 0 {
		return SuppressionNarrow, "絞り込み: " + strings.Join(specific, " / ")
	}

	var why []string
	if len(degenerate) > 0 {
		why = append(why, degenerate...)
	}
	why = append(why, "絞り込みになる条件がひとつも無い（対象="+strings.Join(populated, ",")+"）")
	return SuppressionWide, strings.Join(why, " / ")
}

// specificConditions lists the conditions that genuinely narrow the match.
//
// 閾値の根拠:
//
//	agent_id         完全一致。1 台に閉じるので、他がどれだけ緩くても被害は 1 台
//	rule_name  >=4   部分文字列。3 文字以下は語をまたいで当たる（"exe" 等）
//	hostname   >=3   部分文字列。ホスト名は接頭辞で群を成すので 3 文字で群を切れる
//	hostname_regex   コンパイルでき、かつ「無関係なホスト名すべて」には
//	                 当たらないもの。長さでは測れない（`.*` は 2 文字で全部に当たる）
//	mitre      >=5   前方一致。"T1003" は 1 技法だが "T10" は T1003/T1059/… に当たる
//	severity   1..3  低ノイズ帯だけを落とす、意図の明確な運用。7 以上は wide 扱い
func specificConditions(ruleName, hostname, hostRe, tech, agentID string, severityMax int) []string {
	var out []string
	if agentID != "" {
		out = append(out, "agent_id（1 台に限定）")
	}
	if hostRe != "" {
		if re := compileHostnameRegex(hostRe); re != nil && !matchesAllProbes(re) {
			out = append(out, fmt.Sprintf("hostname_regex=%q", hostRe))
		}
	}
	if len(ruleName) >= 4 {
		out = append(out, fmt.Sprintf("rule_name=%q", ruleName))
	}
	if len(hostname) >= 3 {
		out = append(out, fmt.Sprintf("hostname=%q", hostname))
	}
	if len(tech) >= 5 {
		out = append(out, fmt.Sprintf("mitre_technique=%q", tech))
	}
	if severityMax >= 1 && severityMax <= 3 {
		out = append(out, fmt.Sprintf("severity_max=%d（低ノイズ帯のみ）", severityMax))
	}
	return out
}

// isHexHash は md5 / sha1 / sha256 の長さの 16 進文字列か。
func isHexHash(s string) bool {
	switch len(s) {
	case 32, 40, 64:
	default:
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// matchesAllProbes reports whether re matches every probe hostname, i.e. it
// does not narrow the fleet at all.
func matchesAllProbes(re *regexp.Regexp) bool {
	for _, h := range hostnameRegexProbes {
		if !re.MatchString(h) {
			return false
		}
	}
	return true
}
