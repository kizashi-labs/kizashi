package detection

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/edr-platform/server/internal/safego"
	"github.com/edr-platform/server/internal/tick"
)

// SuppressionRule is the detection engine's view of a suppression rule.
type SuppressionRule struct {
	ID       string
	Name     string
	RuleName string // match alert.RuleName (substring, case-insensitive)
	Hostname string // match alert.Hostname (substring, case-insensitive)
	// HostnameRegex matches alert.Hostname with a Go (RE2) regular expression.
	//
	// **部分一致では書けないものがあるから足した。** フリートの命名は
	// `^(k8s-node-|kube-|ci-runner-)` のような「アンカー付きの多分岐」で
	// 表される。Hostname（部分一致）でこれを表そうとすると、行を分割するか、
	// アンカーを捨てて `dev-` のような断片にするしかない。後者は
	// `prod-dev-tools-01` にも当たる——**絞り込みが緩む方向に外れる**。
	//
	// コンパイルできないパターンは**一致しない**（＝抑制しない）。抑制で
	// 迷ったときは常に「抑制しない方向」に倒す: 余計に届いたアラートは
	// 消せるが、落ちたアラートは戻らない。
	HostnameRegex  string
	SeverityMax    int    // suppress if alert.Severity <= SeverityMax (0 = disabled)
	MITRETechnique string // match alert.MITRETech (exact or prefix)
	AgentID        string // match alert.AgentID (exact)
	// CommandLine matches the triggering process's command line (substring,
	// case-insensitive). The dimension operators reach for first when a benign
	// tool trips a rule: the rule is right in general and wrong for this one
	// invocation, and neither the rule name nor the host distinguishes them.
	CommandLine string
	// ParentProcess matches the triggering process's parent image (suffix,
	// case-insensitive), so a whole spawn chain can be excluded without naming
	// every child. "ssm-document-worker.exe" excludes what AWS SSM launches
	// without excluding the same binary launched by anything else.
	ParentProcess string
	// DNSQuery matches the DNS query name on a **label boundary suffix**:
	// "nip.io" matches "a.nip.io" and "nip.io" itself, but not "evil-nip.io".
	//
	// ★**部分一致にしていない。** `command_line_contains` が部分一致なのは
	// コマンドラインが自由文字列で、境界が無いからである。DNS 名には
	// 境界（`.`）があり、**部分一致はその境界を越えて当たる** ——
	// `nip.io` という条件が `evil-nip.io.attacker.test` にも当たり、
	// 攻撃者が条件文字列を自分のドメインに含めるだけで抑制を乗っ取れる。
	// 抑制は検知を意図的に止める仕掛けなので、**広げる側の間違いは
	// 高くつく**（`ParentProcess` に `parent_name` を混ぜない理由と同じ）。
	//
	// 用途は、エージェント自身のサーバ宛ての問い合わせのような
	// 「名前だけが手掛かりの自己ノイズ」。agent/cmd/agent/selfdns.go の
	// 取りこぼし（PID を持たない生ソケット経路の写し）がこれに当たる。
	// **イベントは捨てず、アラートだけを止める**ので、後から数えられる。
	DNSQuery string
	// FileHash はイベントのハッシュ（sha256 / sha1 / md5）の**完全一致**
	// （大小文字は無視）。ファイルハッシュの許可リスト（/admin/file-hashes）が書く。
	//
	// ★**部分一致にしていない。** 許可は検知を止める仕掛けなので、16 進の
	// 断片が別のファイルのハッシュに含まれて当たる形にすると、攻撃者は
	// 当たるハッシュを探せば抑制を乗っ取れる。完全一致なら、許可された
	// 中身と同じファイルを持ち込む以外に当てる方法が無い。
	//
	// ハッシュを持たない事象では当たらない（抑制しない方向に倒す）。
	FileHash  string
	ExpiresAt *time.Time
}

// hostnameRegexCache memoises compiled hostname_regex patterns.
//
// パターンはルール行に由来するので数は小さく、アラート 1 件ごとに
// コンパイルし直す理由が無い。**キャッシュは「壊れたパターン」も覚える**
// （nil を入れる）——壊れたパターンを毎回コンパイルし直して毎回失敗する、
// という静かに高くつく形を避けるため。
var hostnameRegexCache sync.Map // pattern(string) -> *regexp.Regexp（nil = コンパイル失敗）

// compileHostnameRegex returns the compiled pattern, or nil when it does not compile.
//
// Go の regexp は RE2 なので、線形時間で、破滅的バックトラックが無い。
// 運用者が書いた式で検知パイプラインが詰まることは無い。
func compileHostnameRegex(pattern string) *regexp.Regexp {
	if pattern == "" {
		return nil
	}
	if v, ok := hostnameRegexCache.Load(pattern); ok {
		re, _ := v.(*regexp.Regexp)
		return re
	}
	// **ここでは記録しない。** この関数は tick.Run で回している定期リフレッシュ
	// から到達するので、ログ 1 行で済ませると「動いているつもりの仕事が
	// 黙って失敗している」形になる（internal/tick の検査が留めている）。
	// 壊れた式は ClassifySuppression が catch-all と判定し、load() が
	// 適用しないものとして 1 度だけ報告する。**報告は 1 箇所に置く。**
	//
	// 代入もしない。regexp.Compile は失敗時に nil を返すので
	// `if err != nil { re = nil }` は元から冗長で、しかも「失敗を値に
	// 置き換えて先へ進む」形そのものだった。
	re, _ := regexp.Compile(pattern)
	// **nil も憶える。** 壊れた式を毎回コンパイルし直して毎回失敗する、
	// という静かに高くつく形を避けるため。
	hostnameRegexCache.Store(pattern, re)
	return re
}

// SuppressionContext carries the parts of the triggering event that the alert
// row itself does not hold. It is deliberately NOT folded into StoredAlert:
// StoredAlert is what gets written to the alerts table, and these fields are
// matching inputs, not columns.
type SuppressionContext struct {
	CommandLine string
	ParentImage string
	DNSQuery    string
	// FileHashes は事象が運ぶハッシュ（小文字）。IOC 照合と同じ綴りから読む。
	FileHashes []string
}

// SuppressionContextFrom reads the matching inputs out of a flattened event.
//
// The parent key is tried in several spellings because the flatteners disagree:
// ingestion emits parent_process, the Sigma alias table also accepts
// parentImagePath / parent_image_path / parentProcessName. Reading one spelling
// would make the condition silently inert for the other paths — the failure mode
// this codebase keeps hitting.
//
// ★**その戒めを書きながら、肝心の綴りが抜けていた。**
//
// `parent_resolver.hasParent` は **`parent_image` を親として認める**ので、
// その欄を持つ事象にはサーバ側の推定（`parent_process`）を入れない ——
// 端末の上で生きている親を見て解決した答えのほうが良いから、という理由で
// 正しい。ところがこの一覧に `parent_image` が無かったので、
// **`ParentProcess` の抑制条件は、エージェントが親を解決した事象では
// 一度も当たらなかった。** `strings.HasSuffix("", …)` は常に false なので、
// 条件が「無い」のと区別がつかない。
//
// つまり**弱いデータ（サーバ側の推定）でだけ働き、強いデータで黙って
// 効かない**という逆転だった。
//
// 実測 (2026-11-19、検証 EC2、直近 2 日の Windows の process イベント):
//
//	10,219 件のうち 5,108 件が parent_image を持つ（フルパス。
//	例 `C:\Program Files\Amazon\SSM\ssm-document-worker.exe`）
//	parent_process は 0 件（hasParent が認めるので注入されない）
//
// この半分に対して、運用者が書いた `ParentProcess` の条件は無効だった。
// Linux も `parent_image`（`/usr/bin/bash` など）で同じ。
//
// 綴りは `parentPathSpellings` の 1 か所で持ち、`hasParent` と突き合わせる
// 検査を置いた（`suppression_parent_spelling_test.go`）。**2 つの手書きの
// 一覧がある限り、また片方だけが増える。**
func SuppressionContextFrom(flat map[string]interface{}) SuppressionContext {
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := flat[k].(string); ok && v != "" {
				return v
			}
		}
		return ""
	}
	return SuppressionContext{
		CommandLine: str("command_line", "commandLine", "CommandLine"),
		ParentImage: str(parentPathSpellings...),
		DNSQuery:    str(dnsQuerySpellings...),
		FileHashes:  hashesFrom(flat),
	}
}

// hashFieldSpellings — 事象のハッシュが入り得る欄の綴り。IOC のハッシュ照合
// （ioc_matcher.go）と抑制の file_hash が**同じ一覧を読む**。別々に持つと、
// 拒否リストでは当たるのに許可リストでは当たらない（またはその逆）が起きる。
//
// ★`sha1` は ingestion.addHashes が書く綴りそのもの。以前の IOC 照合の一覧には
// 無く、**SHA-1 の IOC は一度も当たっていなかった**（許可でも同じになるところだった）。
var hashFieldSpellings = []string{
	"sha256", "sha256Hash", "sha1", "md5", "md5Hash",
	"fileSha256", "fileHash", "imageSha256",
}

// hashesFrom は事象の持つハッシュを小文字で集める。
func hashesFrom(flat map[string]interface{}) []string {
	var out []string
	for _, k := range hashFieldSpellings {
		if v, ok := flat[k].(string); ok && v != "" {
			out = append(out, strings.ToLower(strings.TrimSpace(v)))
		}
	}
	return out
}

// parentPathSpellings — 親の**フルパス**が入り得る欄の綴り。
//
// 順序は `aliasSourcesFirst` と同じ考えで、フルパスの出どころを先に置く。
//
// ★**`parent_name` は入れない。** あれは実行ファイル名だけ（`cmd.exe`）で、
// パスではない。`ParentProcess` は後方一致なので、名前を混ぜると
// **`ssm-document-worker.exe` という条件が、どの場所にある同名の実行体でも
// 当たる**ようになる。抑制は検知を意図的に止める仕掛けなので、
// **広げる側の間違いは高くつく**（パスを要求すれば、`C:\Program Files\
// Amazon\SSM\` に書ける権限が別に必要になる）。
var parentPathSpellings = []string{
	"parent_image", "parent_image_path", "parentImagePath",
	"parent_process", "parentProcessName", "ParentImage",
}

// dnsQuerySpellings — DNS の問い合わせ名が入り得る欄の綴り。
//
// `query` が ingestion の出す綴り（internal/ingestion/handler.go）で、
// `QueryName` は Sigma の別名表（alert_pipeline.go の alias table）が
// 使う綴り。どちらか一方だけを読むと、**片方の経路で条件が黙って
// 効かなくなる** —— `parent_image` の綴りが抜けていて `ParentProcess` が
// エージェント解決済みの事象で一度も当たらなかったのと同じ形。
//
// ★**`hostname` は入れない。** network イベントの `hostname` は接続先の
// 名前で、DNS の問い合わせ名ではない。混ぜると、DNS を絞ったつもりの
// 条件が network イベントのアラートにも当たる。
var dnsQuerySpellings = []string{"query", "QueryName", "query_name", "dns_query"}

// SuppressionLoader loads active suppression rules from the data store.
type SuppressionLoader interface {
	ListActiveSuppressions(ctx context.Context) ([]SuppressionRule, error)
}

// SuppressionMatcher caches active suppression rules and evaluates alerts against them.
// Rules are loaded at startup and refreshed every 5 minutes, plus on NATS signal.
type SuppressionMatcher struct {
	loader   SuppressionLoader
	mu       sync.RWMutex
	rules    []SuppressionRule
	loadedAt time.Time
}

// NewSuppressionMatcher creates a SuppressionMatcher backed by the given loader.
func NewSuppressionMatcher(loader SuppressionLoader) *SuppressionMatcher {
	return &SuppressionMatcher{loader: loader}
}

// Start performs an initial load and launches the background refresh goroutine.
func (m *SuppressionMatcher) Start(ctx context.Context) {
	if err := m.load(ctx); err != nil {
		slog.Warn("初期抑制ルール読み込みに失敗しました", "error", err)
	}
	safego.Loop("detection.SuppressionMatcher.Start", func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				tick.Run(ctx, "suppression_matcher_refresh", func(ctx context.Context) {
					if err := m.load(ctx); err != nil {
						tick.Fail(ctx, err, "抑制ルールの定期リフレッシュに失敗しました")
					}
				})
			}
		}
	})
}

// RefreshNow synchronously reloads suppression rules from the store.
func (m *SuppressionMatcher) RefreshNow(ctx context.Context) {
	if err := m.load(ctx); err != nil {
		slog.Warn("抑制ルールの即時リフレッシュに失敗しました", "error", err)
	}
}

func (m *SuppressionMatcher) load(ctx context.Context) error {
	rules, err := m.loader.ListActiveSuppressions(ctx)
	if err != nil {
		return err
	}

	// 広すぎるルールをここで選り分ける。
	//
	// ★ #760 で AlertPipeline に抑制を結線するまで、運用者から見ると「抑制ルールを
	// 作っても何も止まらない」状態だった。効かない原因は条件の狭さではなく結線の
	// 欠落だったが、そうとは分からないので **「効かないからもっと広くしてみる」**
	// という調整が積み上がっている可能性がある。結線した瞬間、それが本当に
	// アラートを消し始める。
	//
	// catch-all は適用しない。matches() が元から「条件ゼロの行」を拒んでいたのと
	// 同じ理由で、`mitre_technique="T"`（前方一致で全技法に当たる）や
	// `severity_max=10`（上限そのもの）は**書かれているだけで条件ゼロと同じ**である。
	// 元のガードが形だけを見ていたのを、意味で見るように広げた。
	//
	// wide は適用する。「severity_max=2 で低ノイズ帯を落とす」のように、絞り込みが
	// 弱くても意図が明確な運用はあり得る。**測っていないものを勝手に止めない**という
	// この一連の作業の方針に従い、警告に留める。棚卸しは
	// `edr-cli suppressions audit` が同じ判定で行う。
	kept := make([]SuppressionRule, 0, len(rules))
	var wide, rejected int
	for _, r := range rules {
		// コンパイルできない hostname_regex もここで落ちる。
		// ClassifySuppression が「絞り込みにならない条件」として数え、
		// それしか条件が無ければ catch-all になるので、**判定も報告も
		// 下の 1 箇所に集まる**。ここで別のログを足すと、同じ失敗が
		// 2 度報告され、tick.Run の仕事がログだけで終わる形になる。
		switch breadth, why := ClassifySuppression(r); breadth {
		case SuppressionCatchAll:
			rejected++
			slog.Error("抑制ルールが広すぎるため適用しません（全アラートが消えます）",
				"rule", r.Name, "id", r.ID, "reason", why)
		case SuppressionWide:
			wide++
			kept = append(kept, r)
			slog.Warn("抑制ルールの絞り込みが弱いです（意図した範囲か確認してください）",
				"rule", r.Name, "id", r.ID, "reason", why)
		default:
			kept = append(kept, r)
		}
	}

	m.mu.Lock()
	m.rules = kept
	m.loadedAt = time.Now()
	m.mu.Unlock()
	slog.Info("抑制ルールをロードしました",
		"count", len(kept), "wide", wide, "rejected_catch_all", rejected)
	return nil
}

// IsSuppressed returns (matched, ruleName, ruleID) if the given alert matches
// any active suppression rule.
func (m *SuppressionMatcher) IsSuppressed(alert *StoredAlert, sctx SuppressionContext) (bool, string, string) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	now := time.Now()
	for _, r := range m.rules {
		// Skip expired rules (belt-and-suspenders; loader already filters)
		if r.ExpiresAt != nil && r.ExpiresAt.Before(now) {
			continue
		}
		if m.matches(r, alert, sctx) {
			return true, r.Name, r.ID
		}
	}
	return false, "", ""
}

// matches returns true when ALL non-empty conditions in the rule match the alert.
//
// A rule with NO conditions populated is rejected (returns false) — otherwise
// it would silently suppress every alert produced by the engine. This guard
// prevents an empty `conditions = {}` JSONB row from acting as a catch-all,
// which previously dropped IOC and Sigma alerts indiscriminately.
//
// 2026-08-14: そのガードを**形から意味に**広げた。条件が書かれていても
// `mitre_technique="T"`（前方一致で全技法に当たる）や `severity_max=10`
// （alerts の上限そのもの）は条件ゼロと同じで、元の判定を素通りしていた。
// ClassifySuppression がその判断を持つ（suppression_breadth.go）。
//
// load() でも同じ判定で弾いているので、ここは二重の防御である。ルールが
// loader を経ずに直接差し込まれる経路（テスト、将来の API 直結）でも効かせたい。
func (m *SuppressionMatcher) matches(r SuppressionRule, alert *StoredAlert, sctx SuppressionContext) bool {
	if breadth, _ := ClassifySuppression(r); breadth == SuppressionCatchAll {
		return false
	}
	if r.RuleName != "" {
		if !strings.Contains(strings.ToLower(alert.RuleName), strings.ToLower(r.RuleName)) {
			return false
		}
	}
	if r.Hostname != "" {
		if !strings.Contains(strings.ToLower(alert.Hostname), strings.ToLower(r.Hostname)) {
			return false
		}
	}
	if r.HostnameRegex != "" {
		// コンパイル失敗は「一致しない」。**「条件を無視して先へ進む」に
		// してはいけない** —— そうすると rule_name だけが残り、
		// 絞ったつもりのルールが全ホストで抑制する。
		re := compileHostnameRegex(r.HostnameRegex)
		if re == nil || !re.MatchString(alert.Hostname) {
			return false
		}
	}
	if r.SeverityMax > 0 && alert.Severity > r.SeverityMax {
		return false
	}
	if r.MITRETechnique != "" {
		tech := strings.ToUpper(r.MITRETechnique)
		alertTech := strings.ToUpper(alert.MITRETech)
		if !strings.HasPrefix(alertTech, tech) {
			return false
		}
	}
	if r.AgentID != "" && alert.AgentID != r.AgentID {
		return false
	}
	if r.CommandLine != "" {
		if !strings.Contains(strings.ToLower(sctx.CommandLine), strings.ToLower(r.CommandLine)) {
			return false
		}
	}
	if r.ParentProcess != "" {
		// Suffix, so a rule can name the executable without knowing its path.
		if !strings.HasSuffix(strings.ToLower(sctx.ParentImage), strings.ToLower(r.ParentProcess)) {
			return false
		}
	}
	if r.DNSQuery != "" {
		if !dnsNameHasSuffix(sctx.DNSQuery, r.DNSQuery) {
			return false
		}
	}
	if r.FileHash != "" {
		if !hasHash(sctx.FileHashes, r.FileHash) {
			return false
		}
	}
	return true
}

// hasHash は hashes に want と完全一致（大小文字は無視）するものがあるか。
func hasHash(hashes []string, want string) bool {
	want = strings.ToLower(strings.TrimSpace(want))
	if want == "" {
		return false
	}
	for _, h := range hashes {
		if h == want {
			return true
		}
	}
	return false
}

// dnsNameHasSuffix reports whether name is suffix itself or a subdomain of it.
//
// 比較の前に末尾の `.`（完全修飾形）と大小文字を落とす。`a.NIP.IO.` と
// `nip.io` は同じ名前を指すので、ここで揃えないと**運用者が書いた条件が
// 経路によって効いたり効かなかったりする**。
//
// 空の name には当たらない。DNS 以外の事象では `sctx.DNSQuery` が空なので、
// この条件を持つルールは**抑制しない方向**に倒れる（この一連の実装の方針）。
func dnsNameHasSuffix(name, suffix string) bool {
	norm := func(s string) string {
		return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	}
	name, suffix = norm(name), norm(suffix)
	if name == "" || suffix == "" {
		return false
	}
	if name == suffix {
		return true
	}
	return strings.HasSuffix(name, "."+suffix)
}

// Count returns the number of cached suppression rules.
func (m *SuppressionMatcher) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.rules)
}
