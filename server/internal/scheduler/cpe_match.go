package scheduler

// ソフトウェア在庫を CPE でバージョンごと照合する。
//
// **これまではソフト名で NVD をキーワード検索し、返ってきた中で最も CVSS の
// 高い 1 件を採っていた。** バージョンを見ていないので、`telnet` に 1999 年の
// CVE-1999-0073 (CVSS 10.0) が当たる。実測で確かめた例:
//
//	libxml2 2.9.13 に実際に影響する CVE          23 件
//	そこに CVE-2008-3529 が含まれるか            含まれない
//	しかし旧実装は libxml2 に CVE-2008-3529 を当てていた
//
// NVD の `virtualMatchString` は部分 CPE を受け、ベンダーをワイルドカードに
// できる。2026-09 には `cpe:2.3:a:*:libxml2:2.9.13` で「そのバージョンに影響する
// CVE」だけが返っていたが、**2026-12-22 には版を正しく見ていなかった**
// （cpeQueryString の注記）。だから照会には製品名だけを渡して候補を集め、
// 版の判定は cpe_judge.go が行う。
// ここは照会の組み立てと、そのために要るバージョン・製品名の正規化。
//
// ## ディストリのバックポートは CPE では解けない
//
// Ubuntu の `2.9.13+dfsg-1ubuntu0.4` は上流 2.9.13 だが、`ubuntu0.4` の部分に
// セキュリティ修正が入っていることがある。CPE は上流バージョンしか表せないので、
// **修正済みの CVE を「該当」と言ってしまう**。正しく解くには USN/OVAL が要る。
//
// ここでは解けないことを解けたことにせず、**照合の確からしさを段階で記録する**
// （MatchConfidence）。画面はその段階をそのまま出す。

import (
	"regexp"
	"strings"
)

// MatchConfidence は、そのバージョン照合をどこまで信じてよいかの段階。
//
// **「該当した」の一語に潰さない。** 上流バージョンで該当することと、その端末で
// 実際に脆弱であることは別で、ディストリのパッケージでは後者を CPE から言えない。
type MatchConfidence string

const (
	// MatchExact — 提供元が配るそのままのバージョンで照合できた。
	// Windows のアプリ（`152.0.4191.66` など）はこちら。
	MatchExact MatchConfidence = "exact"

	// MatchUpstreamDistro — ディストリのパッケージ。上流バージョンでは該当するが、
	// **ディストリがバックポートで修正済みの可能性がある**。
	// `2.9.13+dfsg-1ubuntu0.4` のようにリビジョンが付いているもの。
	MatchUpstreamDistro MatchConfidence = "upstream_distro"
)

// ── バージョンの正規化 ───────────────────────────────────────────────────────

var (
	// dpkg のエポック（`1:`）。CPE には無い概念。
	epochRe = regexp.MustCompile(`^\d+:`)

	// Debian/Ubuntu のリビジョン（`-1ubuntu0.4`、`-2`）と、
	// 再パッケージの印（`+dfsg`、`+really`、`~rc1`）。
	// **最初の `-` 以降は全部ディストリ側**なので、そこで切る。
	distroSuffixRe = regexp.MustCompile(`[-+~].*$`)

	// rpm のリリース（`-1.el9`）。dpkg と同じく `-` で切れる。

	// 先頭の連続する数字とドットだけを上流バージョンとみなすときの形。
	upstreamCoreRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*`)

	// 上流の版の一部である末尾の文字。OpenSSL の `1.0.2k`・`1.0.2zg` と、
	// OpenSSH・sudo の `9.0p1`。**落とすと 1.0.2k が 1.0.2 に化け**、1.0.2 から
	// 1.0.2k までに直った CVE がすべて「該当」になる。
	upstreamSuffixRe = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*([a-z]|z[a-z]|p[0-9]+)$`)
)

// NormalizeVersion は在庫のバージョン文字列を CPE 用の上流バージョンへ寄せる。
//
// 第 2 戻り値は、その過程でディストリ由来の部分を剥がしたか。剥がしたなら
// バックポートの可能性があるので MatchUpstreamDistro になる。
//
//	"1:2.9.13+dfsg-1ubuntu0.4" → "2.9.13", true
//	"5.1-6ubuntu1.1"           → "5.1",    true
//	"152.0.4191.66"            → "152.0.4191.66", false
//	"2.47.0.2"                 → "2.47.0.2", false
//	"1.0.2k-21.el7"            → "1.0.2k", true
//	"1:9.0p1-1ubuntu8"         → "9.0p1",  true
func NormalizeVersion(v string) (string, bool) {
	s := strings.TrimSpace(v)
	if s == "" {
		return "", false
	}

	distroPart := false
	if epochRe.MatchString(s) {
		s = epochRe.ReplaceAllString(s, "")
		distroPart = true
	}
	if trimmed := distroSuffixRe.ReplaceAllString(s, ""); trimmed != s {
		s = trimmed
		distroPart = true
	}

	// ここまでで数字とドット以外が残っているなら（`3.0.4ubuntu2` のように
	// 区切り無しでリビジョンが付く形）、数字とドットの並びだけを採る。
	if core := upstreamCoreRe.FindString(s); core != "" && core != s && !upstreamSuffixRe.MatchString(s) {
		s = core
		distroPart = true
	}
	if s == "" {
		return "", false
	}
	return s, distroPart
}

// ── 製品名の正規化 ───────────────────────────────────────────────────────────

// vendorPrefixes は Windows の表示名に付く提供元の名前。CPE の product には
// 入らないので落とす（"Google Chrome" → "chrome"）。
//
// **落としすぎない。** "Microsoft Visual Studio" の "Visual Studio" は
// product 名なので、接頭辞だけを見て後ろは触らない。
var vendorPrefixes = []string{
	"microsoft ", "google ", "mozilla ", "apple ", "oracle ", "adobe ",
	"amazon ", "lenovo ", "intel ", "nvidia ", "docker ", "vmware ",
}

// 版・エディション・アーキテクチャの語。CPE の product には入らない。
var trailingNoise = regexp.MustCompile(
	`\s+(x64|x86|amd64|arm64|64-bit|32-bit|runtime|redistributable|sdk|targeting pack|components?|service)\b.*$`)

// 括弧の中身（"(KB5001234)" など）。
var parenRe = regexp.MustCompile(`\s*\([^)]*\)`)

// 末尾のバージョン番号（"Go Programming Language amd64 go1.26.5" の go1.26.5）。
var trailingVersionRe = regexp.MustCompile(`\s+v?go?[0-9][0-9.]*\s*$`)

// renamedProducts は、表示名を機械的に寄せると**別の製品**になるもの。
// 鍵は小文字にして版などを落とした表示名、値は CPE の product（空白は `_` になる）。
//
// Microsoft Edge: NVD の `edge` は主に 2020 年より前の旧 Edge（EdgeHTML）で、いまの
// Edge は `edge_chromium`。`edge` で照会していたあいだ、版の書かれていない 2015〜2017
// 年の CVE と、同名の別製品（AVEVA Edge）の CVE が付き、いまの Edge の CVE は 1 件も
// 引けていなかった（2026-12-24 実測。検証 EC2 の Windows 2 台で未対応のアラート 442 件が
// 誤り。`edge_chromium` の CVE は 330 件）。旧 Edge は Windows の部品で、在庫（インス
// トール済みソフトの一覧）には出ない。
var renamedProducts = map[string]string{
	"microsoft edge":        "edge chromium", // Windows の表示名
	"microsoft-edge-stable": "edge chromium", // Linux のパッケージ名
}

// NormalizeProduct は在庫の表示名を CPE の product に寄せる。
//
// ベンダーはワイルドカードで照会するので、ここで当てる必要があるのは product
// だけ。Linux の dpkg 名（`libxml2`、`openssl`）はそのままで当たることが多い。
//
//	"Microsoft Edge"                         → "edge chromium"（renamedProducts）
//	"Google Chrome"                          → "chrome"
//	"Go Programming Language amd64 go1.26.5" → "go programming language"
//	"libxml2"                                → "libxml2"
//
// 空文字を返したら照会しない。**当てずっぽうの product 名で引くと、
// 無関係な製品の CVE が付く** —— 旧実装の失敗がまさにそれだった。
func NormalizeProduct(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	if s == "" {
		return ""
	}

	s = parenRe.ReplaceAllString(s, "")
	s = trailingVersionRe.ReplaceAllString(s, "")
	s = trailingNoise.ReplaceAllString(s, "")

	if renamed, ok := renamedProducts[strings.TrimSpace(s)]; ok {
		return renamed
	}

	for _, p := range vendorPrefixes {
		if strings.HasPrefix(s, p) {
			s = strings.TrimPrefix(s, p)
			break
		}
	}

	s = strings.TrimSpace(s)

	// 1 文字の名前は照会に値しない（CPE 辞書で必ず大量に当たる）。
	if len(s) < 2 {
		return ""
	}
	return s
}

// cpeQueryString は virtualMatchString に渡す部分 CPE を組む。
//
// ベンダーはワイルドカード。**在庫の vendor 列は使わない** ——
// "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>" のような
// パッケージ管理者の名前が入っていて、CPE のベンダー（`xmlsoft`）とは違う。
//
// **版は渡さない。** 渡すと NVD は、版を直書きした CVE を版に関係なく返し、
// 範囲（versionStart/End…）だけで書かれた CVE を落とす。余計な分は手元で
// 捨てられるが、落ちた分は気づけない。実測 (2026-12-22):
//
//	製品      版なし   版あり   落ちたもの
//	file       31 件    19 件   12 件。CVE-2019-18218（5.37 まで）は file 5.37 で照会しても無い
//	openssl   335 件   197 件   138 件。CVE-2022-0778（1.0.2zd より前）は 1.0.2k で照会しても無い
//	openssh   147 件    77 件   70 件
//
// 落ちた 220 件はすべて範囲だけの CVE で、最近の CVE の多くがこの書き方をする。
func cpeQueryString(product string) string {
	return "cpe:2.3:a:*:" + cpeEscape(product)
}

// cpeEscape は CPE の区切り文字・句読点を含む値を virtualMatchString に
// 渡せる形にする。CPE 2.3 の formatted string では、英数字と `.` `-` `_`
// 以外の句読点は **バックスラッシュ引用が必須**（NIST IR 7695 §5.3.2）。
// 空白は CPE では `_`。
//
// **落としてはいけない。** 旧実装は `:` を削っていたが、dpkg の epoch 付き
// バージョン `1:1.2.11.dfsg` は `11.2.11.dfsg` という**実在しないバージョン**に
// 化けて、当たらない照会を毎回投げていた。
//
// **引用しすぎてもいけない。** `.` と `-` は引用すると別物として扱われる。
// 実測 (2026-09-14, NVD 2.0 API / totalResults):
//
//	cpe:2.3:a:*:openssl:3.0.2       → 200, 62 件
//	cpe:2.3:a:*:openssl:3\.0\.2     → 200,  2 件   ← 引用しすぎると静かに減る
//	cpe:2.3:a:*:libapt\-pkg6.0:...  → 200,  0 件   ← 同上（404 にはならない）
//
// 引用漏れの方は 404 で返る。実測 (同日):
//
//	g++ / 1.0~beta / foo(bar) / foo,bar  を生のまま → いずれも 404
//	g\+\+ / 1.0\~beta                     → 200
//	cpe:2.3:a:*:zzznotarealproduct:1.0                → 200
//
// 最後の 1 行が肝心で、**未知の製品は 404 ではなく 200 + 0 件**。つまり
// NVD の 404 は構文誤りの合図だけであり、404 を `fail()` に回している
// `reportNVDItemFailure` の判断は正しい。実際そのおかげで、g++ /
// libstdc++6 のような `+` を含む dpkg 名が毎周回 404 を出していること
// —— **17 件引けた回でも last_success が進まない** —— が外から見えた。
func cpeEscape(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 4)
	for _, r := range s {
		switch {
		case r == ' ':
			b.WriteByte('_')
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '-', r == '_', r > 127:
			b.WriteRune(r)
		default:
			b.WriteByte('\\')
			b.WriteRune(r)
		}
	}
	return b.String()
}
