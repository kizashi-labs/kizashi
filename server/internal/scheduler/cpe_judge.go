package scheduler

// NVD の応答を手元で評価し、「その製品・その版が対象か」を決める。
//
// **NVD 側の絞り込みを信用しない。** 版を付けて照会しても、NVD は版を見ていない
// ことがある。実測 (2026-12-22):
//
//	cpe:2.3:a:*:file:5.45      4.0〜4.11 だけが対象の CVE-2004-1304 を含む 19 件
//	cpe:2.3:a:*:firefox:999.0  存在しない版なのに 1,068 件
//
// 照会は 200 で成功するので、返ってきた ID をそのまま保存すると、誤りが
// 「CPE で確認済み」の顔で並ぶ。該当する CVE が落ちることもあるので、版は渡さず
// 製品の全件を受け取って判定する（cpeQueryString）。
//
// ## 3 通りに分ける
//
// 該当する／しない／**確かめられない**。最後のものを「しない」に混ぜると見落としが
// 黙って増え、「する」に混ぜると根拠の無いアラートになる。だから別に残す
// （cpe_matches.unverified_cve_ids）。
//
// ## 同じ名前の別製品
//
// 在庫からは CPE のベンダーが分からない（cpeQueryString の注記）。製品名が完全に
// 一致すれば、ベンダーが違っても同じ製品とみなす。ベンダーで落とすと、同じ製品が
// 時期によって別のベンダーで登録されている場合（file は file / christos_zoulas /
// file_project の 3 つ）に見落とす。例外は 2 つ:
//
//   - 別の製品だと確かめたベンダー（cpe_same_name.go の一覧）は、別の製品として扱う
//   - 別のソフト向けの部品だと分かるもの（target_sw が wordpress など）は
//     「確かめられない」に回す

import (
	"regexp"
	"strconv"
	"strings"
)

// ── NVD の応答 ───────────────────────────────────────────────────────────────

type nvdCPEMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

func (c nvdCPEMatch) hasRange() bool {
	return c.VersionStartIncluding != "" || c.VersionStartExcluding != "" ||
		c.VersionEndIncluding != "" || c.VersionEndExcluding != ""
}

type nvdNode struct {
	Operator string        `json:"operator"`
	Negate   bool          `json:"negate"`
	CPEMatch []nvdCPEMatch `json:"cpeMatch"`
}

type nvdConfiguration struct {
	Operator string    `json:"operator"`
	Negate   bool      `json:"negate"`
	Nodes    []nvdNode `json:"nodes"`
}

type nvdCVEConfigurations struct {
	ID             string             `json:"id"`
	VulnStatus     string             `json:"vulnStatus"`
	Configurations []nvdConfiguration `json:"configurations"`
}

// ── 3 値 ─────────────────────────────────────────────────────────────────────

// verdict は「しない < 確かめられない < する」の順。OR は最大、AND は最小になる。
type verdict int

const (
	notAffected verdict = iota
	cannotTell
	affected
)

func (v verdict) not() verdict { return affected - v }

func boolVerdict(b bool) verdict {
	if b {
		return affected
	}
	return notAffected
}

// 判定する OS。照会は (製品, 版) ごとで端末の OS を持たないので、OS の条件が付いた
// CVE は OS ごとに結果を出し、当てはめるのはスキャナーに任せる（agents.os_type）。
const (
	osLinux   = "linux"
	osWindows = "windows"
	osDarwin  = "darwin"
)

var judgedOSes = []string{osLinux, osWindows, osDarwin}

// ── CVE 1 件の評価 ───────────────────────────────────────────────────────────

// cpeJudgement は 1 つの (製品, 版) に対する照合の結果。
type cpeJudgement struct {
	// CVEIDs はどれかの OS で該当する CVE。nil にしない（影響なしは空配列）。
	CVEIDs []string
	// OSLimited は、該当する OS が限られる CVE とその OS。
	OSLimited map[string][]string
	// Unverified は、該当するか確かめられなかった CVE。
	Unverified []string
	// ProductSeen は、応答の中に製品名が完全一致する CPE があったか。
	// あれば辞書を引かなくても「NVD が知っている製品」と言える。
	ProductSeen bool
}

// appliesTo は osType の端末に cveID が該当するか。
//
// OS の限られた CVE を、OS の分からない端末に付けない。
func (j cpeJudgement) appliesTo(cveID, osType string) bool {
	oses, limited := j.OSLimited[cveID]
	if !limited {
		return true
	}
	for _, o := range oses {
		if o == osType {
			return true
		}
	}
	return false
}

func newCPEJudgement() cpeJudgement {
	return cpeJudgement{CVEIDs: []string{}, Unverified: []string{}, OSLimited: map[string][]string{}}
}

// add は cves を (product, version) について判定し、結果に足す。
func (j *cpeJudgement) add(cves []nvdCVEConfigurations, product, version string) {
	want := cpeProductName(product)
	for _, c := range cves {
		if c.ID == "" || strings.EqualFold(c.VulnStatus, "Rejected") {
			continue
		}
		var yes []string
		unknown := false
		for _, osType := range judgedOSes {
			v, seen := judgeCVE(c, want, version, osType)
			j.ProductSeen = j.ProductSeen || seen
			switch v {
			case affected:
				yes = append(yes, osType)
			case cannotTell:
				unknown = true
			}
		}
		if len(yes) > 0 {
			j.CVEIDs = append(j.CVEIDs, c.ID)
			if len(yes) < len(judgedOSes) {
				j.OSLimited[c.ID] = yes
			}
		}
		if unknown {
			j.Unverified = append(j.Unverified, c.ID)
		}
	}
}

// judgeCVE は 1 件の CVE が、osType の上の (product, version) に該当するかを返す。
// 第 2 戻り値は、製品名が一致する CPE が 1 つでもあったか。
func judgeCVE(c nvdCVEConfigurations, product, version, osType string) (verdict, bool) {
	if len(c.Configurations) == 0 {
		// NVD がまだ対象の製品を書いていない。返ってきたのに否定する根拠も無い。
		return cannotTell, false
	}
	result, seen := notAffected, false
	for _, conf := range c.Configurations {
		v, s := judgeConfiguration(conf, product, version, osType)
		result, seen = max(result, v), seen || s
	}
	return result, seen
}

// branch は構成の木の 1 か所の評価。
//
// holds は条件が成り立つか、ours は**その成り立った枝の中で**この製品が脆弱と
// 書かれているか（ours <= holds）。`vulnerable: false` の CPE は「その上で動いて
// いるとき」という条件で、一致しても製品は脆弱ではない（例: 別製品の CVE の
// 動作条件として openssl が書かれている）。
//
// 枝ごとに持つのは、`(app AND Windows) OR linux_kernel` のような構成のため。
// 木全体で別々に最大を取ると、Linux では成り立たない枝の app と、無関係な
// linux_kernel の枝が合わさって「app が該当する」になる。
type branch struct{ holds, ours verdict }

// judgeConfiguration は 1 つの構成を評価する。
func judgeConfiguration(conf nvdConfiguration, product, version, osType string) (verdict, bool) {
	var nodes []branch
	seen := false
	for _, n := range conf.Nodes {
		var leaves, ownLeaves []branch // ownLeaves はこの製品の CPE だけ
		for _, m := range n.CPEMatch {
			name, ok := parseCPEName(m.Criteria)
			if !ok {
				// この製品のことかどうかも読めない。
				leaf := branch{holds: cannotTell}
				if m.Vulnerable {
					leaf.ours = cannotTell
				}
				leaves = append(leaves, leaf)
				continue
			}
			if name.part != "a" || name.product != product || isOtherProduct(name.vendor, product) {
				leaves = append(leaves, branch{holds: judgePlatform(name, m, osType)})
				continue
			}
			seen = true
			leaf := branch{holds: judgeProduct(name, m, version, osType)}
			if m.Vulnerable {
				leaf.ours = leaf.holds
				ownLeaves = append(ownLeaves, leaf)
			}
			leaves = append(leaves, leaf)
		}
		node := combine(n.Operator, leaves)
		if n.Negate {
			node.holds = node.holds.not()
			// node.ours を裏返さない。`NOT(app < 3 AND Windows)` の Linux では、OS が
			// 違うために「しない」になったものが「app が脆弱」に変わってしまう。
			// この製品の条件だけを、ノードと同じ演算子でまとめてから裏返す。
			node.ours = notAffected
			if len(ownLeaves) > 0 {
				node.ours = min(node.holds, combine(n.Operator, ownLeaves).holds.not())
			}
		}
		nodes = append(nodes, node)
	}
	if conf.Negate {
		// 構成まるごとの否定は、この製品についての主張かどうかを読み取れない。
		if seen {
			return cannotTell, seen
		}
		return notAffected, seen
	}
	return combine(conf.Operator, nodes).ours, seen
}

func combine(operator string, bs []branch) branch {
	if len(bs) == 0 {
		return branch{holds: cannotTell}
	}
	all, some := bs[0].holds, bs[0]
	for _, b := range bs[1:] {
		all = min(all, b.holds)
		some = branch{holds: max(some.holds, b.holds), ours: max(some.ours, b.ours)}
	}
	switch strings.ToUpper(operator) {
	case "AND":
		return branch{holds: all, ours: min(all, some.ours)}
	case "OR", "":
		return some
	default:
		if len(bs) > 1 {
			return branch{holds: cannotTell, ours: min(cannotTell, some.ours)}
		}
		return some
	}
}

// judgeProduct は、製品名が一致した CPE について、版と付帯条件を見る。
func judgeProduct(n cpeName, m nvdCPEMatch, version, osType string) verdict {
	v := judgeVersion(n, m, version)
	if v == notAffected {
		return v
	}
	v = min(v, judgeTargetSoftware(n.targetSW, osType))
	// 版種（esr など）・言語・CPU の指定は、在庫の名前と版からは分からない。
	for _, f := range []string{n.edition, n.language, n.swEdition, n.targetHW} {
		if f != "*" && f != "-" {
			v = min(v, cannotTell)
		}
	}
	return v
}

func judgeTargetSoftware(sw, osType string) verdict {
	switch sw {
	case "*", "-":
		return affected
	case "linux", "linux_kernel":
		return boolVerdict(osType == osLinux)
	case "windows":
		return boolVerdict(osType == osWindows)
	case "macos", "mac_os", "mac_os_x":
		return boolVerdict(osType == osDarwin)
	case "android", "iphone_os", "ios", "ipados", "ipad_os":
		return notAffected
	default:
		return cannotTell
	}
}

// judgePlatform は、製品以外の CPE（多くは「どの OS の上か」の条件）を見る。
//
// **OS の版は見ない。** 版の付いた条件は、OS が違えば「しない」、同じなら
// 「確かめられない」になる。
func judgePlatform(n cpeName, m nvdCPEMatch, osType string) verdict {
	if n.part != "o" {
		return cannotTell
	}
	var family string
	anyRelease := (n.version == "*" || n.version == "-") && !m.hasRange()
	switch {
	case n.vendor == "microsoft" && n.product == "windows":
		family = osWindows
	case n.vendor == "microsoft" && strings.HasPrefix(n.product, "windows"):
		family, anyRelease = osWindows, false // windows_10 など、特定の世代
	case n.vendor == "apple" && (n.product == "macos" || n.product == "mac_os_x" || n.product == "mac_os"):
		family = osDarwin
	case n.vendor == "linux" && n.product == "linux_kernel":
		family = osLinux
	case linuxDistroVendors[n.vendor]:
		family, anyRelease = osLinux, false
	case n.vendor == "google" && n.product == "android",
		n.vendor == "apple" && (n.product == "iphone_os" || n.product == "ipados" ||
			n.product == "watchos" || n.product == "tvos" || n.product == "visionos"):
		return notAffected // 在庫を集める端末（Linux・Windows・macOS）ではない
	default:
		return cannotTell
	}
	if osType != family {
		return notAffected
	}
	if anyRelease {
		return affected
	}
	return cannotTell
}

var linuxDistroVendors = map[string]bool{
	"redhat": true, "debian": true, "canonical": true, "fedoraproject": true,
	"opensuse": true, "suse": true, "centos": true, "alpinelinux": true, "gentoo": true,
}

// ── CPE 名 ───────────────────────────────────────────────────────────────────

type cpeName struct {
	part, vendor, product, version, update string
	edition, language, swEdition           string
	targetSW, targetHW                     string
}

// parseCPEName は CPE 2.3 の名前を分ける。`\:` のように引用された区切りでは
// 切らず、引用を外した値を返す。引用されていない `*` `-` はそのまま残る。
func parseCPEName(s string) (cpeName, bool) {
	var parts []string
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s):
			i++
			b.WriteByte(s[i])
		case s[i] == ':':
			parts = append(parts, strings.ToLower(b.String()))
			b.Reset()
		default:
			b.WriteByte(s[i])
		}
	}
	parts = append(parts, strings.ToLower(b.String()))
	if len(parts) != 13 || parts[0] != "cpe" || parts[1] != "2.3" {
		return cpeName{}, false
	}
	return cpeName{
		part: parts[2], vendor: parts[3], product: parts[4], version: parts[5], update: parts[6],
		edition: parts[7], language: parts[8], swEdition: parts[9],
		targetSW: parts[10], targetHW: parts[11],
	}, true
}

// cpeProductName は正規化済みの製品名を CPE の product の形（空白は `_`）にする。
func cpeProductName(product string) string {
	return strings.ReplaceAll(strings.ToLower(product), " ", "_")
}

// ── 版 ───────────────────────────────────────────────────────────────────────

// judgeVersion は CPE の版（直書き・範囲・`*`・`-`）と update を見る。
func judgeVersion(n cpeName, m nvdCPEMatch, version string) verdict {
	have, ok := parseCPEVersion(version)

	switch {
	case n.version == "-":
		// 「版は書かれていない」。どの版が対象かを NVD が言っていない。
		return cannotTell
	case n.version == "*":
		v := affected // 範囲が無ければ全版が対象
		if m.hasRange() {
			if !ok {
				return cannotTell
			}
			v = inRange(have, m)
		}
		if n.update != "*" && n.update != "-" {
			v = min(v, cannotTell) // 「7.2 以前の p2」など。範囲の外とだけは言える
		}
		return v
	case strings.Contains(n.version, "*"):
		return cannotTell
	}

	// 版が直書きされている。
	want, wantOK := parseCPEVersion(n.version)
	if !ok || !wantOK {
		if !strings.EqualFold(n.version, version) {
			// 先頭の数字どうしが違えば、続きが読めなくても別の版。
			a, b := leadingNumbers(version), leadingNumbers(n.version)
			if a != nil && b != nil && compareRelease(cpeVersion{nums: a}, cpeVersion{nums: b}) != 0 {
				return notAffected
			}
			return cannotTell
		}
		return updateVerdict(cpeVersion{}, n.update)
	}
	if compareRelease(have, want) != 0 {
		return notAffected
	}
	if want.stage != stageRelease {
		// `9.0p1` のように、update が版の欄に書かれている。
		return boolVerdict(compareCPEVersion(have, want) == 0)
	}
	return updateVerdict(have, n.update)
}

// updateVerdict は、版が一致したうえで update 欄（p1・beta2・`-`）を見る。
func updateVerdict(have cpeVersion, update string) verdict {
	switch update {
	case "*":
		return affected
	case "-":
		return boolVerdict(have.stage == stageRelease)
	}
	u, ok := parseUpdate(update)
	switch {
	case !ok:
		return cannotTell
	case have.stage == u.stage:
		if have.word != u.word {
			return cannotTell // `p1` と `sp1` など、同じものか分からない
		}
		return boolVerdict(compareDigitRun(have.n, u.n) == 0)
	case have.stage == stageRelease && u.stage == stagePost:
		// 在庫が `9.0` としか言っていない。p1 が当たっているかは分からない。
		return cannotTell
	default:
		return notAffected // 正式版と rc1 など
	}
}

func inRange(have cpeVersion, m nvdCPEMatch) verdict {
	out := affected
	bound := func(s string, ok func(c int) bool, orEqual bool) {
		if s == "" {
			return
		}
		b, parsed := parseCPEVersion(s)
		if !parsed {
			out = min(out, cannotTell)
			return
		}
		// 境界が `9.0` で在庫が `9.0p1`。「9.0 まで」が p1 を含むかは、NVD の
		// 書き方からは決まらない（update は別の欄に書かれる）。境界を含まない
		// `9.0 より前` なら、p1 はどう読んでも外れる。
		if have.stage == stagePost && b.stage == stageRelease && compareRelease(have, b) == 0 && orEqual {
			out = min(out, cannotTell)
			return
		}
		if !ok(compareCPEVersion(have, b)) {
			out = notAffected
		}
	}
	bound(m.VersionStartIncluding, func(c int) bool { return c >= 0 }, false)
	bound(m.VersionStartExcluding, func(c int) bool { return c > 0 }, true)
	bound(m.VersionEndIncluding, func(c int) bool { return c <= 0 }, true)
	bound(m.VersionEndExcluding, func(c int) bool { return c < 0 }, false)
	return out
}

// cpeVersion は比較できる形にした版。
//
// **CompareDebVersion をそのまま使わない。** あちらは dpkg の規則で、
// `1.2` < `1.2.0`、`1.0-rc1` > `1.0` になる。NVD の版は上流の書き方なので、
// 桁数の違いは 0 で埋め、rc / beta は正式版より前に置く。数字の塊の比較だけ
// 同じもの（compareDigitRun。桁あふれしない）を使う。
type cpeVersion struct {
	nums   []string
	letter string // `1.0.2k` の k。z の次は za（OpenSSL の付け方）
	stage  int
	word   string // stage の種類（rc・beta・p・sp …）
	n      string
}

const (
	stagePre     = -1 // alpha・beta・rc
	stageRelease = 0
	stagePost    = 1 // p1・sp1・-62
)

var (
	cpeVersionRe = regexp.MustCompile(`^v?([0-9]+(?:\.[0-9]+)*)(.*)$`)
	cpeLetterRe  = regexp.MustCompile(`^[a-z]{1,2}$`)
	cpeUpdateRe  = regexp.MustCompile(`^[._-]?([a-z]*)[._-]?([0-9]*)$`)
)

var preReleaseRank = map[string]int{"dev": 1, "alpha": 2, "beta": 3, "pre": 4, "preview": 4, "rc": 5}

var updateWords = map[string]string{
	"dev": "dev", "alpha": "alpha", "a": "alpha", "beta": "beta", "b": "beta",
	"pre": "pre", "preview": "preview", "rc": "rc", "cr": "rc",
	"p": "p", "patch": "p", "pl": "p", "sp": "sp", "u": "update", "update": "update",
	"r": "r", "rev": "r", "hotfix": "hotfix", "post": "post", "": "",
}

// parseUpdate は `p1`・`patch1`・`beta2`・`-62` を読む。
func parseUpdate(s string) (cpeVersion, bool) {
	g := cpeUpdateRe.FindStringSubmatch(s)
	if g == nil || (g[1] == "" && g[2] == "") {
		return cpeVersion{}, false
	}
	word, ok := updateWords[g[1]]
	if !ok {
		return cpeVersion{}, false
	}
	v := cpeVersion{word: word, n: g[2], stage: stagePost}
	if preReleaseRank[word] > 0 {
		v.stage = stagePre
	}
	return v, true
}

func parseCPEVersion(s string) (cpeVersion, bool) {
	g := cpeVersionRe.FindStringSubmatch(strings.ToLower(strings.TrimSpace(s)))
	if g == nil {
		return cpeVersion{}, false
	}
	nums := strings.Split(g[1], ".")
	rest := g[2]
	switch {
	case rest == "":
		return cpeVersion{nums: nums}, true
	case cpeLetterRe.MatchString(rest) && (len(rest) == 1 || rest[0] == 'z'):
		return cpeVersion{nums: nums, letter: rest}, true
	}
	v, ok := parseUpdate(rest)
	v.nums = nums
	return v, ok
}

func leadingNumbers(s string) []string {
	g := cpeVersionRe.FindStringSubmatch(strings.ToLower(strings.TrimSpace(s)))
	if g == nil {
		return nil
	}
	return strings.Split(g[1], ".")
}

// compareRelease は数字の並びと、続く 1 文字（1.0.2k の k）だけを比べる。
func compareRelease(a, b cpeVersion) int {
	for i := 0; i < len(a.nums) || i < len(b.nums); i++ {
		x, y := "0", "0"
		if i < len(a.nums) {
			x = a.nums[i]
		}
		if i < len(b.nums) {
			y = b.nums[i]
		}
		if c := compareDigitRun(x, y); c != 0 {
			return c
		}
	}
	return strings.Compare(a.letter, b.letter)
}

func compareCPEVersion(a, b cpeVersion) int {
	if c := compareRelease(a, b); c != 0 {
		return c
	}
	if a.stage != b.stage {
		return a.stage - b.stage
	}
	if c := preReleaseRank[a.word] - preReleaseRank[b.word]; c != 0 {
		return c
	}
	return compareDigitRun(a.n, b.n)
}

// String は試験の失敗や記録に出すときの語。
func (v verdict) String() string {
	switch v {
	case affected:
		return "該当する"
	case notAffected:
		return "該当しない"
	case cannotTell:
		return "確かめられない"
	}
	return "verdict(" + strconv.Itoa(int(v)) + ")"
}
