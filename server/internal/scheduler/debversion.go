package scheduler

// Debian/Ubuntu のバージョン比較。
//
// **文字列比較では逆になる。** 実例:
//
//	1ubuntu0.12  と  1ubuntu0.2
//	文字列順では "1ubuntu0.12" < "1ubuntu0.2"（'1' < '2'）
//	正しくは     1ubuntu0.12 > 1ubuntu0.2（12 > 2）
//
// この 1 か所を間違えると、**修正済みのパッケージを「まだ脆弱」と報告する**
// （あるいはその逆に、脆弱なものを修正済みと言う）。後者の方が害が大きい。
//
// 規則は Debian Policy 5.6.12 のとおり:
//
//	[epoch:]upstream_version[-debian_revision]
//
// 各部分を「数字でない塊」と「数字の塊」の交互に切り、
//   - 数字でない塊は 1 文字ずつ。順序は `~` < 空 < 英字 < それ以外（ASCII 順）
//   - 数字の塊は先頭の 0 を無視して数値として
// 比較する。`~` が空より小さいので `1.0~rc1` < `1.0` になる（これが無いと
// リリース候補版を正式版より新しいと判定する）。

import (
	"strconv"
	"strings"
)

// CompareDebVersion は a と b を比較し、a<b で負、a==b で 0、a>b で正を返す。
func CompareDebVersion(a, b string) int {
	ae, au, ar := splitDebVersion(a)
	be, bu, br := splitDebVersion(b)

	if c := compareInt(ae, be); c != 0 {
		return c
	}
	if c := compareDebPart(au, bu); c != 0 {
		return c
	}
	return compareDebPart(ar, br)
}

// splitDebVersion は epoch / upstream / revision に分ける。
//
// epoch が無ければ 0、revision が無ければ空。**revision は最後の `-` で切る**
// —— upstream 側に `-` を含むバージョンがある（`1.0-beta-2` など）。
func splitDebVersion(v string) (epoch int, upstream, revision string) {
	v = strings.TrimSpace(v)

	if i := strings.Index(v, ":"); i >= 0 {
		if n, err := strconv.Atoi(v[:i]); err == nil {
			epoch = n
			v = v[i+1:]
		}
		// epoch 部分が数字でないなら `:` は upstream の一部。そのまま進む。
	}

	if i := strings.LastIndex(v, "-"); i >= 0 {
		upstream, revision = v[:i], v[i+1:]
	} else {
		upstream = v
	}
	return epoch, upstream, revision
}

// compareDebPart は upstream / revision の 1 つを比較する。
func compareDebPart(a, b string) int {
	ai, bi := 0, 0
	for ai < len(a) || bi < len(b) {
		// ── 数字でない塊 ────────────────────────────────────────────
		as, ae := ai, ai
		for ae < len(a) && !isDigit(a[ae]) {
			ae++
		}
		bs, be := bi, bi
		for be < len(b) && !isDigit(b[be]) {
			be++
		}
		if c := compareNonDigit(a[as:ae], b[bs:be]); c != 0 {
			return c
		}
		ai, bi = ae, be

		// ── 数字の塊 ────────────────────────────────────────────────
		as, ae = ai, ai
		for ae < len(a) && isDigit(a[ae]) {
			ae++
		}
		bs, be = bi, bi
		for be < len(b) && isDigit(b[be]) {
			be++
		}
		if c := compareDigitRun(a[as:ae], b[bs:be]); c != 0 {
			return c
		}
		ai, bi = ae, be
	}
	return 0
}

// compareNonDigit は数字でない塊を 1 文字ずつ比べる。
//
// **順序が普通ではない**: `~` が最も小さく、次に「文字が尽きたこと」、
// 次に英字、最後にそれ以外。`~` のおかげで `1.0~rc1 < 1.0` になる。
func compareNonDigit(a, b string) int {
	for i := 0; i < len(a) || i < len(b); i++ {
		var ac, bc byte
		if i < len(a) {
			ac = a[i]
		}
		if i < len(b) {
			bc = b[i]
		}
		if ac == bc {
			continue
		}
		return debCharOrder(ac, i < len(a)) - debCharOrder(bc, i < len(b))
	}
	return 0
}

// debCharOrder は 1 文字の順位を返す。present=false は「文字が尽きた」。
func debCharOrder(c byte, present bool) int {
	switch {
	case c == '~':
		return -1
	case !present:
		return 0
	case isAlpha(c):
		// 英字は ASCII のまま並べる。0 より大きくしたいので下駄を履かせる。
		return int(c) + 1
	default:
		// 記号は英字より後ろ。'z'(122)+1 より大きい位置へ。
		return int(c) + 256
	}
}

// compareDigitRun は数字の塊を数値として比べる。先頭の 0 は無視する。
//
// **`int` に収めない。** バージョンには桁数の大きい数字が入りうる
// （`20191218` のような日付や、それ以上）。桁数と辞書順で比べれば
// オーバーフローを気にしなくてよい。
func compareDigitRun(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return strings.Compare(a, b)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlpha(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

func compareInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

// ── Ubuntu のリリース名 ──────────────────────────────────────────────────────

// ubuntuCodenames は `os_version` に出てくるバージョン番号と codename の対応。
//
// **Ubuntu Security API はこの codename で状況を返す**ので、対応が付かないと
// 修正状況を読めない。知らないバージョンは空を返し、**判定しない**
// （当てずっぽうで近いリリースに寄せると、別のリリースの修正版と比べて
// 「修正済み」と誤って言うことになる）。
var ubuntuCodenames = map[string]string{
	"14.04": "trusty",
	"16.04": "xenial",
	"18.04": "bionic",
	"20.04": "focal",
	"22.04": "jammy",
	"24.04": "noble",
	"24.10": "oracular",
	"25.04": "plucky",
}

// UbuntuCodename は `agents.os_version` から codename を取り出す。
//
//	"Ubuntu 22.04.5 LTS" → "jammy"
//	"Ubuntu 24.04 LTS"   → "noble"
//	"Windows Server 2022" → ""（Ubuntu ではない）
func UbuntuCodename(osVersion string) string {
	s := strings.ToLower(strings.TrimSpace(osVersion))
	if !strings.Contains(s, "ubuntu") {
		return ""
	}
	// "22.04.5" のような 3 つ組から先頭 2 つを取る。
	for _, f := range strings.Fields(s) {
		parts := strings.Split(f, ".")
		if len(parts) < 2 {
			continue
		}
		key := parts[0] + "." + parts[1]
		if name, ok := ubuntuCodenames[key]; ok {
			return name
		}
	}
	return ""
}
