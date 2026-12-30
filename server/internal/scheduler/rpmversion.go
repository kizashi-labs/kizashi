package scheduler

// RPM のバージョン比較。
//
// Debian の規則（debversion.go）とは別物なので、流用しない。違いの例:
//
//	英数字以外は区切りにすぎない        1.0.1 と 1_0_1 は同じ
//	数字の塊は英字の塊より新しい        1.0.1 > 1.0.a
//	`^` は「付いた方が新しい」（`~` の逆） 1.0^git1 > 1.0、ただし 1.0^git1 < 1.0.1
//
// 規則は rpm 本体の rpmvercmp のとおり。

import (
	"regexp"
	"strconv"
	"strings"
)

// CompareRPMVersion は a と b（`[epoch:]version[-release]`）を比較し、a<b で負、
// 同じなら 0、a>b で正を返す。
//
// **epoch は両方に書いてあるときだけ比べる。** 端末の在庫は `%{VERSION}-%{RELEASE}`
// で集めていて epoch が無い。無いものを 0 とみなすと、epoch 1 の openssl は
// どの版を入れても「修正版より古い」になる。
func CompareRPMVersion(a, b string) int {
	ae, av, ar := splitRPMVersion(a)
	be, bv, br := splitRPMVersion(b)
	if ae != "" && be != "" {
		if c := compareDigitRun(ae, be); c != 0 {
			return c
		}
	}
	if c := rpmvercmp(av, bv); c != 0 {
		return c
	}
	return rpmvercmp(ar, br)
}

func splitRPMVersion(v string) (epoch, version, release string) {
	v = strings.TrimSpace(v)
	if e, rest, ok := strings.Cut(v, ":"); ok {
		epoch, v = e, rest
	}
	// version に `-` は使えないので、最初の `-` が release の境目。
	version, release, _ = strings.Cut(v, "-")
	return epoch, version, release
}

// rpmvercmp は rpm 本体の同名の関数と同じ順序で 2 つの文字列を比べる。
func rpmvercmp(a, b string) int {
	if a == b {
		return 0
	}
	separator := func(r rune) bool {
		return r > 127 || (r != '~' && r != '^' && !isDigit(byte(r)) && !isAlpha(byte(r)))
	}
	for a != "" || b != "" {
		a = strings.TrimLeftFunc(a, separator)
		b = strings.TrimLeftFunc(b, separator)

		// `~` は何よりも古い（文字が尽きたのよりも）。
		at, bt := strings.HasPrefix(a, "~"), strings.HasPrefix(b, "~")
		if at || bt {
			if !at {
				return 1
			}
			if !bt {
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		// `^` は文字が尽きたのより新しく、それ以外の続きより古い。
		ac, bc := strings.HasPrefix(a, "^"), strings.HasPrefix(b, "^")
		if ac || bc {
			switch {
			case a == "":
				return -1
			case b == "":
				return 1
			case !ac:
				return 1
			case !bc:
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if a == "" || b == "" {
			break
		}

		inRun := isAlpha
		numeric := isDigit(a[0])
		if numeric {
			inRun = isDigit
		}
		as, bs := leadingRun(a, inRun), leadingRun(b, inRun)
		if bs == "" {
			// 種類が違う塊どうし。数字の方が新しい。
			if numeric {
				return 1
			}
			return -1
		}
		if numeric {
			if c := compareDigitRun(as, bs); c != 0 {
				return c
			}
		} else if c := strings.Compare(as, bs); c != 0 {
			return c
		}
		a, b = a[len(as):], b[len(bs):]
	}
	switch {
	case a == "" && b == "":
		return 0
	case a == "":
		return -1
	default:
		return 1
	}
}

func leadingRun(s string, in func(byte) bool) string {
	i := 0
	for i < len(s) && in(s[i]) {
		i++
	}
	return s[:i]
}

// rhelOSVersion は `agents.os_version` の RHEL の書き方。
// Rocky・Alma・CentOS は当てない —— パッケージの版の付け方が Red Hat と同じとは
// 限らず、Red Hat の修正版と比べて「修正済み」と言う根拠が無い。
var rhelOSVersion = regexp.MustCompile(`^Red Hat Enterprise Linux(?: [A-Za-z]+)* (\d+)\.(\d+)`)

// RHELRelease は `agents.os_version` から RHEL の版を取り出す。
//
//	"Red Hat Enterprise Linux 10.1 (Coughlan)" → 10, 1, true
//	"Rocky Linux 9.4 (Blue Onyx)"              → 0, 0, false
func RHELRelease(osVersion string) (major, minor int, ok bool) {
	m := rhelOSVersion.FindStringSubmatch(strings.TrimSpace(osVersion))
	if m == nil {
		return 0, 0, false
	}
	major, errMajor := strconv.Atoi(m[1])
	minor, errMinor := strconv.Atoi(m[2])
	return major, minor, errMajor == nil && errMinor == nil
}
