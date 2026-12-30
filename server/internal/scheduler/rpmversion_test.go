package scheduler

import "testing"

// rpm 本体の試験（tests/rpmvercmp.at）にある組。自分で決めた期待値は、自分の
// 思い込みしか検査しない。
func TestRPMVercmpAgreesWithRPM(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0}, {"1.0", "2.0", -1}, {"2.0", "1.0", 1},
		{"2.0.1", "2.0.1", 0}, {"2.0", "2.0.1", -1}, {"2.0.1a", "2.0.1", 1},
		{"5.5p1", "5.5p2", -1}, {"5.5p10", "5.5p1", 1}, {"5.5p1", "5.5p10", -1},
		{"10xyz", "10.1xyz", -1}, {"xyz10", "xyz10.1", -1}, {"xyz.4", "8", -1}, {"8", "xyz.4", 1},
		{"xyz.4", "2", -1}, {"5.5p2", "5.6p1", -1}, {"5.6p1", "6.5p1", -1},
		{"6.0.rc1", "6.0", 1}, {"6.0", "6.0.rc1", -1}, {"10b2", "10a1", 1}, {"1.0aa", "1.0a", 1},
		{"10.0001", "10.1", 0}, {"10.0001", "10.0039", -1}, {"4.999.9", "5.0", -1},
		{"20101121", "20101121", 0}, {"20101121", "20101122", -1},
		{"2_0", "2.0", 0}, {"a+", "a_", 0}, {"+a", "_a", 0}, {"+", "_", 0},
		{"1.0~rc1", "1.0", -1}, {"1.0", "1.0~rc1", 1}, {"1.0~rc1", "1.0~rc2", -1},
		{"1.0~rc1~git123", "1.0~rc1", -1},
		{"1.0^", "1.0", 1}, {"1.0^git1", "1.0", 1}, {"1.0^git1", "1.0^git2", -1},
		{"1.0^git1", "1.01", -1}, {"1.0^20160101", "1.0.1", -1},
		{"1.0^20160101^git1", "1.0^20160102", -1},
		{"1.0~rc1^git1", "1.0~rc1", 1}, {"1.0^git1~pre", "1.0^git1", -1}, {"1.0^git1", "1.0^git1~pre", 1},
	} {
		if got := sign(rpmvercmp(c.a, c.b)); got != c.want {
			t.Errorf("rpmvercmp(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := sign(rpmvercmp(c.b, c.a)); got != -c.want {
			t.Errorf("rpmvercmp(%q, %q) = %d, want %d（逆向き）", c.b, c.a, got, -c.want)
		}
	}
}

func sign(n int) int { return compareInt(n, 0) }

func TestCompareRPMVersion(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.9.15-9.p5.el10", "1.9.15-8.p5.el10_0.2", 1},
		{"8.12.1-2.el10_1.2", "8.12.1-4.el10_2.7", -1},
		{"2.39-58.el10_1.7", "2.39-126.el10_2", -1},
		// 在庫には epoch が無い。片方だけにあるときは版だけで比べる。
		{"3.5.1-7.el10_1", "1:3.5.1-4.el10_1", 1},
		{"3.5.1-3.el10_1", "1:3.5.1-4.el10_1", -1},
		{"2:1.0-1", "1:9.0-1", 1},
	} {
		if got := sign(CompareRPMVersion(c.a, c.b)); got != c.want {
			t.Errorf("CompareRPMVersion(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestRHELRelease(t *testing.T) {
	for _, c := range []struct {
		in           string
		major, minor int
		ok           bool
	}{
		{"Red Hat Enterprise Linux 10.1 (Coughlan)", 10, 1, true}, // 検証環境の実データ
		{"Red Hat Enterprise Linux 9.4 (Plow)", 9, 4, true},
		{"Red Hat Enterprise Linux Server 7.9 (Maipo)", 7, 9, true},
		{"Red Hat Enterprise Linux 10", 0, 0, false},
		{"Rocky Linux 9.4 (Blue Onyx)", 0, 0, false},
		{"Ubuntu 22.04.5 LTS", 0, 0, false},
		{"", 0, 0, false},
	} {
		major, minor, ok := RHELRelease(c.in)
		if major != c.major || minor != c.minor || ok != c.ok {
			t.Errorf("RHELRelease(%q) = %d, %d, %v, want %d, %d, %v", c.in, major, minor, ok, c.major, c.minor, c.ok)
		}
	}
}
