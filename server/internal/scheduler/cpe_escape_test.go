package scheduler

import (
	"strings"
	"testing"
)

// cpeEscape の引用は **多すぎても少なすぎても壊れる**。しかも壊れ方が違う。
//
// 実測 (2026-09-14, NVD 2.0 API):
//
//	引用漏れ  → HTTP 404          （気づける。ただし回ごと赤になる）
//	引用過多  → HTTP 200 + 件数減 （気づけない）
//
//	cpe:2.3:a:*:g++:11.2.0          404
//	cpe:2.3:a:*:g\+\+:11.2.0        200
//	cpe:2.3:a:*:openssl:3.0.2       200, 62 件
//	cpe:2.3:a:*:openssl:3\.0\.2     200,  2 件   ← `.` を引用すると別物になる
//	cpe:2.3:a:*:libapt\-pkg6.0:…    200,  0 件   ← `-` も同じ
//
// CPE 2.3 の formatted string で引用が要らないのは英数字と `.` `-` `_` だけ
// （NIST IR 7695 §5.3.2）。**この 3 文字を引用しないことが、引用することと
// 同じくらい重要**なので、両方向をここで留める。
func TestCPEEscapeQuotesOnlyWhatMustBeQuoted(t *testing.T) {
	cases := []struct {
		in, want, why string
	}{
		{"libxml2", "libxml2", "英数字はそのまま"},
		{"libapt-pkg6.0", "libapt-pkg6.0", "`.` と `-` は引用しない（引用すると 0 件になる）"},
		{"3.0.2", "3.0.2", "バージョンの `.` は引用しない（62 件 → 2 件になる）"},
		{"visual studio", "visual_studio", "空白は CPE では `_`"},
		{"g++", `g\+\+`, "`+` は引用必須。生のままだと NVD が 404 を返す"},
		{"libstdc++6", `libstdc\+\+6`, "dpkg の `++` 名。これが毎周回 404 を出していた"},
		{"1:1.2.11.dfsg", `1\:1.2.11.dfsg`, "epoch の `:` は引用。削ると `11.2.11` に化ける"},
		{"1.0~beta1", `1.0\~beta1`, "`~` は引用必須（生で 404）"},
		{"foo(bar)", `foo\(bar\)`, "`()` は引用必須（生で 404）"},
		{"foo,bar", `foo\,bar`, "`,` は引用必須（生で 404）"},
		{"a*b", `a\*b`, "`*` は生だとワイルドカード。値として渡すなら引用する"},
	}
	for _, c := range cases {
		if got := cpeEscape(c.in); got != c.want {
			t.Errorf("cpeEscape(%q) = %q, want %q — %s", c.in, got, c.want, c.why)
		}
	}
}

// **引用漏れは 404 になり、404 は `fail()` に回るので、その回はまるごと
// 「成功しなかった回」になる**（`nvd_ratelimit.go` / `internal/tick`）。
// `+` を含む dpkg 名は照会対象に常に居るので、これは 1 件の取りこぼしでは
// 済まず、`edr_scheduler_last_success_timestamp_seconds{scheduler="cpe_sync"}`
// が**原理的に二度と進まない**。実測 (2026-09-14, 検証EC2): 17 件引けた回でも
// last_success は無く、`EDRSchedulerNeverSucceeded` が鳴り続けていた。
//
// なので「実在する dpkg 名を通しても、引用が要る文字が生で残らない」を
// 直接主張する。
func TestCPEQueryStringLeavesNoUnquotedSpecials(t *testing.T) {
	// 検証EC2 の在庫から、404 を出していた実物を含む。
	products := []string{"g++", "g++-11", "lib32stdc++6", "libstdc++6",
		"grub-pc", "libapt-pkg6.0", "libargon2-1", "zlib1g"}
	versions := []string{"11.2.0", "11.4.0", "12.3.0", "2.06", "2.4.14", "0",
		"1:1.2.11.dfsg-2ubuntu9.2", "1.0~beta1"}

	// CPE 2.3 で引用が要らないのは英数字と `.` `-` `_`。区切りの `:` は
	// cpeQueryString が自分で置くので、ここでは引用済みか否かで数える。
	for _, p := range products {
		for _, v := range versions {
			q := cpeQueryString(p) + ":" + cpeEscape(v)
			body := strings.TrimPrefix(q, "cpe:2.3:a:*:")
			if body == q {
				t.Fatalf("cpeQueryString の接頭辞が変わりました: %q", q)
			}
			for i := 0; i < len(body); i++ {
				ch := body[i]
				if ch == '\\' {
					i++ // 引用済み
					continue
				}
				switch {
				case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z',
					ch >= '0' && ch <= '9',
					ch == '.', ch == '-', ch == '_', ch == ':', ch >= 128:
					// 引用不要、または cpeQueryString が置いた区切り
				default:
					t.Errorf("引用されていない %q が残っています（NVD は 404 を返す）: "+
						"product=%q version=%q query=%q", string(ch), p, v, q)
				}
			}
			// 区切りは 5 個のまま。
			if n := unescapedColons(q); n != 5 {
				t.Errorf("引用されていない `:` が %d 個です（want 5）: %q", n, q)
			}
		}
	}
}
