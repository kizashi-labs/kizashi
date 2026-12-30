package ml

import "testing"

// 親子の系統の表は名前で書いてある。呼び手（server-detect）は親をパスで渡すことが
// あるので、パス・大文字・POSIX のパスでも同じ行に当たること（2026-12-07 まで、
// パスで渡された親は表のどの行にも当たらなかった）。
func TestLineageMatchesPathsAndCase(t *testing.T) {
	a := NewProcessLineageAnalyzer()
	cases := []struct{ parent, child string }{
		{"winword.exe", "cmd.exe"},
		{`C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`, `C:\Windows\System32\cmd.exe`},
		{"WINWORD.EXE", "CMD"},
	}
	for _, c := range cases {
		if r := a.Analyze(c.parent, c.child); !r.IsSuspicious || r.Reason != "Office macro spawning cmd" {
			t.Errorf("Analyze(%q, %q) = %+v", c.parent, c.child, r)
		}
	}
	if r := a.Analyze("/usr/sbin/nginx", "/usr/bin/bash"); !r.IsSuspicious {
		t.Errorf("POSIX のパスの nginx → bash が当たらない: %+v", r)
	}
	// 運用の道具が毎回作る系統は表に無い（パスで渡しても鳴らない）。
	for _, p := range []string{"/usr/bin/sudo", "/usr/bin/python3", "python"} {
		if r := a.Analyze(p, "/usr/bin/bash"); r.IsSuspicious {
			t.Errorf("%s → bash が鳴った（表から外したはず）: %+v", p, r)
		}
	}
	// 名前の一部だけが同じものには当たらない（パスを落とすのは最後の要素まで）。
	if r := a.Analyze(`C:\tools\notwinword.exe`, "cmd.exe"); r.IsSuspicious {
		t.Errorf("別の名前（notwinword）に当たった: %+v", r)
	}
	if r := a.Analyze(`C:\winword.exe\explorer.exe`, "cmd.exe"); r.IsSuspicious {
		t.Errorf("ディレクトリ名の winword.exe に当たった: %+v", r)
	}
}

func TestProcessBaseName(t *testing.T) {
	for in, want := range map[string]string{
		`C:\Windows\System32\cmd.exe`: "cmd.exe",
		"/usr/sbin/nginx":             "nginx",
		"bash":                        "bash",
		" sudo ":                      "sudo",
		"":                            "",
		`C:\dir\`:                     "",
	} {
		if got := processBaseName(in); got != want {
			t.Errorf("processBaseName(%q) = %q, want %q", in, got, want)
		}
	}
}
