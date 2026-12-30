package rulebundle

import "testing"

// 情報用のルール（PE の性質・コンパイラの識別）は、本物の YARA でも正規の
// バイナリの大半に一致する。配ると手動スキャンの結果が埋まる。
//
// 実測（PR #2265）: Yara-Rules/rules を全部読み込んで Git for Windows の
// usr/bin の PE 60 本に当てると、46 本に一致した。一致の大半は
// IsPE64・IsConsole（PECheck）と Microsoft_Visual_Cpp_80_DLL（PEiD）。
func TestInformational(t *testing.T) {
	for _, c := range []struct {
		name string
		r    Rule
		want bool
	}{
		{"本文の見出しの PECheck", Rule{Name: "IsPE64", Content: "rule IsPE64 : PECheck\n{\n condition: uint16(0) == 0x5A4D\n}"}, true},
		{"本文の見出しの PEiD（コロンの前に空白なし）", Rule{Name: "x", Content: "rule Microsoft_Visual_Cpp_80_DLL: PEiD\n{ condition: true }"}, true},
		{"他の印と並んでいる", Rule{Name: "x", Content: "rule x : Foo PECheck Bar {\n condition: true }"}, true},
		{"private rule", Rule{Name: "x", Content: "private rule x : PECheck { condition: true }"}, true},
		{"前に注記がある", Rule{Name: "x", Content: "// 説明\n/* 複数行\n   rule y { */\nrule x : PEiD { condition: true }"}, true},
		{"DB の tags だけ", Rule{Name: "x", Content: "rule x { condition: true }", Tags: []string{"PEiD"}}, true},
		{"大小は問わない", Rule{Name: "x", Content: "rule x : pecheck { condition: true }"}, true},
		{"印なし", Rule{Name: "x", Content: "rule x { condition: true }"}, false},
		{"別の印", Rule{Name: "x", Content: "rule x : RAT Family { condition: true }"}, false},
		{"AntiDebug（解析妨害の技法）", Rule{Name: "x", Content: "rule x : AntiDebug DebuggerPattern { condition: true }"}, true},
		{"同期が付けた informational", Rule{Name: "x", Content: "rule anti_dbg { condition: true }", Tags: []string{"informational"}}, true},
		{"見出しの informational", Rule{Name: "x", Content: "rule x : Informational { condition: true }"}, true},
		{"似た名前の印", Rule{Name: "x", Content: "rule x : PEiDx PECheckLike { condition: true }"}, false},
		{"本文中の文字列は印ではない", Rule{Name: "x", Content: "rule x {\n strings: $a = \"rule y : PECheck {\"\n condition: $a }"}, false},
		{"メタの値は印ではない", Rule{Name: "x", Content: "rule x {\n meta: tag = \"PEiD\"\n condition: true }"}, false},
	} {
		if got := Informational(c.r); got != c.want {
			t.Errorf("%s: Informational = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestDropUndistributed(t *testing.T) {
	in := []Rule{
		{Name: "IsPE64", Content: "rule IsPE64 : PECheck { condition: true }"},
		{Name: "Keep", Content: "rule Keep : RAT { condition: true }"},
		{Name: "Vc80", Content: "rule Vc80: PEiD { condition: true }"},
	}
	kept, dropped := DropUndistributed(in)
	if len(kept) != 1 || kept[0].Name != "Keep" {
		t.Fatalf("kept = %v", kept)
	}
	if len(dropped) != 2 || dropped[0] != "IsPE64" || dropped[1] != "Vc80" {
		t.Fatalf("dropped = %v", dropped)
	}
	if len(in) != 3 {
		t.Fatal("渡した配列を書き換えました")
	}
}

// 印の無い情報用のルール（antidebug_antivm の anti_dbg・Check_VmTools など）は
// 取り込み元の場所で判定する。
func TestInformationalPath(t *testing.T) {
	for path, want := range map[string]bool{
		"antidebug_antivm/antidebug_antivm.yar": true,
		"malware/APT_APT1.yar":                  false,
		"maldocs/maldoc_somerules.yar":          false,
		"malware/antidebug_antivm/x.yar":        false, // 上からのパスだけ
		"malware/MALW_Sqlite.yar":               true,
	} {
		if got := InformationalPath(path); got != want {
			t.Errorf("InformationalPath(%q) = %v, want %v", path, got, want)
		}
	}
}

// 画面の「公開の状態」と publish は同じ Select を通る。情報用を外すのが
// 片方だけだと、情報用が 1 本でも有効なら版が永久にずれる。
func TestSelectDropsInformational(t *testing.T) {
	cs := []Candidate{
		{Name: "Keep", Content: "rule Keep : RAT { condition: true }", Enabled: true},
		{Name: "Rdtsc", Content: "rule Rdtsc : AntiDebug DebuggerPattern { condition: true }", Enabled: true},
		{Name: "anti_dbg", Content: "rule anti_dbg { condition: true }", Tags: []string{"informational"}, Enabled: true},
		{Name: "Off", Content: "rule Off { condition: true }", Enabled: false},
	}
	rules, dropped := SelectReport(cs)
	if len(rules) != 1 || rules[0].Name != "Keep" {
		t.Fatalf("rules = %v", rules)
	}
	if len(dropped) != 2 {
		t.Fatalf("dropped = %v（無効なルールは数えず、情報用の 2 本だけ）", dropped)
	}
	a, err := VersionOf(Select(cs))
	if err != nil {
		t.Fatal(err)
	}
	b, err := VersionOf([]Rule{rules[0]})
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatal("Select の版が、情報用を外した一式の版と違います（画面が「未公開あり」を出し続ける）")
	}
}

// noisyImports は 1 行ずつ根拠（測った件数）を持ち、同じ組を二度書かない。
func TestNoisyImportsHaveReasons(t *testing.T) {
	seen := map[string]bool{}
	for _, n := range noisyImports {
		key := n.path + ":" + n.name
		if seen[key] {
			t.Errorf("%s が二度あります", key)
		}
		seen[key] = true
		if n.why == "" || n.path == "" || n.name == "" {
			t.Errorf("%s: 根拠（why）が空です", key)
		}
		if !NoisyImport(n.path, n.name) {
			t.Errorf("%s: NoisyImport が偽です", key)
		}
	}
	if NoisyImport("malware/other.yar", "powershell") {
		t.Error("名前だけで noisy と判定しました（場所との組で決める）")
	}
	if Noisy(Rule{Name: "x", Content: "rule x : noisy { condition: true }"}) {
		t.Error("本文の見出しの noisy を拾いました（作者の印ではなく同期が付ける印）")
	}
}
