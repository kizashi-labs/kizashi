package scheduler

import "testing"

// バージョンの正規化。**ここを外すと照会そのものが空振りする** ——
// `1:2.9.13+dfsg-1ubuntu0.4` のまま CPE に入れても NVD は何も返さないので、
// 「脆弱性が無い」と「照会に失敗した」が同じ 0 件になる。
func TestNormalizeVersion(t *testing.T) {
	for _, c := range []struct {
		in         string
		want       string
		wantDistro bool
		why        string
	}{
		// 検証EC2 の実データから
		{"1:2.0.33-1ubuntu1", "2.0.33", true, "エポックとリビジョンの両方"},
		{"5.1-6ubuntu1.1", "5.1", true, "bash"},
		{"2.4.14", "2.4.14", false, "apt。ディストリ部分なし"},
		{"3.0.4-2ubuntu2.5", "3.0.4", true, "apparmor"},
		{"2.20.11-0ubuntu82.10", "2.20.11", true, "apport"},
		{"3.20191218.1ubuntu2.3", "3.20191218.1", true, "区切り無しでリビジョンが付く形"},
		{"12ubuntu4.7", "12", true, "base-files"},
		{"3.5.52build1", "3.5.52", true, "base-passwd"},
		{"1:2.11-5ubuntu1", "2.11", true, "bash-completion"},

		// Windows 側（そのままが正しい）
		{"152.0.4191.66", "152.0.4191.66", false, "Microsoft Edge"},
		{"2.47.0.2", "2.47.0.2", false, "Git"},
		{"8.6.0", "8.6.0", false, "AWS PV Drivers"},
		{"4.8.09032", "4.8.09032", false, ".NET Framework"},

		// 端
		{"", "", false, "空"},
		{"  ", "", false, "空白のみ"},
	} {
		got, distro := NormalizeVersion(c.in)
		if got != c.want || distro != c.wantDistro {
			t.Errorf("NormalizeVersion(%q) = (%q, %v), want (%q, %v) — %s",
				c.in, got, distro, c.want, c.wantDistro, c.why)
		}
	}
}

// **ディストリ判定は、バックポートの可能性を出すかどうかを決める。**
// ここを常に false にすると、Ubuntu のパッケージが「確定で脆弱」と表示され、
// 実際には修正済みのものまで対応対象になる。
func TestNormalizeVersionFlagsDistroRevisions(t *testing.T) {
	distro := []string{"1:2.0.33-1ubuntu1", "5.1-6ubuntu1.1", "3.5.52build1", "12ubuntu4.7"}
	for _, v := range distro {
		if _, isDistro := NormalizeVersion(v); !isDistro {
			t.Errorf("%q をディストリ由来と判定していません。"+
				"**バックポート済みの CVE を「確定で該当」と出すことになります**", v)
		}
	}
	upstream := []string{"152.0.4191.66", "2.47.0.2", "2.4.14", "8.6.0"}
	for _, v := range upstream {
		if _, isDistro := NormalizeVersion(v); isDistro {
			t.Errorf("%q をディストリ由来と誤判定しています。"+
				"提供元そのままのバージョンが不必要に格下げされます", v)
		}
	}
}

func TestNormalizeProduct(t *testing.T) {
	for _, c := range []struct{ in, want, why string }{
		// Linux の dpkg 名はそのまま通す
		{"libxml2", "libxml2", "そのまま"},
		{"openssl", "openssl", "そのまま"},
		{"apt", "apt", "短いがそのまま"},

		// Windows の表示名
		{"Google Chrome", "chrome", "ベンダー接頭辞を落とす"},
		{"Microsoft Edge", "edge chromium", "NVD の edge は旧 Edge"},
		{"Microsoft Edge (x64)", "edge chromium", "括弧を落としてから見る"},
		{"microsoft-edge-stable", "edge chromium", "Linux のパッケージ名"},
		{"Docker Desktop", "desktop", "同上"},
		{"Microsoft Edge WebView2 Runtime", "edge webview2", "runtime 以降を落とす"},
		{"Microsoft .NET Framework 4.8.1 SDK", ".net framework 4.8.1", "SDK 以降を落とす"},
		{"Amazon SSM Agent", "ssm agent", "ベンダー接頭辞"},

		// 括弧・末尾バージョン
		{"Something (KB5001234)", "something", "括弧を落とす"},
		{"Go Programming Language amd64 go1.26.5", "go programming language", "アーキと版を落とす"},

		// 照会に値しないもの
		{"", "", "空"},
		{"X", "", "1 文字"},
	} {
		if got := NormalizeProduct(c.in); got != c.want {
			t.Errorf("NormalizeProduct(%q) = %q, want %q — %s", c.in, got, c.want, c.why)
		}
	}
}

// CPE は `:` 区切りなので、product に `:` が混ざると**位置がずれて別の項目に
// なる**。空白は `_`。
func TestCPEQueryStringIsWellFormed(t *testing.T) {
	got := cpeQueryString("libxml2")
	if got != "cpe:2.3:a:*:libxml2" {
		t.Errorf("cpeQueryString = %q", got)
	}

	// 空白を含む product
	got = cpeQueryString("visual studio")
	if got != "cpe:2.3:a:*:visual_studio" {
		t.Errorf("空白が `_` になっていません: %q", got)
	}

	// `:` を含む値を入れても、CPE の項目数が増えないこと。
	//
	// **「消す」ではなく「引用する」で守る。** 削ると実在しない名前に化け、
	// 当たらない照会を静かに投げ続ける。
	got = cpeQueryString("evil:product")
	if got != `cpe:2.3:a:*:evil\:product` {
		t.Errorf("`:` が引用されていません（あるいは落とされています）: %q", got)
	}
	// `cpe:2.3:a:*:product` の区切りは 4 個。product の `:` が引用されずに
	// 残っていれば 5 個以上になり、**CPE の項目がずれる**。
	if n := unescapedColons(got); n != 4 {
		t.Errorf("引用されていない `:` の数が %d です（want 4）。"+
			"product の `:` が CPE の区切りとして解釈されています: %q", n, got)
	}
}

// unescapedColons は `\` で引用されていない `:` を数える。
func unescapedColons(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++ // 次の 1 文字は引用されている
		case ':':
			n++
		}
	}
	return n
}

// **ベンダー列を照会に使わないこと。** 在庫の vendor には
// "Ubuntu Developers <...>" のようなパッケージ管理者が入っていて、
// CPE のベンダー（`xmlsoft`）とは別物。使うと必ず 0 件になる。
func TestCPEQueryUsesWildcardVendor(t *testing.T) {
	got := cpeQueryString("libxml2")
	if got[:11] != "cpe:2.3:a:*" {
		t.Errorf("ベンダーがワイルドカードではありません: %q", got)
	}
}
