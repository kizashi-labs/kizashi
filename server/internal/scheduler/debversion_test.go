package scheduler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// **文字列比較では逆になる組。** ここを間違えると、修正済みのパッケージを
// 「まだ脆弱」と報告する（あるいは脆弱なものを修正済みと言う）。
func TestCompareDebVersionBeatsStringOrder(t *testing.T) {
	for _, c := range []struct{ a, b, why string }{
		// 検証環境の実データ。libxml2 の修正版は 1ubuntu0.2、入っているのは
		// 1ubuntu0.12。**文字列順では "12" < "2" なので逆に出る。**
		{"2.9.13+dfsg-1ubuntu0.12", "2.9.13+dfsg-1ubuntu0.2",
			"リビジョンの数字は数値として比べること"},
		{"1.10", "1.9", "小数点以下も数値"},
		{"2.20.11-0ubuntu82.10", "2.20.11-0ubuntu82.9", "apport"},
		{"12ubuntu4.7", "12ubuntu4", "リビジョンが伸びた方が新しい"},
		{"1:2.0.33-1ubuntu1", "2.0.33-1ubuntu1", "epoch がある方が新しい"},
	} {
		if got := CompareDebVersion(c.a, c.b); got <= 0 {
			t.Errorf("CompareDebVersion(%q, %q) = %d（> 0 のはず） — %s",
				c.a, c.b, got, c.why)
		}
		// 逆向きも見る。対称でないと、比較の向きを取り違えたときに片方だけ通る。
		if got := CompareDebVersion(c.b, c.a); got >= 0 {
			t.Errorf("CompareDebVersion(%q, %q) = %d（< 0 のはず）", c.b, c.a, got)
		}
	}
}

// `~` はリリース候補版のための特別な文字。**空より小さい。**
// これが無いと `1.0~rc1` を `1.0` より新しいと判定する。
func TestCompareDebVersionTildeSortsBeforeEverything(t *testing.T) {
	for _, c := range []struct{ older, newer string }{
		{"1.0~rc1", "1.0"},
		{"1.0~beta", "1.0~rc1"},
		{"2.9.13~pre", "2.9.13"},
		{"1.0~", "1.0"},
	} {
		if got := CompareDebVersion(c.older, c.newer); got >= 0 {
			t.Errorf("CompareDebVersion(%q, %q) = %d（< 0 のはず）。"+
				"**`~` は空より小さい** —— リリース候補版を正式版より新しいと"+
				"判定することになります", c.older, c.newer, got)
		}
	}
}

func TestCompareDebVersionEquality(t *testing.T) {
	for _, v := range []string{
		"1.0", "2.9.13+dfsg-1ubuntu0.12", "1:2.0.33-1ubuntu1", "0.24", "",
	} {
		if got := CompareDebVersion(v, v); got != 0 {
			t.Errorf("CompareDebVersion(%q, %q) = %d（0 のはず）", v, v, got)
		}
	}
	// 先頭の 0 は無視する。
	if CompareDebVersion("1.007", "1.7") != 0 {
		t.Error("先頭の 0 を無視していません")
	}
	// epoch を省略したものは epoch 0 と同じ。
	if CompareDebVersion("0:1.0", "1.0") != 0 {
		t.Error("epoch 0 の省略形と一致しません")
	}
}

// 英字と記号の順序。Debian Policy: `~` < 空 < 英字 < それ以外。
func TestCompareDebVersionCharacterOrder(t *testing.T) {
	// 英字 < 記号（'+' は英字より後ろ）
	if CompareDebVersion("1.0a", "1.0+") >= 0 {
		t.Error("英字が記号より後ろに並んでいます")
	}
	// 文字が尽きた方が、英字より小さい
	if CompareDebVersion("1.0", "1.0a") >= 0 {
		t.Error("`1.0` が `1.0a` より大きいと判定されました")
	}
}

// **桁数の大きい数字でも壊れないこと。** 実データに `3.20191218.1ubuntu2.3`
// （日付）がある。int に収めようとすると環境によっては溢れる。
func TestCompareDebVersionHandlesLongDigitRuns(t *testing.T) {
	if CompareDebVersion("3.20191218.1ubuntu2.3", "3.20191217.1ubuntu2.3") <= 0 {
		t.Error("日付のような長い数字で比較が壊れています")
	}
	huge := "1.99999999999999999999999999"
	if CompareDebVersion(huge, "1.1") <= 0 {
		t.Errorf("%q が 1.1 より小さいと判定されました（オーバーフロー？）", huge)
	}
}

// **上流とリビジョンを取り違えないこと。** 最後の `-` で切る。
func TestSplitDebVersionUsesTheLastHyphen(t *testing.T) {
	for _, c := range []struct {
		in       string
		epoch    int
		upstream string
		revision string
	}{
		{"2.9.13+dfsg-1ubuntu0.12", 0, "2.9.13+dfsg", "1ubuntu0.12"},
		{"1:2.0.33-1ubuntu1", 1, "2.0.33", "1ubuntu1"},
		{"1.0-beta-2", 0, "1.0-beta", "2"},
		{"0.24", 0, "0.24", ""},
		{"12ubuntu4.7", 0, "12ubuntu4.7", ""},
	} {
		e, u, r := splitDebVersion(c.in)
		if e != c.epoch || u != c.upstream || r != c.revision {
			t.Errorf("splitDebVersion(%q) = (%d, %q, %q), want (%d, %q, %q)",
				c.in, e, u, r, c.epoch, c.upstream, c.revision)
		}
	}
}

// codename が取れないと Ubuntu の修正状況を読めない。
func TestUbuntuCodename(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		// 検証環境の実データ
		{"Ubuntu 22.04.5 LTS", "jammy"},
		{"Ubuntu 24.04 LTS", "noble"},
		{"Ubuntu 20.04.6 LTS", "focal"},
		{"ubuntu 18.04", "bionic"},

		// Ubuntu ではないもの → 空（**判定しない**）
		{"Windows Server 2022 (Build 20348)", ""},
		{"Debian GNU/Linux 12", ""},
		{"", ""},

		// 知らないバージョン → 空。**近いリリースに寄せない** ——
		// 別リリースの修正版と比べて「修正済み」と誤って言うことになる。
		{"Ubuntu 99.04 LTS", ""},
	} {
		if got := UbuntuCodename(c.in); got != c.want {
			t.Errorf("UbuntuCodename(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// 判定の向きを取り違えないこと。**「入っている版 >= 修正版」なら安全。**
//
// 逆にすると、修正済みを脆弱と言う（無害だが信頼を失う）か、
// **脆弱を修正済みと言う（危険）**。
func TestFixedVersionComparisonDirection(t *testing.T) {
	installed := "2.9.13+dfsg-1ubuntu0.12"
	fixed := "2.9.13+dfsg-1ubuntu0.2"

	if CompareDebVersion(installed, fixed) < 0 {
		t.Fatal("実データで向きが逆です")
	}
	// 修正版より古い場合は脆弱。
	old := "2.9.13+dfsg-1ubuntu0.1"
	if CompareDebVersion(old, fixed) >= 0 {
		t.Errorf("%q は %q より古いはずです", old, fixed)
	}
}

// **本物の dpkg と突き合わせる。**
//
// 自分で書いた期待値は、自分の思い込みしか検査しない。ここは検証環境の
// 実バージョン 492 種から作った 200 組について、`dpkg --compare-versions` が
// 出した答えをそのまま置いている（2026-09-15 取得）。
//
// 実装を書き換えたとき、**Debian の規則から外れたことがここで分かる**。
func TestCompareDebVersionAgreesWithRealDpkg(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "dpkg_compare_truth.tsv"))
	if err != nil {
		t.Fatalf("testdata を読めません: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	// **負の対照。** ファイルが空・壊れていると 0 件で緑になる。
	if len(lines) < 100 {
		t.Fatalf("突き合わせる組が %d 件しかありません（実測 200）。"+
			"**testdata が壊れています** —— 0 件の不一致は「全部合っている」では"+
			"ありません", len(lines))
	}

	mismatch := 0
	for i, ln := range lines {
		cols := strings.Split(strings.TrimRight(ln, "\r"), "\t")
		if len(cols) != 3 {
			t.Fatalf("%d 行目の形が違います: %q", i+1, ln)
		}
		a, bb, want := cols[0], cols[1], cols[2]

		got := "eq"
		switch c := CompareDebVersion(a, bb); {
		case c > 0:
			got = "gt"
		case c < 0:
			got = "lt"
		}
		if got != want {
			mismatch++
			if mismatch <= 10 {
				t.Errorf("CompareDebVersion(%q, %q) = %s、dpkg は %s。"+
					"**Debian の規則から外れています**", a, bb, got, want)
			}
		}
	}
	if mismatch > 10 {
		t.Errorf("…ほか %d 件の不一致", mismatch-10)
	}
	if mismatch == 0 {
		t.Logf("dpkg と %d 組すべて一致", len(lines))
	}
}
