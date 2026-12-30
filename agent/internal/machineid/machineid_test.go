package machineid

import "testing"

// hashRaw の揺れ吸収。**同じ 1 台が別の指紋になると、世代が繋がらない。**
func TestHashRawNormalises(t *testing.T) {
	// Windows は中括弧付き・大文字、Linux は改行付きで返る。
	win := hashRaw("{4C4C4544-0051-3110-8051-B4C04F4B4432}")
	lin := hashRaw("4c4c4544-0051-3110-8051-b4c04f4b4432\n")
	if win == "" || win != lin {
		t.Errorf("中括弧・大小・改行で指紋が変わります: win=%q lin=%q", win, lin)
	}
	if len(win) != 64 {
		t.Errorf("SHA-256 の 16 進は 64 文字のはず: %d 文字", len(win))
	}
}

// ★**読めなかった端末どうしを同じ物にしない。**
//
// `sha256("")` は立派な値なので、空をそのまま流すと**指紋を読めない全台が
// 同じ指紋になり**、互いの「前の世代」として並ぶ。
func TestHashRawRefusesEmpty(t *testing.T) {
	for _, in := range []string{"", "   ", "\n", "{}", "{ }"} {
		if got := hashRaw(in); got != "" {
			t.Errorf("hashRaw(%q) = %q、空のはず（読めない端末どうしが同じ指紋になります）", in, got)
		}
	}
}

// 違う端末は違う指紋になること（正規化で潰しすぎていないこと）。
func TestHashRawSeparatesHosts(t *testing.T) {
	a := hashRaw("4c4c4544-0051-3110-8051-b4c04f4b4432")
	b := hashRaw("4c4c4544-0051-3110-8051-b4c04f4b4433")
	if a == b {
		t.Error("1 文字違う machine id が同じ指紋になっています")
	}
}

// 実機で読めること。**読めない環境もあるので、読めないことは失敗にしない** ——
// 読めたときに空や短い値を返さないことだけを見る。
func TestFingerprintOnThisHost(t *testing.T) {
	fp, err := Fingerprint()

	// ★**ここは skip の前に測る。** 読めない環境でも成り立つ性質であり、
	// skip してしまうと**その環境では何も測れない**。
	//
	// 実測 (2026-11-24、自前 CI ランナー): コンテナの `/etc/machine-id` は
	// **存在するが中身が空**で、以前の実装は `("", nil)` を返していた ——
	// 呼び手から「読めた」と区別できず、空の指紋を全台で共有する手前だった。
	if err == nil && fp == "" {
		t.Error("Fingerprint が「空」と「誤り無し」を同時に返しました。" +
			"**呼び手が「読めた」と読めてしまいます**（読めなければ誤りを返すこと）")
	}

	if err != nil {
		t.Skipf("この環境では machine id を読めません（異常ではない）: %v", err)
	}
	if len(fp) != 64 {
		t.Errorf("指紋が 64 文字でありません: %q", fp)
	}
}
