package scanner

import (
	"bytes"
	"testing"
)

// PR #2265 のレビューで見つかった 4 件。

// 1. { 41 [-] 42 } を「A」だけのファイルに当てると、候補ごとに残り全部を
// 試し直して二乗になっていた（4KB→8KB で 42ms→175ms）。
func TestYARA_UnboundedHexJumpIsNotQuadratic(t *testing.T) {
	s := NewYARAScanner()
	_ = s.LoadRules(`rule j { strings: $h = { 41 [-] 42 } condition: $h }
rule k { strings: $h = { 41 [0-4000] 42 } condition: $h }`)
	if sk := s.Skipped(); len(sk) != 0 {
		t.Fatalf("skipped: %v", sk)
	}
	// 時間ではなく照合の手数で見る（CI の -race や同居する負荷で揺れないように）。
	// 二乗なら 16KB で約 1 億 3 千万回、一次なら数万回。
	const n = 16 << 10
	data := bytes.Repeat([]byte("A"), n)
	for _, src := range []string{"41 [-] 42", "41 [0-4000] 42"} {
		hp, err := parseHexPattern(src)
		if err != nil {
			t.Fatal(err)
		}
		got, steps := findHexMatchesCounted("$h", hp, data)
		if got.found() {
			t.Fatalf("{ %s }: 一致しないはずが一致", src)
		}
		if steps > 4*n {
			t.Errorf("{ %s }: %d バイトに照合 %d 回（一次なら %d 回以下）", src, n, steps, 4*n)
		}
	}
	if got := s.ScanBytes([]byte("xxAAAAxxB")); len(got) != 2 {
		t.Errorf("一致するはずの中身で %d 本", len(got))
	}
}

// 2. 読む位置が int64 の上限付近だと「位置＋幅」が桁あふれして範囲の確認を
// すり抜け、panic していた。
func TestYARA_ReadIntOffsetOverflowIsUndefined(t *testing.T) {
	s := NewYARAScanner()
	_ = s.LoadRules(`rule o { condition: uint32(uint32(0) * 0x80000000 + uint32(4)) == 0 }
rule p { condition: uint8(0x7fffffffffffffff) == 0 }`)
	if sk := s.Skipped(); len(sk) != 0 {
		t.Fatalf("skipped: %v", sk)
	}
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("panic: %v", r)
		}
	}()
	if got := s.ScanBytes([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}); len(got) != 0 {
		t.Errorf("未定のはずが一致: %v", got)
	}
}

// 3. #a は報告用に残す 100 件ではなく、本当の個数で数える。
func TestYARA_CountIsNotCappedByReportLimit(t *testing.T) {
	data := bytes.Repeat([]byte("A"), 101)
	for cond, want := range map[string]bool{
		"#a == 101": true,
		"#a == 100": false,
		"#a > 100":  true,
	} {
		s := NewYARAScanner()
		_ = s.LoadRules(`rule c { strings: $a = "A" condition: ` + cond + ` }`)
		if got := len(s.ScanBytes(data)) == 1; got != want {
			t.Errorf("%s: match = %v, want %v", cond, got, want)
		}
	}
	// 正規表現は全部を数えないので、上限に届いたら #a は未定（一致にしない）。
	s := NewYARAScanner()
	_ = s.LoadRules(`rule r { strings: $a = /A/ condition: #a == 100 }`)
	if len(s.ScanBytes(data)) != 0 {
		t.Error("数え切れていない正規表現の #a で一致しました")
	}
}

// 4. ascii wide の一致はファイル上の位置の順に並べてから @a[i] で引く。
func TestYARA_AsciiWideOccurrencesAreOrdered(t *testing.T) {
	s := NewYARAScanner()
	_ = s.LoadRules(`rule w { strings: $a = "ABC" ascii wide condition: @a[1] == 0 and @a[2] == 8 }`)
	if got := s.ScanBytes([]byte("A\x00B\x00C\x00--ABC")); len(got) != 1 {
		t.Errorf("match = %d, want 1", len(got))
	}
}
