package detection

import (
	"strings"
	"testing"
)

// 抑制条件 file_hash の検査（ファイルハッシュの許可リスト、/admin/file-hashes）。
//
// 許可は検知を止める仕掛けなので、**完全一致**にしてある。断片で当たると、
// 攻撃者は条件の 16 進を含むハッシュを持つファイルを探せば抑制を乗っ取れる。

const allowedSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func TestSuppressionFileHashMatchesExactly(t *testing.T) {
	m := newMatcher(t, SuppressionRule{ID: "r1", Name: "許可: 社内ツール", FileHash: allowedSHA256})
	alert := &StoredAlert{RuleName: "Suspicious Binary", Severity: 7}

	cases := []struct {
		name   string
		hashes []string
		want   bool
	}{
		{"同じハッシュ", []string{allowedSHA256}, true},
		{"大文字で届いた", []string{strings.ToUpper(allowedSHA256)}, true},
		{"複数の欄のどれかが一致", []string{"d41d8cd98f00b204e9800998ecf8427e", allowedSHA256}, true},

		// ★ここが本題。部分一致ならどれも当たってしまう。
		{"前半だけ同じ", []string{allowedSHA256[:32]}, false},
		{"条件を含む別の値", []string{allowedSHA256 + "00"}, false},
		{"別のハッシュ", []string{"cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"}, false},

		{"ハッシュを持たない事象", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sctx := SuppressionContextFrom(map[string]interface{}{})
			for i, h := range c.hashes {
				// 欄を変えて渡す（綴りの一覧のどれから来ても同じに扱うこと）
				sctx = mergeHashes(sctx, hashFieldSpellings[i%len(hashFieldSpellings)], h)
			}
			if got, _, _ := m.IsSuppressed(alert, sctx); got != c.want {
				t.Errorf("IsSuppressed = %v, want %v (hashes=%v)", got, c.want, c.hashes)
			}
		})
	}
}

func mergeHashes(sctx SuppressionContext, key, val string) SuppressionContext {
	add := SuppressionContextFrom(map[string]interface{}{key: val})
	sctx.FileHashes = append(sctx.FileHashes, add.FileHashes...)
	return sctx
}

// IOC のハッシュ照合と同じ綴りをすべて読むこと。拒否リストでは当たるのに
// 許可リストでは当たらない（またはその逆）にしないため。
func TestSuppressionContextReadsHashSpellings(t *testing.T) {
	for _, key := range hashFieldSpellings {
		t.Run(key, func(t *testing.T) {
			got := SuppressionContextFrom(map[string]interface{}{key: strings.ToUpper(allowedSHA256)})
			if len(got.FileHashes) != 1 || got.FileHashes[0] != allowedSHA256 {
				t.Errorf("綴り %q を読めていない (FileHashes=%v)", key, got.FileHashes)
			}
		})
	}
}

func TestSuppressionFileHashBreadth(t *testing.T) {
	if b, why := ClassifySuppression(SuppressionRule{FileHash: allowedSHA256}); b != SuppressionNarrow {
		t.Errorf("完全なハッシュ 1 つの許可は narrow のはず: %v (%s)", b, why)
	}
	if b, why := ClassifySuppression(SuppressionRule{FileHash: "abc"}); b != SuppressionCatchAll {
		t.Errorf("ハッシュの形でない値だけの行は条件ゼロと同じ扱いのはず: %v (%s)", b, why)
	}
}

// ingestion.addHashes が書く形そのままの事象で当たること。綴りの一覧を回すだけの
// 検査では、一覧から抜けた綴り（以前の sha1）を見つけられない。
func TestSuppressionFileHashMatchesIngestionShapedSHA1(t *testing.T) {
	const sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709"
	m := newMatcher(t, SuppressionRule{ID: "r1", Name: "許可: sha1", FileHash: sha1})
	ev := map[string]interface{}{
		"event_type": "process",
		"sha256":     allowedSHA256[:63] + "0", // 別の中身の sha256
		"md5":        "d41d8cd98f00b204e9800998ecf8427f",
		"sha1":       sha1,
	}
	alert := &StoredAlert{RuleName: "Suspicious Binary", Severity: 7}
	if got, _, _ := m.IsSuppressed(alert, SuppressionContextFrom(ev)); !got {
		t.Error("取り込みが sha1 に書いたハッシュで、SHA-1 の許可が当たっていない")
	}
}
