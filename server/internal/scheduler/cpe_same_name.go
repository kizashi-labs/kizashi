package scheduler

// 名前が同じで中身の違う製品を、CPE のベンダーで見分ける。
//
// 在庫の `tar` は GNU tar だが、NVD には Node.js の部品も `tar` で載っている
// （isaacs:tar）。製品名だけで照合すると、その CVE が GNU tar に付く。
//
// **「このベンダーだけが本物」ではなく「このベンダーは別物」を並べる。** 本物の側を
// 並べると、同じ製品が新しいベンダー名で登録されたときに黙って見落とす（git は
// git-scm・git・git_project、curl は haxx・curl・daniel_stenberg に分かれている）。
// ここに無いベンダーは、これまでどおり同じ製品とみなす。
//
// **本物の CVE が 1 件でも載っているベンダーは入れない。** 例: git_project には
// Node.js の部品（CVE-2021-23632）もあるが、本物の Git の CVE-2015-7545 もある。
// 部品の方は target_sw（node.js）で「確かめられない」に回る。
//
// 足すときは、NVD の応答でベンダーごとの CVE を読んでから入れ、その製品の
// cpe_matches を引き直させる（migration 620 が手本。全製品の引き直しになる
// store.CPEJudgeVersion は上げなくてよい）。
var otherProductVendors = map[string]map[string]bool{
	// 2026-12-26 に NVD の全件で確かめたもの。
	"bolt":      {"boltcms": true, "puppet": true},                    // 在庫は Thunderbolt の管理デーモン
	"coreutils": {"uutils": true},                                     // Rust で書き直した別実装
	"curl":      {"curl_project": true},                               // Ruby の gem
	"dash":      {"plotly": true},                                     // Python の画面部品。在庫はシェル
	"git":       {"codesys": true, "jenkins": true},                   // どちらも別ソフト向けの部品
	"snappy":    {"dain": true, "knplabs": true},                      // Java の移植と、PHP の PDF 生成
	"tar":       {"isaacs": true, "npmjs": true, "tar_project": true}, // node-tar と Rust の tar
}

// isOtherProduct は、製品名は同じでも別の製品だと分かっている CPE か。
// product は CPE の形（cpeProductName）。
func isOtherProduct(vendor, product string) bool {
	return otherProductVendors[product][vendor]
}
