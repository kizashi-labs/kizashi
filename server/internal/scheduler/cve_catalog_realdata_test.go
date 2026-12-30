package scheduler

// 本物の応答で解釈を検査する。
//
// 手書きの JSON で組んだ検査は、**自分が想像した形しか見ない**。NVD が v2 の
// baseSeverity を cvssData の外側に置いていることも、KEV が
// knownRansomwareCampaignUse を "Unknown" という文字列で埋めてくることも、
// 想像では出てこない。testdata は 2026-09-10 に実際の API から取得した応答。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func loadTestdata(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("testdata を読めません: %v", err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%s の復号に失敗: %v", name, err)
	}
}

// v3.1 と v2 の両方を持つ CVE。**v3.1 を選ぶこと** —— v2 を選ぶと
// スコアが 7.8 ではなく 7.2 になり、攻撃複雑度の語彙も変わる。
func TestParseNVDDetail_RealResponse_PrefersV31(t *testing.T) {
	var d nvdDetail
	loadTestdata(t, "nvd-CVE-2010-4398.json", &d)

	m := parseNVDDetail("CVE-2010-4398", &d)
	if m == nil {
		t.Fatal("本物の応答から nil が返りました")
	}
	if m.CVSSScore == nil {
		t.Fatal("CVSS スコアが nil です")
	}
	if *m.CVSSScore != 7.8 {
		t.Errorf("CVSS スコア %v。v3.1 の 7.8 ではなく v2 の 7.2 を拾っていませんか", *m.CVSSScore)
	}
	if m.Severity != "high" {
		t.Errorf("重要度: %q (want high)", m.Severity)
	}
	if m.AttackVector != "local" {
		t.Errorf("攻撃元区分: %q (want local)", m.AttackVector)
	}
	if m.AttackComplexity != "low" {
		t.Errorf("攻撃複雑度: %q (want low)", m.AttackComplexity)
	}
	if m.CVSSVector != "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" {
		t.Errorf("CVSS ベクタ: %q", m.CVSSVector)
	}
	if m.PublishedAt == nil {
		t.Fatal("公開日が nil です")
	}
	if got := m.PublishedAt.Format("2006-01-02"); got != "2010-12-06" {
		t.Errorf("公開日: %s (want 2010-12-06)", got)
	}
	if m.Description == "" {
		t.Error("説明文が空です")
	}
	if len(m.References) == 0 {
		t.Error("参照 URL が 1 件も取れていません")
	}
}

// v2 しか無い 1995 年の CVE。**この経路が実際に使われる** ——
// 検証環境で検出されている CVE は大半がこの年代のもの。
func TestParseNVDDetail_RealResponse_V2Only(t *testing.T) {
	var d nvdDetail
	loadTestdata(t, "nvd-CVE-1999-0073.json", &d)

	m := parseNVDDetail("CVE-1999-0073", &d)
	if m == nil {
		t.Fatal("本物の応答から nil が返りました")
	}
	if m.CVSSScore == nil || *m.CVSSScore != 10.0 {
		t.Errorf("CVSS スコア: %v (want 10.0)", m.CVSSScore)
	}
	// **v2 の baseSeverity は cvssData の外側にある。** 内側を見に行くと
	// 空になり、重要度が付かないまま medium に倒れる。
	if m.Severity != "high" {
		t.Errorf("重要度: %q (want high)。v2 の baseSeverity は cvssData の外側です", m.Severity)
	}
	if m.AttackVector != "network" {
		t.Errorf("攻撃元区分: %q (want network)", m.AttackVector)
	}
	if m.AttackComplexity != "low" {
		t.Errorf("攻撃複雑度: %q (want low)", m.AttackComplexity)
	}
	// 1995 年公開。年代の古い日付を取り違えないこと。
	if m.PublishedAt == nil {
		t.Fatal("公開日が nil です")
	}
	if got := m.PublishedAt.Format("2006-01-02"); got != "1995-10-13" {
		t.Errorf("公開日: %s (want 1995-10-13)", got)
	}
}

// 本物の KEV カタログの形。項目名を 1 つでも取り違えると、その列が
// 黙って空になる（JSON の復号は知らない項目を捨てるだけでエラーにしない）。
func TestKEVCatalog_RealResponse(t *testing.T) {
	var cat kevCatalog
	loadTestdata(t, "kev-sample.json", &cat)

	if cat.CatalogVersion == "" {
		t.Error("catalogVersion が空です")
	}
	if len(cat.Vulnerabilities) == 0 {
		t.Fatal("vulnerabilities が空です")
	}

	var found bool
	for _, v := range cat.Vulnerabilities {
		if v.CVEID != "CVE-2010-4398" {
			continue
		}
		found = true
		if v.VendorProject != "Microsoft" {
			t.Errorf("vendorProject: %q", v.VendorProject)
		}
		if v.Product != "Windows" {
			t.Errorf("product: %q", v.Product)
		}
		if v.VulnerabilityName == "" {
			t.Error("vulnerabilityName が空です。見出しがこれで決まります")
		}
		if v.DateAdded != "2022-03-28" {
			t.Errorf("dateAdded: %q", v.DateAdded)
		}
		if v.DueDate != "2022-04-21" {
			t.Errorf("dueDate: %q", v.DueDate)
		}
		if v.ShortDescription == "" {
			t.Error("shortDescription が空です")
		}
		if v.RequiredAction == "" {
			t.Error("requiredAction が空です")
		}
		// この CVE は "Unknown"。**文字列があること自体を真と読まない。**
		if isKnownRansomware(v.KnownRansomware) {
			t.Errorf("knownRansomwareCampaignUse=%q を true と読みました", v.KnownRansomware)
		}
	}
	if !found {
		t.Fatal("CVE-2010-4398 が testdata に見つかりません")
	}

	// "Known" の行がちゃんと true になること（負の対照だけでは、
	// 常に false を返す実装が緑になる）。
	var knownCount int
	for _, v := range cat.Vulnerabilities {
		if isKnownRansomware(v.KnownRansomware) {
			knownCount++
		}
	}
	if knownCount == 0 {
		t.Error("ランサムウェア既知の行が 1 件も真になりません。" +
			"**常に false を返す実装でもこの検査以外は通ってしまいます**")
	}

	// 日付は空で来ることがある。::date に空文字を渡すと 22007 で落ちる。
	for _, v := range cat.Vulnerabilities {
		if v.DueDate == "" && nullableDate(v.DueDate) != nil {
			t.Errorf("%s: 空の dueDate が NULL になっていません", v.CVEID)
		}
	}
}
