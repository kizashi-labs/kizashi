package scheduler

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

// 応答の解釈を検査する。**HTTP をスタブして「呼んだかどうか」だけ見る検査は、
// ここの取り違えを一切見ない** —— v2 の accessVector を v3 の語彙のまま入れる、
// タイムゾーン無しの日時を捨てる、といった間違いは全部この関数の中で起きる。

func TestParseNVDDetail_V31(t *testing.T) {
	raw := `{
	  "vulnerabilities": [{"cve": {
	    "id": "CVE-2024-21762",
	    "published": "2024-02-09T09:15:11.163",
	    "lastModified": "2024-03-01T12:00:00.000",
	    "descriptions": [
	      {"lang": "es", "value": "スペイン語の説明"},
	      {"lang": "en", "value": "Out-of-bounds write in FortiOS SSL VPN"}
	    ],
	    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}]}],
	    "references": [{"url": "https://example.test/a"}, {"url": "https://example.test/a"}],
	    "metrics": {"cvssMetricV31": [{"cvssData": {
	      "baseScore": 9.8, "baseSeverity": "CRITICAL",
	      "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	      "attackVector": "NETWORK", "attackComplexity": "LOW"
	    }}]}
	  }}]
	}`
	var d nvdDetail
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatalf("復号に失敗: %v", err)
	}
	m := parseNVDDetail("CVE-2024-21762", &d)
	if m == nil {
		t.Fatal("nil が返りました")
	}

	// 英語の説明を選ぶこと。先頭の要素をそのまま取ると、スペイン語が入る。
	if m.Description != "Out-of-bounds write in FortiOS SSL VPN" {
		t.Errorf("説明文が英語ではありません: %q", m.Description)
	}
	if m.CVSSScore == nil || *m.CVSSScore != 9.8 {
		t.Errorf("CVSS スコア: %v (want 9.8)", m.CVSSScore)
	}
	if m.Severity != "critical" {
		t.Errorf("重要度: %q (want critical)", m.Severity)
	}
	if m.AttackVector != "network" {
		t.Errorf("攻撃元区分: %q (want network)", m.AttackVector)
	}
	if m.AttackComplexity != "low" {
		t.Errorf("攻撃複雑度: %q (want low)", m.AttackComplexity)
	}
	if m.CVSSVector == "" {
		t.Error("CVSS ベクタが空です")
	}
	// タイムゾーン無しの "2024-02-09T09:15:11.163" を捨てないこと。
	if m.PublishedAt == nil {
		t.Fatal("公開日が nil です。NVD はタイムゾーンを付けずに返します")
	}
	if got := m.PublishedAt.Format("2006-01-02"); got != "2024-02-09" {
		t.Errorf("公開日: %q (want 2024-02-09)", got)
	}
	if len(m.CWEIDs) != 1 || m.CWEIDs[0] != "CWE-787" {
		t.Errorf("CWE: %v", m.CWEIDs)
	}
	// 同じ URL が 2 回来ても 1 つにすること。
	if len(m.References) != 1 {
		t.Errorf("参照 URL が重複しています: %v", m.References)
	}
}

// v2 しか持たない古い CVE。**この経路が語彙の取り違えを起こしやすい**:
// v2 の accessVector は ADJACENT_NETWORK、accessComplexity は LOW/MEDIUM/HIGH。
func TestParseNVDDetail_V2VocabularyIsTranslated(t *testing.T) {
	raw := `{
	  "vulnerabilities": [{"cve": {
	    "id": "CVE-1999-0073",
	    "published": "1999-01-01T05:00:00.000",
	    "descriptions": [{"lang": "en", "value": "Old telnet issue"}],
	    "metrics": {"cvssMetricV2": [{
	      "baseSeverity": "HIGH",
	      "cvssData": {"baseScore": 10.0, "vectorString": "AV:N/AC:L/Au:N/C:C/I:C/A:C",
	                   "accessVector": "ADJACENT_NETWORK", "accessComplexity": "MEDIUM"}
	    }]}
	  }}]
	}`
	var d nvdDetail
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatalf("復号に失敗: %v", err)
	}
	m := parseNVDDetail("CVE-1999-0073", &d)
	if m == nil {
		t.Fatal("nil が返りました")
	}
	if m.AttackVector != "adjacent" {
		t.Errorf("v2 の ADJACENT_NETWORK が訳せていません: %q", m.AttackVector)
	}
	// v2 の MEDIUM は high 側へ倒す。low にすると「容易に悪用できる」と
	// 誤って言うことになる。
	if m.AttackComplexity != "high" {
		t.Errorf("v2 の MEDIUM は high に倒すはず: %q", m.AttackComplexity)
	}
	if m.CVSSScore == nil || *m.CVSSScore != 10.0 {
		t.Errorf("CVSS スコア: %v", m.CVSSScore)
	}
}

// 指標が 1 つも無い CVE。スコアを 0 と言い切らないこと（0.0 は
// 「無害」という意味の値であって、「未取得」ではない）。
func TestParseNVDDetail_NoMetricsLeavesScoreUnset(t *testing.T) {
	raw := `{"vulnerabilities": [{"cve": {
	  "id": "CVE-2024-0001",
	  "descriptions": [{"lang": "en", "value": "Reserved"}],
	  "metrics": {}
	}}]}`
	var d nvdDetail
	if err := json.Unmarshal([]byte(raw), &d); err != nil {
		t.Fatalf("復号に失敗: %v", err)
	}
	m := parseNVDDetail("CVE-2024-0001", &d)
	if m == nil {
		t.Fatal("nil が返りました")
	}
	if m.CVSSScore != nil {
		t.Errorf("指標が無いのにスコアが入りました: %v", *m.CVSSScore)
	}
	if m.Severity != "" || m.AttackVector != "" || m.AttackComplexity != "" {
		t.Errorf("指標が無いのに値が入りました: sev=%q av=%q ac=%q",
			m.Severity, m.AttackVector, m.AttackComplexity)
	}
}

func TestParseNVDDetail_EmptyResponse(t *testing.T) {
	var d nvdDetail
	if m := parseNVDDetail("CVE-2024-0002", &d); m != nil {
		t.Errorf("該当 0 件なら nil を返すはず: %+v", m)
	}
	if m := parseNVDDetail("CVE-2024-0002", nil); m != nil {
		t.Errorf("nil 応答なら nil を返すはず: %+v", m)
	}
}

func TestNormalizeAttackVector(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"NETWORK", "network"},
		{"network", "network"},
		{" NETWORK ", "network"},
		{"ADJACENT_NETWORK", "adjacent"},
		{"ADJACENT", "adjacent"},
		{"LOCAL", "local"},
		{"PHYSICAL", "physical"},
		// 知らない語を network に倒さないこと。倒すと、ローカル攻撃しか
		// できない脆弱性が「リモートから攻撃可能」に見える。
		{"SOMETHING_NEW", ""},
		{"", ""},
	} {
		if got := normalizeAttackVector(c.in); got != c.want {
			t.Errorf("normalizeAttackVector(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestNormalizeAttackComplexity(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"LOW", "low"},
		{"low", "low"},
		{"HIGH", "high"},
		{"MEDIUM", "high"}, // v2 の MEDIUM は慎重側へ
		{"UNKNOWN", ""},
		{"", ""},
	} {
		if got := normalizeAttackComplexity(c.in); got != c.want {
			t.Errorf("normalizeAttackComplexity(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// 空文字を ”::date にキャストすると 22007 で落ちる。KEV の dueDate は
// 実際に空で来ることがある。
func TestNullableDate(t *testing.T) {
	if v := nullableDate(""); v != nil {
		t.Errorf("空文字は NULL にするはず: %v", v)
	}
	if v := nullableDate("   "); v != nil {
		t.Errorf("空白のみも NULL にするはず: %v", v)
	}
	if v := nullableDate("2024-02-08"); v != "2024-02-08" {
		t.Errorf("日付はそのまま渡すはず: %v", v)
	}
}

func TestParseNVDTime(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"2024-02-09T09:15:11.163", "2024-02-09"},
		{"2024-02-09T09:15:11", "2024-02-09"},
		{"2024-02-09T09:15:11Z", "2024-02-09"},
		{"2024-02-09", "2024-02-09"},
	} {
		got := parseNVDTime(c.in)
		if got == nil {
			t.Errorf("parseNVDTime(%q) = nil, want %s", c.in, c.want)
			continue
		}
		if s := got.Format("2006-01-02"); s != c.want {
			t.Errorf("parseNVDTime(%q) = %s, want %s", c.in, s, c.want)
		}
	}
	for _, in := range []string{"", "  ", "not-a-date"} {
		if got := parseNVDTime(in); got != nil {
			t.Errorf("parseNVDTime(%q) = %v, want nil", in, got)
		}
	}
}

// KEV の knownRansomwareCampaignUse は "Known" / "Unknown" の文字列で来る。
// 文字列の存在を真偽に読み替えると、"Unknown" が true になる。
func TestKEVRansomwareFlagIsNotJustPresence(t *testing.T) {
	raw := `{"catalogVersion": "2026.09.10", "vulnerabilities": [
	  {"cveID": "CVE-A", "knownRansomwareCampaignUse": "Known"},
	  {"cveID": "CVE-B", "knownRansomwareCampaignUse": "Unknown"},
	  {"cveID": "CVE-C", "knownRansomwareCampaignUse": ""}
	]}`
	var cat kevCatalog
	if err := json.Unmarshal([]byte(raw), &cat); err != nil {
		t.Fatalf("復号に失敗: %v", err)
	}
	if len(cat.Vulnerabilities) != 3 {
		t.Fatalf("件数: %d", len(cat.Vulnerabilities))
	}
	want := map[string]bool{"CVE-A": true, "CVE-B": false, "CVE-C": false}
	for _, v := range cat.Vulnerabilities {
		got := isKnownRansomware(v.KnownRansomware)
		if got != want[v.CVEID] {
			t.Errorf("%s: ランサムウェア既知 = %v, want %v (原文 %q)",
				v.CVEID, got, want[v.CVEID], v.KnownRansomware)
		}
	}
}

func TestKEVSyncEnabled(t *testing.T) {
	// 既定は有効。"false" だけが止める語で、"0" や "no" は止めない
	// （綴り間違いで検知の入力が黙って止まらないように）。
	for _, c := range []struct {
		in   string
		want bool
	}{
		{"", true}, {"true", true}, {"TRUE", true},
		{"0", true}, {"no", true}, {"off", true},
		{"false", false}, {"FALSE", false}, {" false ", false},
	} {
		if got := KEVSyncEnabled(c.in); got != c.want {
			t.Errorf("KEVSyncEnabled(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// 打ち切った件数がログに出る根拠。上限を超えた分は次の周回に回るので、
// 「今回の対象」と全件数の差が持ち越しになる。
func TestNVDRateLimitNoteMentionsTheActualCap(t *testing.T) {
	withKey := nvdRateLimitNote(true)
	noKey := nvdRateLimitNote(false)
	if withKey == noKey {
		t.Error("APIキーの有無で説明が変わりません")
	}
	// 数字を定数から組んでいること（2 か所に書くと片方が古くなる）。
	if !strings.Contains(withKey, strconv.Itoa(nvdMaxPerRunWithKey)) {
		t.Errorf("APIキーありの上限が説明に出ていません: %q", withKey)
	}
	if !strings.Contains(noKey, strconv.Itoa(nvdMaxPerRunNoKey)) {
		t.Errorf("APIキーなしの上限が説明に出ていません: %q", noKey)
	}
}
