package scheduler

import (
	"slices"
	"testing"
)

// 在庫の「Microsoft Edge」を、旧 Edge や同名の別製品の CVE と照合しない。
//
// NVD は旧 Edge を `edge`、いまの Edge を `edge_chromium` としている。`edge` で
// 照合していたあいだ、版の書かれていない 2015〜2017 年の CVE がいまの版にも付き、
// いまの Edge の CVE は 1 件も付かなかった。CPE の形は NVD の実物に合わせてある。
func TestMicrosoftEdgeIsJudgedAsChromiumEdge(t *testing.T) {
	one := func(id string, m nvdCPEMatch) nvdCVEConfigurations {
		m.Vulnerable = true
		return nvdCVEConfigurations{ID: id, Configurations: []nvdConfiguration{{
			Nodes: []nvdNode{{Operator: "OR", CPEMatch: []nvdCPEMatch{m}}},
		}}}
	}
	cves := []nvdCVEConfigurations{
		one("CVE-2016-0102", nvdCPEMatch{Criteria: "cpe:2.3:a:microsoft:edge:*:*:*:*:*:*:*:*"}),
		one("CVE-2021-42797", nvdCPEMatch{Criteria: "cpe:2.3:a:aveva:edge:*:*:*:*:*:*:*:*"}),
		one("CVE-2026-96196", nvdCPEMatch{
			Criteria:            "cpe:2.3:a:microsoft:edge_chromium:*:*:*:*:*:*:*:*",
			VersionEndExcluding: "156.0.4314.50",
		}),
	}
	product := NormalizeProduct("Microsoft Edge")
	if q := cpeQueryString(product); q != "cpe:2.3:a:*:edge_chromium" {
		t.Errorf("照会 = %q", q)
	}
	for version, want := range map[string][]string{
		"152.0.4191.66": {"CVE-2026-96196"},
		"159.0.4402.78": {},
	} {
		j := newCPEJudgement()
		j.add(cves, product, version)
		if !slices.Equal(j.CVEIDs, want) || len(j.Unverified) != 0 {
			t.Errorf("Edge %s: 該当 %v / 確かめられない %v, want %v / なし", version, j.CVEIDs, j.Unverified, want)
		}
	}
}
