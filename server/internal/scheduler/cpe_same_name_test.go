package scheduler

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/edr-platform/server/internal/srcscan"
)

// 名前が同じ別製品の CVE を、在庫のソフトに付けない。CPE と版の範囲は NVD の実物
// （2026-12-26）。本物の側の CVE が付き続けることも同じ所で見る。
func TestSameNamedProductsAreToldApartByVendor(t *testing.T) {
	type cpe struct {
		id, criteria, endExcl, endIncl string
	}
	for _, c := range []struct {
		name, version string
		cpes          []cpe
		want          []string // 該当
		unverified    []string // 確かめられない
	}{
		{"tar", "1.35", []cpe{
			{id: "CVE-2026-18508", criteria: "cpe:2.3:a:gnu:tar:1.35:*:*:*:*:*:*:*"},
			{id: "CVE-2026-59873", criteria: "cpe:2.3:a:isaacs:tar:*:*:*:*:*:node.js:*:*", endExcl: "7.5.19"},
			{id: "CVE-2021-37713", criteria: "cpe:2.3:a:npmjs:tar:*:*:*:*:*:node.js:*:*", endExcl: "4.4.18"},
			{id: "CVE-2018-20990", criteria: "cpe:2.3:a:tar_project:tar:*:*:*:*:*:*:*:*", endExcl: "9"},
		}, []string{"CVE-2026-18508"}, nil},
		{"git", "2.34.1", []cpe{
			{id: "CVE-2025-48384", criteria: "cpe:2.3:a:git-scm:git:*:*:*:*:*:*:*:*", endExcl: "2.43.7"},
			{id: "CVE-2022-38663", criteria: "cpe:2.3:a:jenkins:git:*:*:*:*:*:jenkins:*:*", endIncl: "4.11.4"},
			{id: "CVE-2021-34599", criteria: "cpe:2.3:a:codesys:git:*:*:*:*:*:*:*:*", endExcl: "9"},
		}, []string{"CVE-2025-48384"}, nil},
		// git_project は本物の Git の CVE も持つので、一覧に入れてはいけない。
		{"git", "2.5.3", []cpe{
			{id: "CVE-2015-7545", criteria: "cpe:2.3:a:git_project:git:2.5.3:*:*:*:*:*:*:*"},
			{id: "CVE-2021-23632", criteria: "cpe:2.3:a:git_project:git:*:*:*:*:*:node.js:*:*", endIncl: "9"},
		}, []string{"CVE-2015-7545"}, []string{"CVE-2021-23632"}},
		{"coreutils", "9.4", []cpe{
			{id: "CVE-2024-0684", criteria: "cpe:2.3:a:gnu:coreutils:9.4:*:*:*:*:*:*:*"},
			{id: "CVE-2026-35381", criteria: "cpe:2.3:a:uutils:coreutils:*:*:*:*:*:rust:*:*", endExcl: "10"},
		}, []string{"CVE-2024-0684"}, nil},
		{"bolt", "0.9.2", []cpe{
			{id: "CVE-2025-34086", criteria: "cpe:2.3:a:boltcms:bolt:*:*:*:*:*:*:*:*", endIncl: "3.7.0"},
			{id: "CVE-2023-5214", criteria: "cpe:2.3:a:puppet:bolt:*:*:*:*:*:*:*:*", endExcl: "3.27.4"},
		}, nil, nil},
		{"snappy", "1.1.4", []cpe{
			{id: "CVE-2018-7577", criteria: "cpe:2.3:a:google:snappy:1.1.4:*:*:*:*:*:*:*"},
			{id: "CVE-2023-41330", criteria: "cpe:2.3:a:knplabs:snappy:*:*:*:*:*:*:*:*", endExcl: "1.4.3"},
			{id: "CVE-2024-36124", criteria: "cpe:2.3:a:dain:snappy:*:*:*:*:*:*:*:*", endExcl: "9"},
		}, []string{"CVE-2018-7577"}, nil},
		{"curl", "8.14.0", []cpe{
			{id: "CVE-2026-82209", criteria: "cpe:2.3:a:haxx:curl:*:*:*:*:*:*:*:*", endExcl: "8.22.0"},
			{id: "CVE-2013-2617", criteria: "cpe:2.3:a:curl_project:curl:-:*:*:*:*:ruby:*:*"},
		}, []string{"CVE-2026-82209"}, nil},
		{"dash", "0.5.4", []cpe{
			{id: "CVE-2009-0854", criteria: "cpe:2.3:a:dash:dash:0.5.4:*:*:*:*:*:*:*"},
			{id: "CVE-2024-21485", criteria: "cpe:2.3:a:plotly:dash:*:*:*:*:*:*:*:*", endExcl: "2.13.0"},
		}, []string{"CVE-2009-0854"}, nil},
	} {
		var cves []nvdCVEConfigurations
		for _, p := range c.cpes {
			cves = append(cves, nvdCVEConfigurations{ID: p.id, Configurations: []nvdConfiguration{{
				Nodes: []nvdNode{{Operator: "OR", CPEMatch: []nvdCPEMatch{{
					Vulnerable: true, Criteria: p.criteria,
					VersionEndExcluding: p.endExcl, VersionEndIncluding: p.endIncl,
				}}}},
			}}})
		}
		j := newCPEJudgement()
		j.add(cves, NormalizeProduct(c.name), c.version)
		if !slices.Equal(j.CVEIDs, c.want) && len(j.CVEIDs)+len(c.want) > 0 {
			t.Errorf("%s %s: 該当 %v, want %v", c.name, c.version, j.CVEIDs, c.want)
		}
		if !slices.Equal(j.Unverified, c.unverified) && len(j.Unverified)+len(c.unverified) > 0 {
			t.Errorf("%s %s: 確かめられない %v, want %v", c.name, c.version, j.Unverified, c.unverified)
		}
		// 別製品しか載っていないなら「NVD が知っている製品」とは言わない。
		if seen := len(c.want) > 0; j.ProductSeen != seen {
			t.Errorf("%s %s: ProductSeen = %v, want %v", c.name, c.version, j.ProductSeen, seen)
		}
	}
}

// 辞書に別製品しか載っていないのに「載っている」と言わない。
func TestDictionaryIgnoresSameNamedOtherProducts(t *testing.T) {
	dict := func(names ...string) *cpeDictResponse {
		var d cpeDictResponse
		for _, n := range names {
			raw, _ := json.Marshal(map[string]any{"products": []any{map[string]any{"cpe": map[string]string{"cpeName": n}}}})
			var one cpeDictResponse
			if err := json.Unmarshal(raw, &one); err != nil {
				t.Fatal(err)
			}
			d.Products = append(d.Products, one.Products...)
		}
		return &d
	}
	const cms, gnu = "cpe:2.3:a:boltcms:bolt:3.7.1:*:*:*:*:*:*:*", "cpe:2.3:a:gnu:tar:1.35:*:*:*:*:*:*:*"
	if dictionaryHasProduct(dict(cms), "bolt") {
		t.Error("Bolt CMS しか載っていないのに bolt が載っていることになっています")
	}
	if !dictionaryHasProduct(dict("cpe:2.3:a:isaacs:tar:6.0.0:*:*:*:*:node.js:*:*", gnu), "tar") {
		t.Error("GNU tar が載っているのに見つけられません")
	}
}

// 一覧に製品を足したら、保存済みの結果を引き直させる migration も要る。
func TestEveryListedProductIsRequeriedByAMigration(t *testing.T) {
	sql, err := srcscan.ReadCodeOf("../../migrations/620_cpe_matches_same_name_requery.sql")
	if err != nil {
		t.Fatal(err)
	}
	_, list, ok := strings.Cut(sql, "WHERE product IN (")
	if !ok {
		t.Fatal("migration 620 の対象の一覧が読めません")
	}
	for product := range otherProductVendors {
		if !strings.Contains(list, "'"+product+"'") {
			t.Errorf("%s を引き直す migration がありません（620 は適用済みなので、新しい番号で足してこの検査に加える）", product)
		}
	}
}

func TestRecordedVersionFollowsTheInventory(t *testing.T) {
	s, sw, count := vulnFixture(t)
	ctx := context.Background()
	t.Cleanup(func() { _, _ = s.pool.Exec(ctx, `DELETE FROM endpoint_software WHERE agent_id=$1::uuid`, sw.agentID) })
	inventory := func(versions ...string) {
		t.Helper()
		distroFixExec(t, s.pool, `DELETE FROM endpoint_software WHERE agent_id=$1::uuid`, sw.agentID)
		for _, v := range versions {
			distroFixExec(t, s.pool, `INSERT INTO endpoint_software (agent_id, tenant_id, name, version)
				SELECT id, tenant_id, $2, $3 FROM agents WHERE id=$1::uuid`, sw.agentID, sw.name, v)
		}
	}
	cve := &cveEntry{CVEID: "CVE-2099-0010", CVSSScore: 5, Severity: "medium", Description: "test"}
	var alerts, vulns int
	record := func(version string) string {
		t.Helper()
		sw.version = version
		s.recordVulnerability(ctx, sw, cve, MatchExact, &alerts, &vulns, true)
		var got string
		if err := s.pool.QueryRow(ctx, `SELECT affected_version FROM vulnerabilities
			WHERE agent_id=$1::uuid AND cve_id=$2`, sw.agentID, cve.CVEID).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	inventory("1.0")
	if got := record("1.0"); got != "1.0" {
		t.Fatalf("最初の版 = %q", got)
	}
	inventory("1.1")
	if got := record("1.1"); got != "1.1" {
		t.Errorf("更新後も版が %q のままです, want 1.1", got)
	}
	// 2 つの版が入っている端末で、周回の中で行き来しない。
	inventory("1.1", "1.2")
	if got := record("1.2"); got != "1.1" {
		t.Errorf("前の版がまだ入っているのに %q に変わりました", got)
	}
	// 対応済みの行は書き換えない。
	distroFixExec(t, s.pool, `UPDATE vulnerabilities SET status='patched' WHERE agent_id=$1::uuid`, sw.agentID)
	inventory("1.3")
	if got := record("1.3"); got != "1.1" {
		t.Errorf("対応済みの行の版が %q に変わりました", got)
	}
	if a, v := count(cve.CVEID); a != 1 || v != 1 {
		t.Errorf("アラート %d 件・行 %d, want 1・1（版の更新で作り直さない）", a, v)
	}
}

// 別の名前のパッケージで直った脆弱性を修正済みにする。直ったと言えないものは残す。
func TestApplyFixesFollowsTheKnownPackageAliases(t *testing.T) {
	pool := recipientsPool(t)
	ctx := context.Background()
	agentID := distroFixHost(t, pool)
	s := NewVulnerabilityScanner(pool, nil)
	const gnupgVersion = "2.2.27-3ubuntu2.5"
	for name, version := range map[string]string{
		"gnupg": gnupgVersion, "libksba8": "1.6.0-2ubuntu0.2", "clang": "1:14.0-55~exp2",
	} {
		distroFixExec(t, pool, `INSERT INTO endpoint_software (agent_id, tenant_id, name, version)
			SELECT id, tenant_id, $2, $3 FROM agents WHERE id=$1::uuid`, agentID, name, version)
	}

	var alerts, vulns int
	for i, c := range []struct {
		name, cve, pkg string
		status         [][4]string // package, codename, status, fixed_version
		want           string
	}{
		{"部品の libksba が直った（CVE-2022-3515 の形）", "CVE-2098-0101", "gnupg",
			[][4]string{{"libksba", "jammy", "released", "1.6.0-2ubuntu0.1"}}, "patched"},
		{"部品の修正版より古い", "CVE-2098-0102", "gnupg",
			[][4]string{{"libksba", "jammy", "released", "1.6.0-2ubuntu0.3"}}, "open"},
		{"別のリリースでだけ直った", "CVE-2098-0103", "gnupg",
			[][4]string{{"libksba", "focal", "released", "1.3.5-2ubuntu0.20.04.1"}}, "open"},
		{"部品は直ったが GnuPG の側が未修正", "CVE-2098-0104", "gnupg",
			[][4]string{{"libksba", "jammy", "released", "1.6.0-2ubuntu0.1"}, {"gnupg2", "jammy", "needed", ""}}, "open"},
		{"部品は直り、GnuPG の側は対象外", "CVE-2098-0105", "gnupg",
			[][4]string{{"libksba", "jammy", "released", "1.6.0-2ubuntu0.1"}, {"gnupg", "jammy", "DNE", ""}, {"gnupg2", "jammy", "not-affected", ""}}, "patched"},
		{"ソースの名前が gnupg2（CVE-2025-30258 の形）", "CVE-2098-0106", "gnupg",
			[][4]string{{"gnupg2", "jammy", "released", "2.2.27-3ubuntu2.3"}}, "patched"},
		{"一覧に無い対応は推測しない", "CVE-2098-0107", "clang",
			[][4]string{{"libksba", "jammy", "released", "1.6.0-2ubuntu0.1"}, {"llvm-toolchain-14", "jammy", "released", "1:14.0.0-1"}}, "open"},
	} {
		s.recordVulnerability(ctx, softwareRow{agentID: agentID, name: c.pkg, version: gnupgVersion},
			&cveEntry{CVEID: c.cve, CVSSScore: 6.5, Severity: "medium", Description: "test"},
			MatchUpstreamDistro, &alerts, &vulns, true)
		if vulns != i+1 {
			t.Fatalf("%s: 行を作れませんでした", c.name)
		}
		for _, f := range c.status {
			distroFixExec(t, pool, `INSERT INTO distro_fix_status (cve_id, package, codename, status, fixed_version)
				VALUES ($1, $2, $3, $4, $5)`, c.cve, f[0], f[1], f[2], f[3])
		}
		NewDistroFixSync(pool).applyFixes(ctx)
		var status, alert string
		if err := pool.QueryRow(ctx, `SELECT v.status, a.status FROM vulnerabilities v
			JOIN alerts a ON a.agent_id = v.agent_id AND a.title = $3
			WHERE v.agent_id=$1::uuid AND v.cve_id=$2`, agentID, c.cve, vulnAlertTitle(c.cve, c.pkg)).Scan(&status, &alert); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if status != c.want || (alert == "auto_resolved") != (c.want == "patched") {
			t.Errorf("%s: 行 %q・アラート %q, want %q", c.name, status, alert, c.want)
		}
	}
}
