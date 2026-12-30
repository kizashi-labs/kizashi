package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"testing"
	"time"
)

// testdata/nvd-cpe-*.json は、2026-12-22 に NVD の API が実際に返した応答から、
// 使う CVE と項目だけを残したもの（configurations は手を入れていない）。
// 版の範囲外の CVE を含む。

func judgeFixture(t *testing.T, file, product, version string) cpeJudgement {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(b) }))
	defer srv.Close()
	m := &CPEMatcher{client: srv.Client(), nvdURL: srv.URL}
	j, err := m.queryNVD(context.Background(), []softwareTarget{{Product: product, Version: version}}, "")
	if err != nil {
		t.Fatalf("%s %s: %v", product, version, err)
	}
	return j[0]
}

func TestNVDResponseIsJudgedByVersion(t *testing.T) {
	for _, c := range []struct {
		file, product, version string
		want, unverified       []string
	}{
		// 検証 EC2 で 54 件まとめて出た誤検知の形。4.12 より前だけが対象の
		// CVE-2004-1304 と、5.37 までの CVE-2019-18218 が 5.45 に付いていた。
		{"nvd-cpe-file.json", "file", "5.45", nil, nil},
		{"nvd-cpe-file.json", "file", "5.41", []string{"CVE-2022-48554"}, nil},
		{"nvd-cpe-file.json", "file", "5.37", []string{"CVE-2019-18218"}, nil},
		{"nvd-cpe-file.json", "file", "4.11", []string{"CVE-2004-1304", "CVE-2019-18218"}, nil},

		{"nvd-cpe-e2fsprogs.json", "e2fsprogs", "1.47.1", nil, nil},
		{"nvd-cpe-e2fsprogs.json", "e2fsprogs", "1.46.5", []string{"CVE-2022-1304"}, nil},
		{"nvd-cpe-e2fsprogs.json", "e2fsprogs", "1.39", []string{"CVE-2007-5497"}, nil},

		// 版の欄が `-` の CVE（2026-3497・2014-9278）は、どの版が対象かを NVD が
		// 言っていない。落とさず「確かめられない」に残る。
		{"nvd-cpe-openssh.json", "openssh", "9.6p1", nil, []string{"CVE-2014-9278", "CVE-2026-3497"}},
		{"nvd-cpe-openssh.json", "openssh", "9.3p1", []string{"CVE-2023-38408"}, []string{"CVE-2014-9278", "CVE-2026-3497"}},
		{"nvd-cpe-openssh.json", "openssh", "9.3p2", nil, []string{"CVE-2014-9278", "CVE-2026-3497"}},
		{"nvd-cpe-openssh.json", "openssh", "9.1p1", []string{"CVE-2023-25136", "CVE-2023-38408"}, []string{"CVE-2014-9278", "CVE-2026-3497"}},

		// 1.0.2 から 1.0.2zd より前が対象（CVE-2022-0778）。文字まで比べる。
		// CVE-2009-3767 は openldap の CVE で、openssl は `vulnerable: false` の
		// 動作条件（全版）。openssl の CVE として付けない。
		{"nvd-cpe-openssl.json", "openssl", "1.0.2k", []string{"CVE-2022-0778"}, nil},
		{"nvd-cpe-openssl.json", "openssl", "1.0.2zc", []string{"CVE-2022-0778"}, nil},
		{"nvd-cpe-openssl.json", "openssl", "1.0.2zd", nil, nil},
		{"nvd-cpe-openssl.json", "openssl", "3.0.4", []string{"CVE-2022-2274"}, nil},
		// 特定の基板の上でだけ該当する（CVE-2010-0928）。在庫からは分からない。
		{"nvd-cpe-openssl.json", "openssl", "0.9.8i", nil, []string{"CVE-2010-0928"}},
	} {
		j := judgeFixture(t, c.file, c.product, c.version)
		slices.Sort(j.CVEIDs)
		slices.Sort(j.Unverified)
		if !slices.Equal(j.CVEIDs, c.want) {
			t.Errorf("%s %s: 該当 %v, want %v", c.product, c.version, j.CVEIDs, c.want)
		}
		if !slices.Equal(j.Unverified, c.unverified) {
			t.Errorf("%s %s: 確かめられない %v, want %v", c.product, c.version, j.Unverified, c.unverified)
		}
		if !j.ProductSeen {
			t.Errorf("%s: 応答に製品があるのに ProductSeen が false", c.product)
		}
	}
}

// 製品名は完全一致。`file` の照会に別名の製品の CVE を付けない。
func TestJudgeRequiresTheExactProduct(t *testing.T) {
	j := judgeFixture(t, "nvd-cpe-file.json", "file-roller", "4.11")
	if len(j.CVEIDs) != 0 || j.ProductSeen {
		t.Errorf("別の製品の CVE が付いた: %+v", j)
	}
}

func cveWith(conf ...nvdConfiguration) []nvdCVEConfigurations {
	return []nvdCVEConfigurations{{ID: "CVE-1", Configurations: conf}}
}

func orNode(ms ...nvdCPEMatch) nvdNode { return nvdNode{Operator: "OR", CPEMatch: ms} }

func vuln(criteria string) nvdCPEMatch { return nvdCPEMatch{Vulnerable: true, Criteria: criteria} }
func on(criteria string) nvdCPEMatch   { return nvdCPEMatch{Criteria: criteria} }

func judge1(version string, conf ...nvdConfiguration) string {
	j := newCPEJudgement()
	j.add(cveWith(conf...), "my app", version)
	switch {
	case len(j.OSLimited["CVE-1"]) > 0:
		s := fmt.Sprint(j.OSLimited["CVE-1"])
		if len(j.Unverified) > 0 {
			s += "+?"
		}
		return s
	case len(j.CVEIDs) > 0:
		return "yes"
	case len(j.Unverified) > 0:
		return "?"
	}
	return "no"
}

const appAny = "cpe:2.3:a:acme:my_app:*:*:*:*:*:*:*:*"

func TestJudgeConfigurations(t *testing.T) {
	end := func(m nvdCPEMatch, v string) nvdCPEMatch { m.VersionEndExcluding = v; return m }
	and := func(ns ...nvdNode) nvdConfiguration { return nvdConfiguration{Operator: "AND", Nodes: ns} }
	one := func(ms ...nvdCPEMatch) nvdConfiguration { return nvdConfiguration{Nodes: []nvdNode{orNode(ms...)}} }
	win := on("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*")
	mac := on("cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*")
	negated := orNode(end(vuln(appAny), "3"))
	negated.Negate = true

	for _, c := range []struct {
		name string
		conf nvdConfiguration
		want string // 版 2.0 に対する答え
	}{
		{"範囲なしの * は全版", one(vuln(appAny)), "yes"},
		{"範囲内", one(end(vuln(appAny), "2.1")), "yes"},
		{"範囲外", one(end(vuln(appAny), "2.0")), "no"},
		{"直書きの版が一致", one(vuln("cpe:2.3:a:acme:my_app:2.0:*:*:*:*:*:*:*")), "yes"},
		{"直書きの版が違う", one(vuln("cpe:2.3:a:acme:my_app:2.0.1:*:*:*:*:*:*:*")), "no"},
		{"桁数が違うだけの同じ版", one(vuln("cpe:2.3:a:acme:my_app:2.0.0:*:*:*:*:*:*:*")), "yes"},
		{"版の記載が無い", one(vuln("cpe:2.3:a:acme:my_app:-:*:*:*:*:*:*:*")), "?"},
		{"release だけが対象", one(vuln("cpe:2.3:a:acme:my_app:2.0:-:*:*:*:*:*:*")), "yes"},
		{"beta だけが対象", one(vuln("cpe:2.3:a:acme:my_app:2.0:beta1:*:*:*:*:*:*")), "no"},
		{"p1 だけが対象で、在庫は 2.0 としか言っていない", one(vuln("cpe:2.3:a:acme:my_app:2.0:p1:*:*:*:*:*:*")), "?"},
		{"範囲と update（範囲外）", one(end(vuln("cpe:2.3:a:acme:my_app:*:p2:*:*:*:*:*:*"), "1.5")), "no"},
		{"範囲と update（範囲内）", one(end(vuln("cpe:2.3:a:acme:my_app:*:p2:*:*:*:*:*:*"), "2.5")), "?"},
		{"読めない update", one(vuln("cpe:2.3:a:acme:my_app:2.0:bogus:*:*:*:*:*:*")), "?"},
		{"別ベンダーの同名製品は同じ製品とみなす", one(vuln("cpe:2.3:a:other:my_app:2.0:*:*:*:*:*:*:*")), "yes"},
		{"Jenkins の同名プラグイン", one(vuln("cpe:2.3:a:jenkins:my_app:*:*:*:*:*:jenkins:*:*")), "?"},
		{"Android 版", one(vuln("cpe:2.3:a:acme:my_app:*:*:*:*:*:android:*:*")), "no"},
		{"Windows 版", one(vuln("cpe:2.3:a:acme:my_app:*:*:*:*:*:windows:*:*")), "[windows]"},
		{"版種の指定", one(vuln("cpe:2.3:a:acme:my_app:*:*:*:*:esr:*:*:*")), "?"},
		{"動作条件に書かれただけ", one(on(appAny)), "no"},
		{"Windows か macOS の上", and(orNode(vuln(appAny)), orNode(win, mac)), "[windows darwin]"},
		{"Windows の上だが版が範囲外", and(orNode(end(vuln(appAny), "1.5")), orNode(win)), "no"},
		{"特定の世代の Windows の上", and(orNode(vuln(appAny)), orNode(on("cpe:2.3:o:microsoft:windows_10:-:*:*:*:*:*:*:*"))), "?"},
		{"全 Linux、または特定の Windows の上", and(orNode(vuln(appAny)), orNode(
			on("cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"), on("cpe:2.3:o:microsoft:windows_10:-:*:*:*:*:*:*:*"))), "[linux]+?"},
		{"別の製品と一緒のとき", and(orNode(vuln(appAny)), orNode(on("cpe:2.3:a:acme:helper:*:*:*:*:*:*:*:*"))), "?"},
		// 成り立たない枝の証拠を、別の枝が成り立ったことで生かさない。
		{"（製品 AND Windows）OR 無関係な Linux", nvdConfiguration{Operator: "OR", Nodes: []nvdNode{
			{Operator: "AND", CPEMatch: []nvdCPEMatch{vuln(appAny), win}},
			orNode(vuln("cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"))}}, "[windows]"},
		{"（範囲外の製品 AND Windows）OR 無関係な Linux", nvdConfiguration{Operator: "OR", Nodes: []nvdNode{
			{Operator: "AND", CPEMatch: []nvdCPEMatch{end(vuln(appAny), "1.5"), win}},
			orNode(vuln("cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"))}}, "no"},
		{"読めない CPE 名", one(vuln("cpe:/a:acme")), "?"},
		{"否定（3 より前を除く）", nvdConfiguration{Nodes: []nvdNode{negated}}, "no"},
		{"構成まるごとの否定", nvdConfiguration{Negate: true, Nodes: []nvdNode{orNode(vuln(appAny))}}, "?"},
		{"知らない演算子", nvdConfiguration{Operator: "XOR", Nodes: []nvdNode{orNode(vuln(appAny)), orNode(win)}}, "?"},
	} {
		if got := judge1("2.0", c.conf); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	if got := judge1("4.0", nvdConfiguration{Nodes: []nvdNode{negated}}); got != "yes" {
		t.Errorf("否定（3 より前を除く）に 4.0: %s, want yes", got)
	}
	// OS が違って成り立たなかったことを、否定で「該当する」に変えない。
	negatedOnWindows := nvdConfiguration{Nodes: []nvdNode{
		{Operator: "AND", Negate: true, CPEMatch: []nvdCPEMatch{end(vuln(appAny), "3"), win}}}}
	for version, want := range map[string]string{"2.0": "no", "4.0": "yes"} {
		if got := judge1(version, negatedOnWindows); got != want {
			t.Errorf("否定（3 より前 AND Windows を除く）に %s: %s, want %s", version, got, want)
		}
	}
	// 同じ製品の条件が 2 つある否定も、ノードの演算子のまま裏返す。
	start := vuln(appAny)
	start.VersionStartIncluding = "1"
	negatedWindow := nvdConfiguration{Nodes: []nvdNode{
		{Operator: "AND", Negate: true, CPEMatch: []nvdCPEMatch{start, end(vuln(appAny), "3")}}}}
	for version, want := range map[string]string{"0.5": "yes", "2.0": "no", "4.0": "yes"} {
		if got := judge1(version, negatedWindow); got != want {
			t.Errorf("否定（1 以上 AND 3 より前を除く）に %s: %s, want %s", version, got, want)
		}
	}
	// どれか 1 つの構成で該当すれば該当する。
	if got := judge1("2.0", one(vuln("cpe:2.3:a:acme:my_app:1.0:*:*:*:*:*:*:*")), one(vuln(appAny))); got != "yes" {
		t.Errorf("構成が 2 つ: %s, want yes", got)
	}
	// NVD がまだ対象を書いていない CVE は、確かめられない。取り下げられた CVE は付けない。
	if got := judge1("2.0"); got != "?" {
		t.Errorf("configurations なし: %s, want ?", got)
	}
	rejected := newCPEJudgement()
	rejected.add([]nvdCVEConfigurations{{ID: "CVE-1", VulnStatus: "Rejected"}}, "my app", "2.0")
	if len(rejected.CVEIDs)+len(rejected.Unverified) != 0 {
		t.Errorf("取り下げられた CVE が付いた: %+v", rejected)
	}
}

// Acrobat の CVE は「Windows か macOS の上」の条件付きで、版種（classic・
// continuous）も指定されている。版種は在庫から分からないので付けない。
// 範囲外と言い切れる版には、確かめられないとも言わない。
func TestJudgeAcrobatEdition(t *testing.T) {
	if j := judgeFixture(t, "nvd-cpe-acrobat.json", "acrobat reader dc", "23.001.20093"); len(j.CVEIDs) != 0 || len(j.Unverified) != 1 {
		t.Errorf("範囲内: %+v, want 確かめられない 1 件", j)
	}
	if j := judgeFixture(t, "nvd-cpe-acrobat.json", "acrobat reader dc", "23.006.20320"); len(j.CVEIDs)+len(j.Unverified) != 0 {
		t.Errorf("範囲外: %+v, want 該当なし", j)
	}
}

func TestCompareCPEVersion(t *testing.T) {
	// 小さい順。隣どうしだけでなく、すべての組で順序が保たれること。
	ordered := []string{
		"0.9.8zg", "1.0.0", "1.0.1a", "1.0.2-beta1", "1.0.2-rc1", "1.0.2", "1.0.2a", "1.0.2k", "1.0.2z",
		"1.0.2za", "1.0.2zd", "1.0.10", "1.1", "2.9.13", "2.43.0", "9.0", "9.0p1", "9.0p2", "9.0p10", "9.1",
		"20.005.30524", "120.0.6099.224", "120.0.6099.1000", "20191218",
	}
	for i := range ordered {
		for k := range ordered {
			a, okA := parseCPEVersion(ordered[i])
			b, okB := parseCPEVersion(ordered[k])
			if !okA || !okB {
				t.Fatalf("読めない: %q %v / %q %v", ordered[i], okA, ordered[k], okB)
			}
			if got, want := compareCPEVersion(a, b), i-k; (got < 0) != (want < 0) || (got > 0) != (want > 0) {
				t.Errorf("%s と %s: %d, want 符号 %d", ordered[i], ordered[k], got, want)
			}
		}
	}
	for _, p := range [][2]string{{"2.43", "2.43.0"}, {"3.0.2.0", "3.0.2"}, {"v1.2", "1.2"}, {"4.8.09032", "4.8.9032"}, {"1.9.5patch1", "1.9.5p1"}} {
		a, _ := parseCPEVersion(p[0])
		b, _ := parseCPEVersion(p[1])
		if compareCPEVersion(a, b) != 0 {
			t.Errorf("%s と %s は同じ版", p[0], p[1])
		}
	}
	for _, s := range []string{"", "-", "r1234", "1.0_custom_build", "2.0-xyz"} {
		if _, ok := parseCPEVersion(s); ok {
			t.Errorf("%q を読めたことにした", s)
		}
	}
}

// 在庫の `9.0p1` と境界の `9.0`。「9.0 より前」なら外れ、「9.0 まで」は決められない。
func TestPatchLevelAtTheBoundary(t *testing.T) {
	conf := func(m nvdCPEMatch) nvdConfiguration {
		m.Vulnerable, m.Criteria = true, appAny
		return nvdConfiguration{Nodes: []nvdNode{orNode(m)}}
	}
	for _, c := range []struct {
		m    nvdCPEMatch
		want string
	}{
		{nvdCPEMatch{VersionEndExcluding: "9.0"}, "no"},
		{nvdCPEMatch{VersionEndIncluding: "9.0"}, "?"},
		{nvdCPEMatch{VersionStartIncluding: "9.0", VersionEndExcluding: "9.2"}, "yes"},
		{nvdCPEMatch{VersionStartExcluding: "9.0"}, "?"},
		{nvdCPEMatch{VersionEndIncluding: "9.0p1"}, "yes"},
		{nvdCPEMatch{VersionEndExcluding: "unknown"}, "?"},
		{nvdCPEMatch{VersionStartIncluding: "9.1", VersionEndExcluding: "unknown"}, "no"},
	} {
		if got := judge1("9.0p1", conf(c.m)); got != c.want {
			t.Errorf("%+v: %s, want %s", c.m, got, c.want)
		}
	}
}

// 在庫の版に付いた上流の文字を落とさない。落とすと 1.0.2k が 1.0.2 に化ける。
func TestNormalizeVersionKeepsUpstreamSuffix(t *testing.T) {
	for in, want := range map[string]string{
		"1.0.2k-21.el7":      "1.0.2k",
		"1.0.2zg-1":          "1.0.2zg",
		"1:9.0p1-1ubuntu8.7": "9.0p1",
		"1.9.9-1ubuntu2.4":   "1.9.9",
		"2.36.1build1":       "2.36.1",
		"1.2.11.dfsg-2":      "1.2.11",
	} {
		if got, _ := NormalizeVersion(in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}

func TestParseCPENameUnescapes(t *testing.T) {
	n, ok := parseCPEName(`cpe:2.3:a:gnu:g\+\+:1.0\:2:*:*:*:*:*:*:*`)
	if !ok || n.product != "g++" || n.version != "1.0:2" || n.targetHW != "*" {
		t.Errorf("%+v %v", n, ok)
	}
	if _, ok := parseCPEName("cpe:/a:gnu:bash"); ok {
		t.Error("CPE 2.2 の名前を読めたことにした")
	}
}

// ── ページ送り ───────────────────────────────────────────────────────────────

// pagedNVD は total 件を、NVD と同じ約束（startIndex・resultsPerPage）で返す。
// 奇数番目の CVE だけが版の範囲内。broken は、そのページで返す応答を差し替える。
func pagedNVD(t *testing.T, total int, broken map[int]http.HandlerFunc) (*httptest.Server, *[]int) {
	t.Helper()
	var starts []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
		size, _ := strconv.Atoi(r.URL.Query().Get("resultsPerPage"))
		starts = append(starts, start)
		if h := broken[start]; h != nil {
			h(w, r)
			return
		}
		writeNVDPage(w, total, start, min(start+size, total))
	}))
	t.Cleanup(srv.Close)
	return srv, &starts
}

func writeNVDPage(w http.ResponseWriter, total, from, to int) {
	items := []any{}
	for i := from; i < to; i++ {
		end := "1.0"
		if i%2 == 1 {
			end = "3.0"
		}
		items = append(items, map[string]any{"cve": map[string]any{
			"id": fmt.Sprintf("CVE-2026-%05d", i), "vulnStatus": "Analyzed",
			"configurations": []any{map[string]any{"nodes": []any{map[string]any{"operator": "OR", "negate": false,
				"cpeMatch": []any{map[string]any{"vulnerable": true, "criteria": appAny, "versionEndExcluding": end}}}}}},
		}})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"totalResults": total, "startIndex": from, "vulnerabilities": items})
}

func TestQueryNVDReadsEveryPage(t *testing.T) {
	srv, starts := pagedNVD(t, 450, nil)
	m := &CPEMatcher{client: srv.Client(), nvdURL: srv.URL}
	js, err := m.queryNVD(context.Background(), []softwareTarget{{Product: "my app", Version: "2.0"}, {Product: "my app", Version: "0.5"}}, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(js[1].CVEIDs) != 450 {
		t.Errorf("同じ製品の 2 つ目の版: %d 件, want 450", len(js[1].CVEIDs))
	}
	j := js[0]
	if len(j.CVEIDs) != 225 || j.CVEIDs[224] != "CVE-2026-00449" {
		t.Errorf("該当 %d 件, want 225（200 件目より後ろを取りこぼしていないか）", len(j.CVEIDs))
	}
	if !reflect.DeepEqual(*starts, []int{0, 200, 400}) || m.requests != 3 {
		t.Errorf("ページ: %v・リクエスト %d, want 0/200/400・3", *starts, m.requests)
	}
}

// ページの間でも照会の間隔を守る。間隔を 1 時間にして、2 ページ目を投げる前に
// 待っていることを見る（短い間隔を時計で測ると、遅い PC では守らなくても通る）。
func TestQueryNVDPacesBetweenPages(t *testing.T) {
	srv, starts := pagedNVD(t, 450, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	m := &CPEMatcher{client: srv.Client(), nvdURL: srv.URL, minGap: time.Hour}
	_, err := m.queryNVD(ctx, []softwareTarget{{Product: "my app", Version: "2.0"}}, "")
	if !errors.Is(err, context.DeadlineExceeded) || len(*starts) != 1 {
		t.Errorf("ページ %v・err=%v, want 1 ページ目のあとで待つ", *starts, err)
	}
}

// 途中のページで失敗したら、受け取った分があっても結果を返さない。
func TestQueryNVDFailsWhenAnyPageFails(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"429":        func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(429) },
		"503":        func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) },
		"壊れた JSON":   func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"totalResults":450,`)) },
		"空のページ":      func(w http.ResponseWriter, _ *http.Request) { writeNVDPage(w, 450, 0, 0) },
		"全件数が変わった":   func(w http.ResponseWriter, _ *http.Request) { writeNVDPage(w, 451, 200, 400) },
		"同じページをもう一度": func(w http.ResponseWriter, _ *http.Request) { writeNVDPage(w, 450, 0, 200) },
	} {
		srv, _ := pagedNVD(t, 450, map[int]http.HandlerFunc{200: h})
		m := &CPEMatcher{client: srv.Client(), nvdURL: srv.URL}
		if js, err := m.queryNVD(context.Background(), []softwareTarget{{Product: "my app", Version: "2.0"}, {Product: "my app", Version: "0.5"}}, ""); err == nil {
			t.Errorf("%s: 途中の失敗をエラーにしていない（%d 版の結果を返した）", name, len(js))
		}
	}
}
