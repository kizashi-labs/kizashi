package scheduler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const rhel101 = "Red Hat Enterprise Linux 10.1 (Coughlan)"

// 2026-12-30 に取った実応答から、読む項目だけを抜いたもの。
const (
	redHatCurl10536 = `{"affected_release":[
	 {"product_name":"Red Hat Enterprise Linux 10","cpe":"cpe:/o:redhat:enterprise_linux:10.2","package":"curl-0:8.12.1-4.el10_2.7"},
	 {"product_name":"Red Hat Enterprise Linux 10","cpe":"cpe:/o:redhat:enterprise_linux:10.3","package":"curl-0:8.12.1-9.el10_3"},
	 {"product_name":"Red Hat Enterprise Linux 10.0 Extended Update Support","cpe":"cpe:/o:redhat:enterprise_linux_eus:10.0","package":"curl-0:8.12.1-1.el10_0.11"},
	 {"product_name":"Red Hat JBoss Core Services 2.4.62.SP5","cpe":"cpe:/a:redhat:jboss_core_services:1.0","package":"libcurl-1.dll"}],
	 "package_state":[
	 {"product_name":"Red Hat Enterprise Linux 10","fix_state":"Affected","package_name":"snphost"},
	 {"product_name":"Red Hat Enterprise Linux 9","fix_state":"Not affected","package_name":"curl"}]}`
	redHatPam6020 = `{"affected_release":[
	 {"product_name":"Red Hat Enterprise Linux 10","cpe":"cpe:/o:redhat:enterprise_linux:10.1","package":"pam-0:1.6.1-8.el10"},
	 {"product_name":"Red Hat Enterprise Linux 9","cpe":"cpe:/o:redhat:enterprise_linux:9","package":"pam-0:1.5.1-26.el9_6"},
	 {"product_name":"Red Hat Enterprise Linux 9","cpe":"cpe:/o:redhat:enterprise_linux:9","package":"pam-0:1.5.1-25.el9_6"}]}`
)

func redHatStatuses(t *testing.T, raw, pkg string) (out []distroStatus) {
	t.Helper()
	all, err := decodeRedHatStatuses(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range all {
		if s.Package == pkg {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		t.Fatalf("%s の状況が 1 件も読めていません", pkg)
	}
	return out
}

func TestParseRedHatStatuses(t *testing.T) {
	got := map[string]distroStatus{}
	for _, s := range append(redHatStatuses(t, redHatCurl10536, "curl"), redHatStatuses(t, redHatPam6020, "pam")...) {
		got[s.Package+" "+s.Codename] = s
	}
	want := map[string]string{
		"curl rhel10.2": "8.12.1-4.el10_2.7",
		"curl rhel10.3": "8.12.1-9.el10_3",
		"curl rhel9":    "",
		"pam rhel10.1":  "1.6.1-8.el10",   // 版の末尾に小さな版が無いので cpe から
		"pam rhel9.6":   "1.5.1-26.el9_6", // cpe に小さな版が無いので版の末尾から。2 つあれば新しい方
	}
	for k, fixed := range want {
		if s, ok := got[k]; !ok || s.FixedVersion != fixed {
			t.Errorf("%s: %+v (在る=%v), 修正版 %q のはず", k, s, ok, fixed)
		}
	}
	if len(got) != len(want) {
		t.Errorf("読んだ状況 %v。延長サポートや別製品を混ぜていませんか", got)
	}
}

// **直っていない端末を「修正済み」と言わないこと。**
func TestRedHatFixed(t *testing.T) {
	curl := redHatStatuses(t, redHatCurl10536, "curl")
	rel := func(codename, fixed string) distroStatus {
		return distroStatus{Codename: codename, Status: "released", FixedVersion: fixed}
	}
	for _, c := range []struct {
		name, os  string
		installed []string
		statuses  []distroStatus
		want      bool
	}{
		// 検証端末の実データ
		{"sudo: 修正版より新しい", rhel101, []string{"1.9.15-9.p5.el10"},
			[]distroStatus{rel("rhel10.0", "1.9.15-8.p5.el10_0.2")}, true},
		{"openssl: 修正版にだけ epoch がある", rhel101, []string{"3.5.1-7.el10_1"},
			[]distroStatus{rel("rhel10.1", "1:3.5.1-4.el10_1")}, true},
		{"curl: 10.2 で直ったが端末は 10.1", rhel101, []string{"8.12.1-2.el10_1.2"}, curl, false},

		{"curl: 10.2 に上げた", "Red Hat Enterprise Linux 10.2 (Coughlan)", []string{"8.12.1-4.el10_2.7"}, curl, true},
		{"前の小さな版の修正版より新しいだけ", rhel101, []string{"1.0-2.el10_1"},
			[]distroStatus{rel("rhel10.0", "1.0-1.el10_0.5"), rel("rhel10.1", "1.0-2.el10_1.1")}, false},
		{"別の大きな版の修正版", rhel101, []string{"9.0-1.el10"}, []distroStatus{rel("rhel9.6", "1.0-1.el9_6")}, false},
		{"rhel10 と rhel1 を取り違えない", "Red Hat Enterprise Linux 1.0", []string{"9.0"},
			[]distroStatus{rel("rhel10.0", "1.0")}, false},
		{"修正版はあるが Red Hat は未修正としている", rhel101, []string{"2.0-1.el10"},
			[]distroStatus{rel("rhel10.0", "1.0-1.el10_0"), {Codename: "rhel10", Status: "Affected"}}, false},
		{"小さな版の分からない修正版も満たすことを求める", rhel101, []string{"1.5-1.el10"},
			[]distroStatus{rel("rhel10.0", "1.0-1.el10_0"), rel("rhel10", "2.0-1.el10")}, false},
		{"影響なしだけでは修正済みと言わない", rhel101, []string{"1.0"},
			[]distroStatus{{Codename: "rhel10", Status: "Not affected"}}, false},
		{"版違いが同時に入っていて片方が古い", rhel101, []string{"2.0-1.el10", "0.9-1.el10"},
			[]distroStatus{rel("rhel10.0", "1.0-1.el10_0")}, false},
		{"在庫に無い", rhel101, nil, []distroStatus{rel("rhel10.0", "1.0-1.el10_0")}, false},
		{"入っている版が空", rhel101, []string{""}, []distroStatus{rel("rhel10.0", "1.0-1.el10_0")}, false},
		{"修正版が空", rhel101, []string{"1.0"}, []distroStatus{rel("rhel10.0", "")}, false},
		{"RHEL ではない", "Rocky Linux 10.1", []string{"2.0"}, []distroStatus{rel("rhel10.0", "1.0")}, false},
	} {
		if version, got := redHatFixed(c.os, c.installed, c.statuses); got != c.want {
			t.Errorf("%s: 修正済み=%v (%s), want %v", c.name, got, version, c.want)
		}
	}
}

// 照会から判定まで。RHEL の CVE は Red Hat に、Ubuntu の CVE は Ubuntu にだけ訊く。
func TestSyncAsksEachVendorAboutItsOwnHosts(t *testing.T) {
	pool := recipientsPool(t)
	ctx := context.Background()
	ubuntu, rhel := distroFixHost(t, pool), distroFixHost(t, pool)
	distroFixExec(t, pool, `UPDATE agents SET os_version=$2 WHERE id=$1::uuid`, rhel, rhel101)

	const (
		fixedCVE    = "CVE-2098-0301" // 10.0 で直り、端末の方が新しい
		affectedCVE = "CVE-2098-0302" // 初めは未修正。後で直る
		kernelCVE   = "CVE-2098-0303"
		ubuntuCVE   = "CVE-2098-0304"
	)
	scanner := NewVulnerabilityScanner(pool, nil)
	var alerts, vulns int
	add := func(agentID, pkg, version, cve string) {
		t.Helper()
		distroFixExec(t, pool, `INSERT INTO endpoint_software (agent_id, tenant_id, name, version)
			SELECT id, tenant_id, $2, $3 FROM agents WHERE id=$1::uuid ON CONFLICT DO NOTHING`, agentID, pkg, version)
		scanner.recordVulnerability(ctx, softwareRow{agentID: agentID, name: pkg, version: version},
			&cveEntry{CVEID: cve, CVSSScore: 9.3, Severity: "critical", Description: "test"},
			MatchUpstreamDistro, &alerts, &vulns, true)
	}
	add(rhel, "sudo", "1.9.15-9.p5.el10", fixedCVE)
	add(rhel, "sudo", "1.9.15-9.p5.el10", affectedCVE)
	add(rhel, "kernel", "6.12.0-124.el10_1", kernelCVE)
	add(ubuntu, "dbus", "1.12.20-2ubuntu4", ubuntuCVE)
	if vulns != 4 {
		t.Fatalf("前提の行が %d 件, want 4", vulns)
	}

	released := func(pkg string) string {
		return `{"affected_release":[{"product_name":"Red Hat Enterprise Linux 10","cpe":"cpe:/o:redhat:enterprise_linux:10.0","package":"` + pkg + `"}]}`
	}
	answers := map[string]string{
		fixedCVE:    released("sudo-0:1.9.15-8.p5.el10_0.2"),
		affectedCVE: `{"package_state":[{"product_name":"Red Hat Enterprise Linux 10","fix_state":"Affected","package_name":"sudo"}]}`,
		kernelCVE:   released("kernel-0:6.12.0-55.el10_0"),
	}
	asked := map[string]map[string]int{"ubuntu": {}, "redhat": {}}
	serve := func(vendor string) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cve := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), ".json")
			asked[vendor][cve]++
			body, ok := answers[cve]
			if !ok || vendor == "ubuntu" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	d := NewDistroFixSync(pool)
	d.baseURL, d.redHat = serve("ubuntu"), serve("redhat")

	status := func(cve string) (vuln, alert string) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT v.status, a.status FROM vulnerabilities v
			JOIN alerts a ON a.agent_id=v.agent_id AND a.title LIKE '%'||v.cve_id||' (%' WHERE v.cve_id=$1`, cve).Scan(&vuln, &alert); err != nil {
			t.Fatal(err)
		}
		return vuln, alert
	}
	expect := func(when, cve, wantVuln, wantAlert string) {
		t.Helper()
		if vuln, alert := status(cve); vuln != wantVuln || alert != wantAlert {
			t.Errorf("%s %s: 行 %s / アラート %s, want %s / %s", when, cve, vuln, alert, wantVuln, wantAlert)
		}
	}

	d.syncDistroFixes(ctx)
	expect("1 回目", fixedCVE, "patched", "auto_resolved")
	expect("1 回目", affectedCVE, "open", "open")
	expect("1 回目", kernelCVE, "open", "open") // 新しい版が入っていても、動いているとは限らない
	for _, cve := range []string{fixedCVE, affectedCVE, kernelCVE} {
		if asked["redhat"][cve] != 1 || asked["ubuntu"][cve] != 0 {
			t.Errorf("%s を Red Hat に %d 回・Ubuntu に %d 回訊きました, want 1・0", cve, asked["redhat"][cve], asked["ubuntu"][cve])
		}
	}
	if asked["ubuntu"][ubuntuCVE] != 1 || asked["redhat"][ubuntuCVE] != 0 {
		t.Errorf("Ubuntu の端末の CVE の訊き先が違います: %v", asked)
	}

	// 引いたばかりのものは訊き直さない。
	d.syncDistroFixes(ctx)
	if asked["redhat"][affectedCVE] != 1 || asked["ubuntu"][ubuntuCVE] != 1 {
		t.Errorf("引いたばかりの CVE を訊き直しています: %v", asked)
	}

	// 直ると Red Hat は「未修正」の項目を消す。古い記録が残っていてはいけない。
	answers[affectedCVE] = released("sudo-0:1.9.15-8.p5.el10_0.3")
	distroFixExec(t, pool, `UPDATE distro_fix_status SET synced_at = NOW() - INTERVAL '8 days' WHERE cve_id=$1`, affectedCVE)
	d.syncDistroFixes(ctx)
	expect("直った後", affectedCVE, "patched", "auto_resolved")
}
