package scheduler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/edr-platform/server/internal/store"
)

// 古い世代の照合結果を使わず、期限を待たずに引き直すことと、すでに付いた行を
// 消さずに数えることを実 DB で通す。

func TestOldCPEJudgementsAreRecheckedNotUsed(t *testing.T) {
	s, sw, count := vulnFixture(t)
	pool, ctx := s.pool, context.Background()
	const wrong, right, winOnly, unsure = "CVE-2097-0001", "CVE-2097-0002", "CVE-2097-0003", "CVE-2097-0004"
	const product = "cperecheck"
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM cpe_matches WHERE product LIKE $1`, product+"%")
		_, _ = pool.Exec(bg, `DELETE FROM endpoint_software WHERE agent_id = $1::uuid`, sw.agentID)
		_, _ = pool.Exec(bg, `DELETE FROM cve_catalog WHERE cve_id LIKE 'CVE-2097-%'`)
	})
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{product, product + "-a"} {
		exec(`INSERT INTO endpoint_software (tenant_id, agent_id, name, version)
		      SELECT tenant_id, id, $2, '5.45' FROM agents WHERE id = $1::uuid`, sw.agentID, name)
	}
	for _, id := range []string{wrong, right, winOnly, unsure} {
		exec(`INSERT INTO cve_catalog (cve_id, description, cvss_score, severity) VALUES ($1, 't', 7.5, 'high')`, id)
	}
	// 古いコードが書いた行（世代 0・いま引いたばかり）と、それが付けた脆弱性・アラート。
	exec(`INSERT INTO cpe_matches (product, version, cve_ids) VALUES ($1, '5.45', $2)`, product, []string{wrong, right})
	sw.name, sw.version = product, "5.45"
	var a, v int
	s.recordVulnerability(ctx, sw, &cveEntry{CVEID: wrong, Severity: "high"}, MatchExact, &a, &v, true)

	if _, _, ok := s.lookupCPEMatch(ctx, product, "5.45"); ok {
		t.Error("古い世代の照合結果を使っている。誤った CVE でアラートを作り続ける")
	}

	m := NewCPEMatcher(pool)
	targets, _, err := m.pendingTargets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	at := func(name string) int {
		return slices.IndexFunc(targets, func(x softwareTarget) bool { return x.Product == name })
	}
	if at(product) < 0 || at(product+"-a") < 0 || !targets[at(product)].Recheck || targets[at(product+"-a")].Recheck {
		t.Fatalf("引き直しの対象: %+v", targets)
	}
	if at(product) > at(product+"-a") || targets[0].Recheck == false {
		t.Error("CVE の付いていた製品が先になっていない")
	}
	if d, err := s.countDeniedCPERows(ctx); err != nil || d.Pending < 1 || d.DeniedByPackage[product] != 0 {
		t.Errorf("引き直す前: %+v, %v（want 判定待ち）", d, err)
	}

	// 台帳の取り込みも、引き直し待ちの行の CVE を引かない（1 周 40 件の枠を食う）。
	c := &CVECatalogSync{pool: pool}
	exec(`UPDATE cpe_matches SET cve_ids = cve_ids || '{CVE-2097-9999}' WHERE product = $1`, product)
	if ids, _, err := c.pendingCVEIDs(ctx, 0); err != nil || slices.Contains(ids, "CVE-2097-9999") {
		t.Errorf("引き直し待ちの行の CVE を台帳に引こうとしている（err=%v）", err)
	}

	// 引き直した結果。wrong は否定され、winOnly は Windows でだけ該当する。
	j := cpeJudgement{CVEIDs: []string{right, winOnly}, Unverified: []string{unsure},
		OSLimited: map[string][]string{winOnly: {osWindows}}, ProductSeen: true}
	if err := m.saveMatch(ctx, softwareTarget{Product: product, Version: "5.45", Confidence: MatchExact}, j); err != nil {
		t.Fatal(err)
	}
	if fresh, err := m.knownFresh(ctx); err != nil || !fresh[product+"\x00"+"5.45"] {
		t.Errorf("引き直した行が、また照会の対象になっている（err=%v）", err)
	}
	got, _, ok := s.lookupCPEMatch(ctx, product, "5.45")
	if !ok || !got.appliesTo(right, osLinux) || got.appliesTo(winOnly, osLinux) || !got.appliesTo(winOnly, osWindows) ||
		got.appliesTo(winOnly, "unknown") || !slices.Equal(got.Unverified, []string{unsure}) {
		t.Errorf("読み戻した結果: %+v ok=%v", got, ok)
	}
	var known *bool
	if err := pool.QueryRow(ctx, `SELECT product_known FROM cpe_matches WHERE product = $1`, product).Scan(&known); err != nil || known == nil || !*known {
		t.Errorf("product_known = %v, %v（応答に製品があれば辞書を引かずに TRUE）", known, err)
	}

	// 端末は linux。right だけが付き、winOnly と unsure は付かない。wrong は消えない。
	s.scan(ctx)
	for id, want := range map[string]int{wrong: 1, right: 1, winOnly: 0, unsure: 0} {
		if a, v := count(id); a != want || v != want {
			t.Errorf("%s: アラート %d・行 %d, want %d", id, a, v, want)
		}
	}
	d, err := s.countDeniedCPERows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if d.DeniedByPackage[product] != 1 || d.Denied < 1 || d.OpenAlerts < 1 || d.Confirmed < 1 {
		t.Errorf("否定された行の集計: %+v, want %s=1・アラート 1 以上", d, product)
	}

	// 照会待ちが無くなったら、在庫に無い版の古い行は片付ける。いまの世代は残す。
	exec(`INSERT INTO cpe_matches (product, version, cve_ids) VALUES ($1, '1.0', '{CVE-2097-0001}')`, product+"-gone")
	m.dropOldJudgements(ctx)
	var left int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM cpe_matches WHERE product LIKE $1 AND judged_by = $2`,
		product+"%", store.CPEJudgeVersion).Scan(&left); err != nil || left != 1 {
		t.Errorf("いまの世代の行が %d 件, want 1（%v）", left, err)
	}
}

// 途中のページで失敗した製品は、行を作らない（前の結果があれば、そのまま残す）。
func TestSyncDoesNotSaveAPartialResult(t *testing.T) {
	_, sw, _ := vulnFixture(t)
	pool, ctx := recipientsPool(t), context.Background()
	const product = "cpepartial"
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = pool.Exec(bg, `DELETE FROM cpe_matches WHERE product = $1`, product)
		_, _ = pool.Exec(bg, `DELETE FROM endpoint_software WHERE agent_id = $1::uuid`, sw.agentID)
	})
	if _, err := pool.Exec(ctx, `INSERT INTO endpoint_software (tenant_id, agent_id, name, version)
	      SELECT tenant_id, id, $2, '2.0' FROM agents WHERE id = $1::uuid`, sw.agentID, product); err != nil {
		t.Fatal(err)
	}
	var other int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM endpoint_software WHERE name <> $1`, product).Scan(&other); err != nil || other > 0 {
		t.Skipf("在庫が他に %d 件あり、sync を通すと間隔待ちが長くなる（%v）", other, err)
	}
	srv, starts := pagedNVD(t, 450, map[int]http.HandlerFunc{400: func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }})
	dict := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	defer dict.Close()
	t.Setenv("NVD_LOOKUP_ENABLED", "true")
	t.Setenv("NVD_API_KEY", "test-key")
	m := &CPEMatcher{pool: pool, client: srv.Client(), nvdURL: srv.URL, dictURL: dict.URL}
	m.sync(ctx)
	if len(*starts) != 3 {
		t.Fatalf("ページ: %v, want 3 回（失敗するページまで届いていない）", *starts)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM cpe_matches WHERE product = $1`, product).Scan(&n); err != nil || n != 0 {
		t.Errorf("途中で失敗した照会の結果を %d 行保存した（%v）", n, err)
	}
}
