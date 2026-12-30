package scheduler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/edr-platform/server/internal/store"
)

// CVE 台帳の取り込みを、取得から表に書くところまで実 DB で通す。
//
// 解釈（parseNVDDetail・isKnownRansomware）は cve_catalog_sync_test.go が見ている。
// ここが見るのは**表に何が残るか**: KEV の説明文が NVD の説明文を上書きしないこと、
// KEV から外れた CVE のフラグが落ちること、空の応答や 200 以外でフラグを消さない
// こと、NVD に無い CVE に足跡を残して引き直さないこと。どれも SQL の中で決まるので、
// HTTP をスタブして「呼んだ」だけ見る検査では捕まらない（2026-12-07 まで
// syncKEV・pendingCVEIDs・fetchNVD・upsertNVD・markSynced は CI で 1 行も
// 実行されていなかった。cve_catalog_sync.go は 31.2%）。

func cveCatalogPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := recipientsPool(t)
	var ok bool
	if err := pool.QueryRow(context.Background(),
		`SELECT to_regclass('public.cve_catalog') IS NOT NULL`).Scan(&ok); err != nil || !ok {
		t.Skipf("cve_catalog がありません（migration 477 前）: %v", err)
	}
	return pool
}

// testCVEID は他の試験・本物の CVE と重ならない ID を作る。
// CVE の年は 4 桁、番号は 4 桁以上なので、9999 年の 8 桁にする。
func testCVEID(t *testing.T) string {
	t.Helper()
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range b {
		n = n*256 + int(c)
	}
	return "CVE-9999-" + itoa8(n%100000000)
}

func itoa8(n int) string {
	s := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		s[i] = byte('0' + n%10)
		n /= 10
	}
	return string(s)
}

func cleanupCVEs(t *testing.T, pool *pgxpool.Pool, ids ...string) {
	t.Helper()
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM cve_catalog WHERE cve_id = ANY($1)`, ids)
	})
}

type catalogRow struct {
	Description string
	KEV         bool
	Ransomware  bool
	KEVName     string
	DueDateNull bool
	NVDSynced   bool
	CVSS        *float64
	Severity    string
	CWEs        []string
}

func readCatalogRow(t *testing.T, pool *pgxpool.Pool, id string) (catalogRow, bool) {
	t.Helper()
	var r catalogRow
	err := pool.QueryRow(context.Background(), `
		SELECT description, kev, kev_known_ransomware, kev_name, kev_due_date IS NULL,
		       nvd_synced_at IS NOT NULL, cvss_score::float8, severity, cwe_ids
		  FROM cve_catalog WHERE cve_id = $1`, id).
		Scan(&r.Description, &r.KEV, &r.Ransomware, &r.KEVName, &r.DueDateNull,
			&r.NVDSynced, &r.CVSS, &r.Severity, &r.CWEs)
	if err != nil {
		if strings.Contains(err.Error(), "no rows") {
			return r, false
		}
		t.Fatalf("%s を読めません: %v", id, err)
	}
	return r, true
}

// kevServer は KEV のカタログを返す。body を差し替えて同じ URL で何度も引ける。
func kevServer(t *testing.T, status *atomic.Int32, body *atomic.Value) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if s := int(status.Load()); s != http.StatusOK {
			w.WriteHeader(s)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func kevBody(entries ...string) string {
	return `{"catalogVersion":"2026.12.07","count":` + strconv.Itoa(len(entries)) +
		`,"vulnerabilities":[` + strings.Join(entries, ",") + `]}`
}

func kevEntry(id, name, ransomware, dateAdded, dueDate string) string {
	return `{"cveID":"` + id + `","vendorProject":"Acme","product":"Widget","vulnerabilityName":"` + name +
		`","dateAdded":"` + dateAdded + `","shortDescription":"KEV の短い説明 ` + id +
		`","requiredAction":"Apply updates","dueDate":"` + dueDate +
		`","knownRansomwareCampaignUse":"` + ransomware + `"}`
}

func TestCVECatalogKEVSyncWritesKeepsAndClears(t *testing.T) {
	pool := cveCatalogPool(t)
	ctx := context.Background()
	withNVD, plain, dropped := testCVEID(t), testCVEID(t), testCVEID(t)
	cleanupCVEs(t, pool, withNVD, plain, dropped)

	s := NewCVECatalogSync(pool)
	// NVD から詳しい説明が先に入っている CVE。
	if err := s.upsertNVD(ctx, &cveMeta{CVEID: withNVD, Description: "NVD の詳しい説明"}); err != nil {
		t.Fatalf("NVD の行を置けません: %v", err)
	}
	// 前回は KEV に載っていたが、今回のカタログからは外れた CVE。
	if _, err := pool.Exec(ctx, `INSERT INTO cve_catalog (cve_id, kev, kev_known_ransomware) VALUES ($1, TRUE, TRUE)`, dropped); err != nil {
		t.Fatalf("外れる行を置けません: %v", err)
	}

	var status atomic.Int32
	status.Store(http.StatusOK)
	var body atomic.Value
	body.Store(kevBody(
		kevEntry(withNVD, "Widget RCE", "Known", "2024-01-02", ""),
		kevEntry(plain, "Widget LPE", "Unknown", "2024-03-04", "2024-03-25"),
	))
	s.kevURL = kevServer(t, &status, &body).URL

	s.syncKEV(ctx)

	r, ok := readCatalogRow(t, pool, withNVD)
	if !ok || !r.KEV || !r.Ransomware || r.KEVName != "Widget RCE" {
		t.Errorf("KEV に載った CVE の行: %+v（ok=%v）", r, ok)
	}
	if r.Description != "NVD の詳しい説明" {
		t.Errorf("NVD の説明文が KEV の短文で上書きされた: %q", r.Description)
	}
	if !r.DueDateNull {
		t.Error("期限が空の行に日付が入った（空文字は NULL にする）")
	}
	r, ok = readCatalogRow(t, pool, plain)
	if !ok || !r.KEV || r.Ransomware {
		t.Errorf(`"Unknown" の CVE をランサムウェアで使われたと書いた、または行が無い: %+v（ok=%v）`, r, ok)
	}
	if r.Description != "KEV の短い説明 "+plain {
		t.Errorf("説明文が空の行を KEV の短文で埋めていない: %q", r.Description)
	}
	r, _ = readCatalogRow(t, pool, dropped)
	if r.KEV || r.Ransomware {
		t.Errorf("KEV から外れた CVE のフラグが残った: %+v", r)
	}

	// 空のカタログと 200 以外は、既存のフラグを消さない。
	body.Store(kevBody())
	s.syncKEV(ctx)
	status.Store(http.StatusServiceUnavailable)
	s.syncKEV(ctx)
	for _, id := range []string{withNVD, plain} {
		if r, _ := readCatalogRow(t, pool, id); !r.KEV {
			t.Errorf("空の応答か 503 のあとで %s のフラグが落ちた", id)
		}
	}
}

func TestCVECatalogNVDPendingFetchAndFootprint(t *testing.T) {
	pool := cveCatalogPool(t)
	ctx := context.Background()
	found, gone, already := testCVEID(t), testCVEID(t), testCVEID(t)
	cleanupCVEs(t, pool, found, gone, already)

	// CPE 照合で見つかった CVE（vulnerabilities にはまだ無い）を pending に入れる。
	var hasCPE bool
	_ = pool.QueryRow(ctx, `SELECT to_regclass('public.cpe_matches') IS NOT NULL`).Scan(&hasCPE)
	if !hasCPE {
		t.Skip("cpe_matches がありません")
	}
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	product := "p21-test-" + hex.EncodeToString(suffix)
	if _, err := pool.Exec(ctx, `INSERT INTO cpe_matches (product, version, cve_ids, judged_by) VALUES ($1, '1.0', $2, $3)`,
		product, []string{found, gone, already}, store.CPEJudgeVersion); err != nil {
		t.Fatalf("cpe_matches を置けません: %v", err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM cpe_matches WHERE product = $1`, product) })

	s := NewCVECatalogSync(pool)
	if err := s.markSynced(ctx, already); err != nil {
		t.Fatalf("引いた済みの足跡を置けません: %v", err)
	}

	pending, total, err := s.pendingCVEIDs(ctx, 0)
	if err != nil {
		t.Fatalf("pendingCVEIDs: %v", err)
	}
	if !has(pending, found) || !has(pending, gone) {
		t.Errorf("CPE 照合で見つかった CVE が未取得に入らない（台帳待ちと記録待ちが互いを待つ）: %v", pending)
	}
	if has(pending, already) {
		t.Errorf("NVD を引いた済みの CVE がまた未取得に入った: %s", already)
	}
	if total != len(pending) {
		t.Errorf("上限なしで total=%d と件数 %d が違う", total, len(pending))
	}
	if one, total1, err := s.pendingCVEIDs(ctx, 1); err != nil || len(one) != 1 || total1 != total {
		t.Errorf("上限 1: %v 件 total=%d err=%v（total は切る前の %d のはず）", len(one), total1, err, total)
	}

	var gotKey atomic.Value
	gotKey.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey.Store(r.Header.Get("apiKey"))
		switch r.URL.Query().Get("cveId") {
		case found:
			_, _ = w.Write([]byte(`{"vulnerabilities":[{"cve":{"id":"` + found + `",
			  "published":"2024-02-09T09:15:11.163","lastModified":"2024-03-01T12:00:00.000",
			  "descriptions":[{"lang":"en","value":"Out-of-bounds write"}],
			  "weaknesses":[{"description":[{"lang":"en","value":"CWE-787"}]}],
			  "references":[{"url":"https://example.test/a"}],
			  "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL",
			    "vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			    "attackVector":"NETWORK","attackComplexity":"LOW"}}]}}}]}`))
		case gone:
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(srv.Close)
	s.nvdURL = srv.URL

	meta, err := s.fetchNVD(ctx, found, "test-nvd-key")
	if err != nil || meta == nil {
		t.Fatalf("fetchNVD(%s) = %v, %v", found, meta, err)
	}
	if gotKey.Load().(string) != "test-nvd-key" {
		t.Errorf("API キーがヘッダで送られていない: %q", gotKey.Load())
	}
	if err := s.upsertNVD(ctx, meta); err != nil {
		t.Fatalf("upsertNVD: %v", err)
	}
	r, ok := readCatalogRow(t, pool, found)
	if !ok || !r.NVDSynced || r.CVSS == nil || *r.CVSS != 9.8 || r.Severity != "critical" ||
		len(r.CWEs) != 1 || r.CWEs[0] != "CWE-787" || r.Description != "Out-of-bounds write" {
		t.Errorf("NVD の行: %+v（ok=%v）", r, ok)
	}

	// NVD に無い CVE は nil, nil。足跡を残すと次の周回で引き直さない。
	meta, err = s.fetchNVD(ctx, gone, "")
	if err != nil || meta != nil {
		t.Fatalf("404 は (nil, nil) のはず: %v, %v", meta, err)
	}
	if err := s.markSynced(ctx, gone); err != nil {
		t.Fatalf("markSynced: %v", err)
	}
	if _, err := s.fetchNVD(ctx, testCVEID(t), ""); err == nil {
		t.Error("503 がエラーにならない")
	}

	pending, _, err = s.pendingCVEIDs(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if has(pending, found) || has(pending, gone) {
		t.Errorf("引いた CVE・NVD に無い CVE がまだ未取得に残る: %v", pending)
	}
}

// 送信を切る設定（KEV_SYNC_ENABLED / NVD_LOOKUP_ENABLED=false）は、外へ 1 本も
// 出さないこと。閉域で運用する顧客が頼る唯一のスイッチ。
func TestCVECatalogSyncHonoursOutboundSwitches(t *testing.T) {
	pool := cveCatalogPool(t)
	var kevHits, nvdHits atomic.Int32
	kev := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		kevHits.Add(1)
		_, _ = w.Write([]byte(kevBody()))
	}))
	t.Cleanup(kev.Close)
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		nvdHits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(nvd.Close)

	s := NewCVECatalogSync(pool)
	s.kevURL, s.nvdURL = kev.URL, nvd.URL
	s.client.Timeout = 5 * time.Second

	t.Setenv("KEV_SYNC_ENABLED", "false")
	t.Setenv("NVD_LOOKUP_ENABLED", "false")
	s.sync(context.Background())
	if kevHits.Load() != 0 || nvdHits.Load() != 0 {
		t.Fatalf("送信を切ったのに外へ出た: KEV=%d NVD=%d", kevHits.Load(), nvdHits.Load())
	}

	t.Setenv("KEV_SYNC_ENABLED", "true")
	s.sync(context.Background())
	if kevHits.Load() != 1 || nvdHits.Load() != 0 {
		t.Errorf("KEV だけ有効: KEV=%d NVD=%d（want 1, 0）", kevHits.Load(), nvdHits.Load())
	}
}
