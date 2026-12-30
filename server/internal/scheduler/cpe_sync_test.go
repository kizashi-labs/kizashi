package scheduler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// 照会が実際にどんな URL を組むか。**ここを外すと NVD は 0 件を返し、
// 「脆弱性なし」と「照会が壊れている」が同じ顔になる。**
func TestQueryNVDSendsProductOnlyCPE(t *testing.T) {
	var gotQuery url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"totalResults":2,"vulnerabilities":[
			{"cve":{"id":"CVE-2022-40303","configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
				{"vulnerable":true,"criteria":"cpe:2.3:a:xmlsoft:libxml2:*:*:*:*:*:*:*:*","versionEndExcluding":"2.10.3"}]}]}]}},
			{"cve":{"id":"CVE-2023-28484","configurations":[{"nodes":[{"operator":"OR","negate":false,"cpeMatch":[
				{"vulnerable":true,"criteria":"cpe:2.3:a:xmlsoft:libxml2:*:*:*:*:*:*:*:*","versionEndExcluding":"2.10.4"}]}]}]}}
		]}`))
	}))
	defer srv.Close()

	m := &CPEMatcher{client: srv.Client(), nvdURL: srv.URL}
	got, err := m.queryNVD(context.Background(),
		[]softwareTarget{{Product: "libxml2", Version: "2.9.13", Confidence: MatchUpstreamDistro}}, "")
	if err != nil {
		t.Fatalf("照会に失敗: %v", err)
	}

	// **バージョンを URL に入れないこと。** 入れると NVD は、範囲だけで
	// 書かれた CVE（下の 2 件はどちらもそう）を落として返す。版は手元で見る。
	want := "cpe:2.3:a:*:libxml2"
	if got := gotQuery.Get("virtualMatchString"); got != want {
		t.Errorf("virtualMatchString = %q, want %q", got, want)
	}

	ids := got[0].CVEIDs
	if len(ids) != 2 || ids[0] != "CVE-2022-40303" || ids[1] != "CVE-2023-28484" {
		t.Errorf("CVE ID: %v", ids)
	}
}

// API キーはヘッダで送る。クエリに載せると**URL に鍵が残る**
// （ログ・プロキシ・履歴に出る）。
func TestQueryNVDSendsAPIKeyInHeaderNotURL(t *testing.T) {
	var gotHeader, gotRawQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("apiKey")
		gotRawQuery = r.URL.RawQuery
		_, _ = w.Write([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
	}))
	defer srv.Close()

	m := &CPEMatcher{client: srv.Client(), nvdURL: srv.URL}
	if _, err := m.queryNVD(context.Background(),
		[]softwareTarget{{Product: "openssl", Version: "3.0.2"}}, "secret-key-value"); err != nil {
		t.Fatalf("照会に失敗: %v", err)
	}

	if gotHeader != "secret-key-value" {
		t.Errorf("apiKey ヘッダ = %q", gotHeader)
	}
	if strings.Contains(gotRawQuery, "secret-key-value") {
		t.Errorf("**API キーが URL に載っています**: %q", gotRawQuery)
	}
}

// 該当 0 件は「影響する CVE が無い」という結果。**エラーと混ぜないこと** ——
// 混ぜると、照会に失敗しただけのものが「脆弱性なし」として保存される。
func TestQueryNVDEmptyResultIsNotAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
	}))
	defer srv.Close()

	m := &CPEMatcher{client: srv.Client(), nvdURL: srv.URL}
	got, err := m.queryNVD(context.Background(),
		[]softwareTarget{{Product: "apport-symptoms", Version: "0.24"}}, "")
	if err != nil {
		t.Fatalf("0 件はエラーではないはず: %v", err)
	}
	ids := got[0].CVEIDs
	if ids == nil {
		t.Error("nil ではなく空スライスを返すこと（保存側が空配列として書けるように）")
	}
	if len(ids) != 0 {
		t.Errorf("件数: %d", len(ids))
	}
}

// **HTTP エラーを 0 件として飲み込まないこと。** 飲み込むと、レート制限に
// 当たっている間じゅう「脆弱性なし」が保存され、しかも再照会されない。
func TestQueryNVDHTTPErrorIsAnError(t *testing.T) {
	for _, code := range []int{403, 404, 429, 500, 503} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
		}))
		m := &CPEMatcher{client: srv.Client(), nvdURL: srv.URL}
		ids, err := m.queryNVD(context.Background(),
			[]softwareTarget{{Product: "bash", Version: "5.1"}}, "")
		srv.Close()

		if err == nil {
			t.Errorf("HTTP %d をエラーにしていません（結果 %v）。"+
				"**照会失敗が「脆弱性なし」として保存されます**", code, ids)
		}
	}
}

// 壊れた JSON も同じ。**エラーにする。**
func TestQueryNVDBadJSONIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"vulnerabilities": [ this is not json`))
	}))
	defer srv.Close()

	m := &CPEMatcher{client: srv.Client(), nvdURL: srv.URL}
	if _, err := m.queryNVD(context.Background(),
		[]softwareTarget{{Product: "bash", Version: "5.1"}}, ""); err == nil {
		t.Error("壊れた JSON をエラーにしていません")
	}
}

// 並びが決まっていること。決まっていないと、上限で打ち切ったとき
// **毎回違う 20 件を引き、いつまでも一巡しない**。
func TestSortTargetsIsDeterministic(t *testing.T) {
	in := []softwareTarget{
		{Product: "zlib", Version: "1.2.11"},
		{Product: "apt", Version: "2.4.14"},
		{Product: "bash", Version: "5.1"},
		{Product: "apt", Version: "2.4.13"},
	}
	sortTargets(in)

	want := []string{"apt/2.4.13", "apt/2.4.14", "bash/5.1", "zlib/1.2.11"}
	for i, w := range want {
		if got := in[i].Product + "/" + in[i].Version; got != w {
			t.Errorf("[%d] = %q, want %q", i, got, w)
		}
	}
}

// match_source は CHECK 制約と 1 対 1。知らない値を返すと 23514 で挿入が落ち、
// **アラートだけがあって脆弱性が記録されない**状態になる。
func TestMatchSourceForCoversEveryConfidence(t *testing.T) {
	allowed := map[string]bool{"keyword": true, "cpe_exact": true, "cpe_upstream_distro": true}

	for _, c := range []MatchConfidence{MatchExact, MatchUpstreamDistro} {
		got := matchSourceFor(c)
		if !allowed[got] {
			t.Errorf("matchSourceFor(%q) = %q — CHECK 制約に無い値です", c, got)
		}
	}
	if matchSourceFor(MatchExact) != "cpe_exact" {
		t.Errorf("exact = %q", matchSourceFor(MatchExact))
	}
	if matchSourceFor(MatchUpstreamDistro) != "cpe_upstream_distro" {
		t.Errorf("upstream_distro = %q", matchSourceFor(MatchUpstreamDistro))
	}
	// 知らない値は cpe_* を名乗らない（確認していないものを確認済みに見せない）。
	if got := matchSourceFor(MatchConfidence("something-new")); got != "keyword" {
		t.Errorf("未知の確からしさ = %q, want keyword", got)
	}
}

// 照会の間隔が上限を守っていること。**7.5 秒は NVD の 5 req/30s に対する
// 2 割の余裕**で、ここを詰めると 403 を食って全件失敗する。
func TestNVDIntervalsRespectTheDocumentedRateLimit(t *testing.T) {
	// キー無し: 5 req / 30s → 1 req あたり 6 秒。余裕を見て 6 秒より長いこと。
	if nvdIntervalNoKey <= 6*time.Second {
		t.Errorf("キー無しの間隔 %v は 5 req/30s（6 秒/件）に余裕がありません", nvdIntervalNoKey)
	}
	// キー有り: 50 req / 30s → 0.6 秒。
	if nvdIntervalWithKey <= 600*time.Millisecond {
		t.Errorf("キー有りの間隔 %v は 50 req/30s（0.6 秒/件）に余裕がありません", nvdIntervalWithKey)
	}
	// CPE 照合は台帳の取り込みと同じ宛先を叩くので、1 周回の件数は控えめ。
	if cpeMaxPerRunNoKey > nvdMaxPerRunNoKey {
		t.Errorf("CPE 照合の上限 %d が台帳の %d より多いと、台帳の取り込みが飢えます",
			cpeMaxPerRunNoKey, nvdMaxPerRunNoKey)
	}
}
