package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// 2026-11-04 の ENDPOINT-02 の計測（run 41839574238）で実際に出た、計測の起動による
// アラートの raw_event（必要な欄だけ写した）。
const (
	rawSSMLaunch = `{"Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",` +
		`"ParentImage":"C:\\Program Files\\Amazon\\SSM\\ssm-document-worker.exe",` +
		`"CommandLine":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -InputFormat None -Noninteractive -NoProfile -ExecutionPolicy Unrestricted -f _script.ps1"}`
	rawRunnerScript = `{"type":"script","engine":"powershell",` +
		`"ScriptBlockText":"$UrlRunner = 'https://edr-ci-transfer.s3.ap-northeast-1.amazonaws.com/ci/live-win-41839574238-1/in/atomic-runner-compact.ps1?X-Amz-Algorithm=AWS4-HMAC-SHA256'"}`
	// 試験そのもの（runner の PowerShell が起動した encoded PowerShell）。外してはいけない。
	rawEncodedTest = `{"Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",` +
		`"ParentImage":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",` +
		`"CommandLine":"powershell.exe -enc VwByAGkAdABlAC0ASABvAHMAdAAgAGgAaQA="}`
)

func TestHarnessReasonRecognisesTheRealHarnessAlerts(t *testing.T) {
	for name, raw := range map[string]string{"SSM の起動": rawSSMLaunch, "起動スクリプト": rawRunnerScript} {
		if harnessReason(json.RawMessage(raw), defaultHarnessScriptMarkers) == "" {
			t.Errorf("%s のアラートを計測の仕組みのものと見分けられません", name)
		}
	}
	if why := harnessReason(json.RawMessage(rawEncodedTest), defaultHarnessScriptMarkers); why != "" {
		t.Errorf("試験そのもののアラートを外しています（%s）。親は runner の PowerShell で、SSM ではない", why)
	}
	for _, raw := range []string{"", "not json", `{"ParentImage":"C:\\Tools\\fake\\ssm-document-worker.exe.bak"}`} {
		if why := harnessReason(json.RawMessage(raw), defaultHarnessScriptMarkers); why != "" {
			t.Errorf("%q を計測の仕組みのものと読みました（%s）", raw, why)
		}
	}
}

// 本題: T1059.001 の試験が**先頭**にあり、本物の検知が無いとき、起動時の
// アラート（同じ T1059.001 の札）で Technique にならないこと。
func TestHarnessAlertsDoNotScoreTheFirstTest(t *testing.T) {
	start := time.Date(2026, 11, 4, 13, 37, 6, 0, time.UTC)
	runs := []runEntry{{Technique: "T1059.001", TestName: "encoded-powershell", Start: start, End: start.Add(2 * time.Second)}}
	t1059 := "T1059.001"
	alerts := []Alert{
		{ID: "h1", Title: "[Sigma] Malicious PowerShell/Script Content", Mitre: &t1059,
			CreatedAt: start.Add(500 * time.Millisecond), RawEvent: json.RawMessage(rawRunnerScript)},
		{ID: "h2", Title: "[Sigma] Usage Of Web Request Commands And Cmdlets", Mitre: &t1059,
			CreatedAt: start.Add(600 * time.Millisecond), RawEvent: json.RawMessage(rawRunnerScript)},
	}
	c := &client{offline: true}

	// 外さなければ、起動時のアラートで Technique になる（これが穴）。
	if got := c.attribute(runs, alerts, 120*time.Second, "")[0]; got.rank != rankTechnique {
		t.Fatalf("前提が崩れています: 外さないときの rank = %d（Technique を期待）", got.rank)
	}

	hf := harnessFilter{markers: defaultHarnessScriptMarkers}
	kept := hf.apply(alerts, nil)
	if got := c.attribute(runs, kept, 120*time.Second, "")[0]; got.rank >= rankGeneral {
		t.Errorf("計測の起動時のアラートで rank %d（%s）になりました。本物の検知は無いので、ここは検知なしのはず",
			got.rank, got.matchedBy)
	}
	if len(hf.excluded) != 2 {
		t.Errorf("外した件数 = %d（want 2）", len(hf.excluded))
	}
}

// 本物の検知は外さない: 起動時のアラートと試験の検知が並んでも、試験の検知で点が付く。
func TestHarnessFilterKeepsTheRealDetection(t *testing.T) {
	start := time.Date(2026, 11, 4, 13, 37, 16, 0, time.UTC)
	runs := []runEntry{{Technique: "T1059.001", TestName: "encoded-powershell", Start: start, End: start.Add(2 * time.Second)}}
	t1059 := "T1059.001"
	alerts := []Alert{
		{ID: "h1", Title: "[Sigma] Change PowerShell Policies to an Insecure Level", Mitre: &t1059,
			CreatedAt: start.Add(100 * time.Millisecond), RawEvent: json.RawMessage(rawSSMLaunch)},
		{ID: "real", Title: "[Sigma] Encoded PowerShell Command Execution", Mitre: &t1059,
			CreatedAt: start.Add(time.Second), RawEvent: json.RawMessage(rawEncodedTest)},
	}
	hf := harnessFilter{markers: defaultHarnessScriptMarkers}
	got := (&client{offline: true}).attribute(runs, hf.apply(alerts, nil), 120*time.Second, "")[0]
	if got.rank != rankTechnique || got.matched == nil || got.matched.ID != "real" {
		t.Errorf("本物の検知で Technique になりません: rank=%d matched=%v", got.rank, got.matchedBy)
	}
}

// raw_event を読めなかったアラートは外さない（判定できないものを計測の仕組みとは読まない）。
func TestHarnessFilterKeepsWhatItCannotRead(t *testing.T) {
	t1059 := "T1059.001"
	alerts := []Alert{{ID: "x", Title: "unknown", Mitre: &t1059}, {ID: "y", Title: "fetched", Mitre: &t1059}, {ID: "z", Title: "no technique"}}
	hf := harnessFilter{markers: defaultHarnessScriptMarkers}
	fetch := func(id string) (json.RawMessage, error) {
		if id == "y" {
			return json.RawMessage(rawSSMLaunch), nil
		}
		return nil, errors.New("404")
	}
	kept := hf.apply(alerts, fetch)
	if len(kept) != 2 || kept[0].ID != "x" || kept[1].ID != "z" {
		t.Errorf("kept = %+v（読めない x と技法の無い z は残し、詳細で SSM と分かった y は外すはず）", kept)
	}
	if hf.unread != 1 {
		t.Errorf("unread = %d（want 1）", hf.unread)
	}
}

// 技法の札が無いアラートは詳細を引かない（採点に使われないので、API を無駄に叩かない）。
func TestHarnessFilterDoesNotFetchAlertsWithoutATechnique(t *testing.T) {
	hf := harnessFilter{markers: defaultHarnessScriptMarkers}
	calls := 0
	hf.apply([]Alert{{ID: "a", Title: "[UEBA] 何か"}}, func(string) (json.RawMessage, error) {
		calls++
		return nil, nil
	})
	if calls != 0 {
		t.Errorf("技法の無いアラートの詳細を %d 回引きました", calls)
	}
}

// 429 は待って引き直す（レート制限で読めずに残すと、外すべきものが根拠に残る）。
func TestFetchRawEventRetriesRateLimited(t *testing.T) {
	oldInterval, oldWaits := detailInterval, detailRetryWaits
	detailInterval, detailRetryWaits = 0, []time.Duration{time.Millisecond, time.Millisecond}
	t.Cleanup(func() { detailInterval, detailRetryWaits = oldInterval, oldWaits })

	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/v1/alerts/") {
			http.NotFound(w, r)
			return
		}
		if atomic.AddInt32(&hits, 1) == 1 {
			http.Error(w, `{"error":"rate limited"}`, http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte(`{"id":"h1","raw_event":` + rawSSMLaunch + `}`))
	}))
	defer srv.Close()

	c := &client{base: srv.URL, hc: srv.Client()}
	raw, err := c.fetchRawEvent("h1")
	if err != nil {
		t.Fatalf("429 の後に引き直していません: %v", err)
	}
	if harnessReason(raw, defaultHarnessScriptMarkers) == "" {
		t.Errorf("引き直した raw_event を読めていません: %s", raw)
	}
	if hits != 2 {
		t.Errorf("要求回数 = %d（want 2）", hits)
	}
}
