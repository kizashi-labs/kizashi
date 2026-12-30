package heartbeat

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// P5-45: エージェント自身がメモリ上限を超え続けていることは、1.4.55 では
// 端末のログにしか出ていなかった。RHEL 機は 12 日間超え続け、サーバからは
// 何も見えなかった。ハートビートに載せた値が、両方の経路でサーバへ届く形に
// なっていることを確かめる。サーバ側の受け口は
// server/internal/ingestion/self_memory_test.go が見る。

var overForTwelveDays = &SelfMemory{LimitMB: 150, OverLimitS: 12 * 24 * 3600, Sustained: true}

func TestReporterCarriesTheSelfMemoryState(t *testing.T) {
	sender := &mockSender{}
	r := NewReporter("a", "1.0", func() string { return "" }, "", sender, time.Hour, nil, nil, nil)
	r.SetSelfMemoryFunc(func() *SelfMemory { return overForTwelveDays })
	r.sendOnce(context.Background())

	got := sender.lastReq.SelfMemory
	if got == nil || *got != *overForTwelveDays {
		t.Fatalf("ハートビートに載った自身のメモリ = %+v、want %+v", got, overForTwelveDays)
	}
}

// 繋がっていない（関数が無い）ときは nil。0/false を送ると、サーバでは
// 「超えていない」という測定値に化ける。
func TestReporterWithoutTheFuncSendsNothing(t *testing.T) {
	sender := &mockSender{}
	r := NewReporter("a", "1.0", func() string { return "" }, "", sender, time.Hour, nil, nil, nil)
	r.sendOnce(context.Background())
	if sender.lastReq.SelfMemory != nil {
		t.Fatalf("関数が無いのに自身のメモリを送っています: %+v", sender.lastReq.SelfMemory)
	}
}

func httpBody(t *testing.T, req *HeartbeatRequest) map[string]any {
	t.Helper()
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("本文を読めません: %v", err)
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	if _, err := NewHTTPSender(srv.URL, "x").SendHeartbeat(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	return body
}

// REST の経路（gRPC が落ちたとき）でも同じ 3 つが届くこと。キーの名前は
// サーバの agents_handler.go の json タグと一致している必要がある
// （サーバ側の TestSelfMemoryWireNamesMatchTheAgent が突き合わせる）。
func TestHTTPSenderCarriesTheSelfMemoryState(t *testing.T) {
	body := httpBody(t, &HeartbeatRequest{SelfMemory: overForTwelveDays})
	want := map[string]any{
		"mem_limit_mb":             float64(150),
		"mem_over_limit_s":         float64(12 * 24 * 3600),
		"mem_over_limit_sustained": true,
	}
	for k, v := range want {
		if body[k] != v {
			t.Errorf("%s = %v、want %v", k, body[k], v)
		}
	}
}

func TestHTTPSenderOmitsTheKeysWhenNotReported(t *testing.T) {
	body := httpBody(t, &HeartbeatRequest{})
	for _, k := range []string{"mem_limit_mb", "mem_over_limit_s", "mem_over_limit_sustained"} {
		if _, ok := body[k]; ok {
			t.Errorf("報告が無いのに %s を載せています（%v）。サーバでは「超えていない」に化けます", k, body[k])
		}
	}
}
