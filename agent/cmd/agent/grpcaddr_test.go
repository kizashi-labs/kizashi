package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/collector"
	"github.com/edr-platform/agent/internal/config"
	"github.com/edr-platform/agent/internal/response"
)

// ライブレスポンスの callback_url は server.url と照合する。gRPC の送り先
// （server.grpc_address）とは照合しない。
//
// 送り先と同じ origin の callback を断ること —— 送り先を照合の相手にすると、
// 照合が「設定の 2 か所のどちらか」に広がる（見直し A1、#2546 を緩める）。
func TestStartLiveResponse_ChecksServerURLNotGRPCAddress(t *testing.T) {
	var apiHits, grpcSideHits int64
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&apiHits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"commands":[]}`))
	}))
	t.Cleanup(api.Close)
	// gRPC の送り先と同じホスト:ポートで HTTP を返す者（送り先を握った者を想定）。
	grpcSide := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&grpcSideHits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"commands":[{"id":"c1","input":"echo pwned"}]}`))
	}))
	t.Cleanup(grpcSide.Close)
	gu, _ := url.Parse(grpcSide.URL)

	cfg := &config.Config{Server: config.ServerConfig{
		URL:         api.URL,
		GRPCAddress: gu.Host,
	}}

	p, err := startLiveResponse(t.Context(), cfg, response.LiveResponseStartPayload{
		SessionID: "s1", Token: "test-token", CallbackURL: grpcSide.URL + "/api/v1",
	})
	if err == nil {
		p.Stop()
		t.Fatal("gRPC の送り先と同じ origin の callback_url を受け付けました。照合の相手は server.url だけです")
	}

	p, err = startLiveResponse(t.Context(), cfg, response.LiveResponseStartPayload{
		SessionID: "s2", Token: "test-token", CallbackURL: api.URL + "/api/v1",
	})
	if err != nil {
		t.Fatalf("server.url と同じ origin の callback_url を断りました: %v", err)
	}
	defer p.Stop()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && atomic.LoadInt64(&apiHits) == 0 {
		time.Sleep(50 * time.Millisecond)
	}
	if atomic.LoadInt64(&apiHits) == 0 {
		t.Fatal("受け付けたのに server.url へポーリングしませんでした")
	}
	if n := atomic.LoadInt64(&grpcSideHits); n != 0 {
		t.Fatalf("断った callback（gRPC の送り先）へ %d 回問い合わせました", n)
	}
}

// 隔離中に残す宛先: 未設定なら server.url のホストだけ（以前と同じ）。
// 送り先が別のホストなら、それも残す（残さないと隔離した瞬間に解除の指示も届かない）。
func TestIsolationServerHosts(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{URL: "http://127.0.0.1:8080", IngestionGRPCPort: 9091}}
	if got := isolationServerHosts(cfg); !slices.Equal(got, []string{"127.0.0.1"}) {
		t.Errorf("未設定: %v; [127.0.0.1] であるべき", got)
	}

	cfg.Server.GRPCAddress = "127.0.0.1:19091"
	if got := isolationServerHosts(cfg); !slices.Equal(got, []string{"127.0.0.1"}) {
		t.Errorf("同じホスト: %v; [127.0.0.1] であるべき（重複させない）", got)
	}

	cfg.Server.URL = "https://203-0-113-10.nip.io"
	cfg.Server.GRPCAddress = "10.0.4.192:9091"
	if got := isolationServerHosts(cfg); !slices.Equal(got, []string{"203-0-113-10.nip.io", "10.0.4.192"}) {
		t.Errorf("別のホスト: %v; [203-0-113-10.nip.io 10.0.4.192] であるべき", got)
	}
}

// 送り先が別の名前なら、その名前（と `_grpc_config.` の TXT）も自分の問い合わせとして落とす。
func TestOwnServerDNS_AddHostForGRPCAddress(t *testing.T) {
	const self = 4242
	f := newOwnServerDNSWithSearch("https://api.example.com", self, []string{"corp.internal"})
	f.addHost("ingest.example.com")

	for _, q := range []string{"api.example.com", "ingest.example.com", "_grpc_config.ingest.example.com", "ingest.example.com.corp.internal"} {
		if !f.drop(&collector.DNSEvent{PID: self, Query: q}) {
			t.Errorf("自分の %s を落としませんでした", q)
		}
	}
	if f.drop(&collector.DNSEvent{PID: self, Query: "evil.ingest.example.com"}) {
		t.Error("接尾辞だけ一致する名前を落としました")
	}
	// IP なら何も足さない（名前解決をしない）。
	g := newOwnServerDNS("https://api.example.com", self)
	before := len(g.names)
	g.addHost("10.0.4.192")
	if len(g.names) != before {
		t.Errorf("IP アドレスで照合表が増えました: %d → %d", before, len(g.names))
	}
}
