package transport

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/edr-platform/agent/internal/config"
)

// server.grpc_address が無ければ、送り先は従来どおり server.url のホストに
// ingestion_grpc_port を付けた先。既存の端末の設定はこの形しか持たないので、
// ここが動くと全端末の送り先が変わる。
func TestIngestionAddr_UnsetKeepsServerURLHost(t *testing.T) {
	cases := []struct {
		url  string
		port int
		want string
	}{
		{"http://127.0.0.1:8080", 9091, "127.0.0.1:9091"},
		{"https://203-0-113-10.nip.io", 9091, "203-0-113-10.nip.io:9091"},
		{"https://edr.example.com/api", 19091, "edr.example.com:19091"},
	}
	for _, c := range cases {
		cfg := &config.Config{Server: config.ServerConfig{URL: c.url, IngestionGRPCPort: c.port}}
		if got := IngestionAddr(cfg); got != c.want {
			t.Errorf("IngestionAddr(url=%q, port=%d) = %q; 従来の送り先は %q", c.url, c.port, got, c.want)
		}
		if got := GRPCHost(cfg); got != extractHost(c.url) {
			t.Errorf("GRPCHost(url=%q) = %q; 未設定なら server.url のホスト %q", c.url, got, extractHost(c.url))
		}
	}
}

// 未設定なら登録（Enroll）の先も従来どおり。ingestion_grpc_port が無い設定
// （--enroll が書く形）は grpc_port へ落ちる。
func TestEnrollAddr_UnsetKeepsServerURLHost(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{URL: "https://edr.example.com", GRPCPort: 9091}}
	if got := enrollAddr(cfg); got != "edr.example.com:9091" {
		t.Errorf("enrollAddr = %q; 従来は edr.example.com:9091", got)
	}
}

// server.grpc_address があれば、送り先も登録の先もそれ。server.url のホストは使わない。
func TestIngestionAddr_SetUsesGRPCAddress(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{
		URL:               "https://203-0-113-10.nip.io",
		IngestionGRPCPort: 9091,
		GRPCAddress:       " 127.0.0.1:9091 ",
	}}
	if got := IngestionAddr(cfg); got != "127.0.0.1:9091" {
		t.Errorf("IngestionAddr = %q; grpc_address の 127.0.0.1:9091 であるべき", got)
	}
	if got := enrollAddr(cfg); got != "127.0.0.1:9091" {
		t.Errorf("enrollAddr = %q; grpc_address の 127.0.0.1:9091 であるべき", got)
	}
	if got := GRPCHost(cfg); got != "127.0.0.1" {
		t.Errorf("GRPCHost = %q; 127.0.0.1 であるべき", got)
	}
}

// 実際に繋ぎに行く先を測る。待ち受けを 1 つ立て、その接続が来るかを見る。
//
// 未設定: server.url のホスト（127.0.0.1）＋ ingestion_grpc_port（待ち受けのポート）へ来る。
// 設定:   server.url は届かない先（192.0.2.1 = TEST-NET-1）にして、grpc_address の
//
//	待ち受けへ来る。server.url から組んでいれば来ない。
func TestConnect_DialsTheConfiguredTarget(t *testing.T) {
	t.Run("未設定なら server.url のホスト", func(t *testing.T) {
		ln, port := listen(t)
		cfg := &config.Config{Server: config.ServerConfig{
			URL:               "http://127.0.0.1:8080",
			IngestionGRPCPort: port,
			ConnectTimeoutSec: 2,
		}}
		assertDialed(t, ln, cfg)
	})
	t.Run("設定すれば server.url と別の送り先", func(t *testing.T) {
		ln, port := listen(t)
		cfg := &config.Config{Server: config.ServerConfig{
			URL:               "http://192.0.2.1:8080",
			IngestionGRPCPort: port, // 192.0.2.1:<port> へは誰も居ない
			GRPCAddress:       net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
			ConnectTimeoutSec: 2,
		}}
		assertDialed(t, ln, cfg)
	})
}

func listen(t *testing.T) (net.Listener, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, ln.Addr().(*net.TCPAddr).Port
}

// assertDialed は Connect を走らせ、ln に接続が来ることを確かめる。待ち受けは
// gRPC を話さないので Connect 自体は失敗してよい。見るのは「どこへ繋ぎに来たか」。
func assertDialed(t *testing.T, ln net.Listener, cfg *config.Config) {
	t.Helper()
	accepted := make(chan struct{}, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = c.Close()
		accepted <- struct{}{}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c := NewGRPCClient(cfg, nil, nil)
	done := make(chan struct{})
	go func() {
		_ = c.Connect(ctx)
		close(done)
	}()

	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatalf("送り先 %s へ接続が来ませんでした（server.url=%q, grpc_address=%q）",
			ln.Addr(), cfg.Server.URL, cfg.Server.GRPCAddress)
	}
	cancel()
	<-done
}
