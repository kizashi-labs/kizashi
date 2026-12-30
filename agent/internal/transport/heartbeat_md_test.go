package transport

import (
	"context"
	"net"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
)

// ★日本語を素のキーで載せると、grpc-go が送信前に RPC ごと失敗させる。
// 実際の gRPC 接続（bufconn）で、-bin に回せば通り、受け側で元の文字列が
// 読めることを確かめる。
func TestNonASCIIMetadataDoesNotFailTheRPC(t *testing.T) {
	const detail = "memscan=failed(開けなかったプロセス 12 件 / 列挙 117 件)"
	lis := bufconn.Listen(1 << 16)
	var got metadata.MD
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
		got, _ = metadata.FromIncomingContext(ctx)
		return h(ctx, req)
	}))
	healthpb.RegisterHealthServer(srv, health.NewServer())
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient("passthrough:///buf",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	client := healthpb.NewHealthClient(conn)

	// 直す前の形: 素のキーに日本語。**ここが失敗することが前提**（失敗しなく
	// なったら grpc-go の振る舞いが変わったので、この直しの要否を見直す）。
	raw := metadata.AppendToOutgoingContext(context.Background(), "x-telemetry-detail", detail)
	if _, err := client.Check(raw, &healthpb.HealthCheckRequest{}); err == nil {
		t.Fatal("素のキーに日本語を載せても RPC が通りました。前提が変わっています")
	}

	ctx := appendHeartbeatMD(context.Background(), "x-telemetry-detail", detail)
	ctx = appendHeartbeatMD(ctx, "x-telemetry-mode", "failed")
	if _, err := client.Check(ctx, &healthpb.HealthCheckRequest{}); err != nil {
		t.Fatalf("-bin に回しても RPC が失敗しました: %v", err)
	}
	if v := got.Get("x-telemetry-detail-bin"); len(v) == 0 || v[0] != detail {
		t.Fatalf("受け側で元の文字列が読めません: %v", got)
	}
	if v := got.Get("x-telemetry-mode"); len(v) == 0 || v[0] != "failed" {
		t.Fatalf("ASCII の値は素のキーのまま送るはず: %v", got)
	}
}
