package transport

import (
	"context"
	"net"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"

	"github.com/edr-platform/agent/internal/heartbeat"
	v1 "github.com/edr-platform/proto/agent/v1"
)

type capturingIngestion struct {
	v1.UnimplementedIngestionServiceServer
	md metadata.MD
}

func (c *capturingIngestion) Heartbeat(ctx context.Context, _ *v1.HeartbeatRequest) (*v1.HeartbeatResponse, error) {
	c.md, _ = metadata.FromIncomingContext(ctx)
	return &v1.HeartbeatResponse{}, nil
}

func sendOverGRPC(t *testing.T, req *heartbeat.HeartbeatRequest) metadata.MD {
	t.Helper()
	lis := bufconn.Listen(1 << 16)
	srv := grpc.NewServer()
	ing := &capturingIngestion{}
	v1.RegisterIngestionServiceServer(srv, ing)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient("passthrough:///buf",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	c := &GRPCClient{ingestionClient: v1.NewIngestionServiceClient(conn)}
	if _, err := c.SendHeartbeat(context.Background(), req); err != nil {
		t.Fatalf("SendHeartbeat: %v", err)
	}
	return ing.md
}

// P5-45: 通常時の経路（gRPC）で、自身のメモリ上限の状態がメタデータに
// 載ること。キーの名前はサーバの ingestion/heartbeat_md.go の定数と
// 一致している必要がある（サーバ側の TestSelfMemoryWireNamesMatchTheAgent）。
func TestGRPCHeartbeatCarriesTheSelfMemoryState(t *testing.T) {
	md := sendOverGRPC(t, &heartbeat.HeartbeatRequest{
		AgentID:    "11111111-1111-1111-1111-111111111111",
		SelfMemory: &heartbeat.SelfMemory{LimitMB: 150, OverLimitS: 1036800, Sustained: true},
	})
	for k, want := range map[string]string{
		"x-mem-limit-mb":             "150",
		"x-mem-over-limit-s":         "1036800",
		"x-mem-over-limit-sustained": "true",
	} {
		if v := md.Get(k); len(v) != 1 || v[0] != want {
			t.Errorf("%s = %v、want %q", k, v, want)
		}
	}
}

func TestGRPCHeartbeatOmitsTheKeysWhenNotReported(t *testing.T) {
	md := sendOverGRPC(t, &heartbeat.HeartbeatRequest{AgentID: "11111111-1111-1111-1111-111111111111"})
	for _, k := range []string{"x-mem-limit-mb", "x-mem-over-limit-s", "x-mem-over-limit-sustained"} {
		if v := md.Get(k); len(v) > 0 {
			t.Errorf("報告が無いのに %s を載せています（%v）", k, v)
		}
	}
}
