package ingestion

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/metadata"

	v1 "github.com/edr-platform/proto/agent/v1"
	"github.com/edr-platform/server/internal/srcscan"
	"github.com/edr-platform/server/internal/store"
)

// P5-45: エージェント自身がメモリ上限を超え続けていることは、1.4.55 では
// 端末のログにしか出ていなかった。RHEL 機（ip-10-0-0-11）は 12 日間超え続け、
// 10 秒ごとに GC を強制していたが、サーバからは何も見えなかった。
//
// ここで守るのは「端末が送った値が agents の列まで届くこと」。届いた値を
// 数えて鳴らす側は store / scheduler の DB 付き試験が見る。

type selfMemoryRecorder struct {
	covStubStore
	called bool
	got    *store.AgentSelfMemory
}

func (r *selfMemoryRecorder) UpdateSelfMemory(_ context.Context, _ string, m *store.AgentSelfMemory) error {
	r.called = true
	r.got = m
	return nil
}

func heartbeatWith(t *testing.T, kv ...string) *selfMemoryRecorder {
	t.Helper()
	rec := &selfMemoryRecorder{}
	s := &Server{store: rec}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(kv...))
	if _, err := s.Heartbeat(ctx, &v1.HeartbeatRequest{AgentId: "11111111-1111-1111-1111-111111111111"}); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	return rec
}

func TestHeartbeatStoresTheSelfMemoryState(t *testing.T) {
	rec := heartbeatWith(t,
		mdMemLimitMB, "150",
		mdMemOverLimitS, "1036800",
		mdMemOverLimitSustained, "true")
	want := store.AgentSelfMemory{LimitMB: 150, OverLimitS: 1036800, Sustained: true}
	if rec.got == nil || *rec.got != want {
		t.Fatalf("保存した自身のメモリ = %+v、want %+v（called=%v）", rec.got, want, rec.called)
	}
}

// 送らない版（1.4.55 以前）では列を触らない。0/false を書くと
// 「超えていない」という測定値に化け、未報告と区別がつかなくなる。
func TestHeartbeatLeavesSelfMemoryAloneWithoutTheKeys(t *testing.T) {
	if rec := heartbeatWith(t, "x-os-type", "linux"); rec.got != nil {
		t.Fatalf("報告が無いのに書いています: %+v", rec.got)
	}
}

// 3 つ揃わない・読めないものは書かない。半分だけ読めた値は測定値の顔をする。
func TestSelfMemoryFromMDNeedsAllThree(t *testing.T) {
	full := map[string]string{mdMemLimitMB: "150", mdMemOverLimitS: "600", mdMemOverLimitSustained: "true"}
	for drop := range full {
		var kv []string
		for k, v := range full {
			if k != drop {
				kv = append(kv, k, v)
			}
		}
		if got, err := selfMemoryFromMD(metadata.Pairs(kv...)); got != nil || err == nil {
			t.Errorf("%s が無いのに読めたことにしています: %+v（err=%v。欠けた報告は未報告ではなく失敗）", drop, got, err)
		}
	}
	for k := range full {
		var kv []string
		for k2, v := range full {
			if k2 == k {
				v = "garbage"
			}
			kv = append(kv, k2, v)
		}
		if got, err := selfMemoryFromMD(metadata.Pairs(kv...)); got != nil || err == nil {
			t.Errorf("%s が読めないのに読めたことにしています: %+v（err=%v）", k, got, err)
		}
	}
	// 負の対照: 揃っていれば読める（上の 2 つが「何も読まない」で通らないように）。
	var kv []string
	for k, v := range full {
		kv = append(kv, k, v)
	}
	if got, err := selfMemoryFromMD(metadata.Pairs(kv...)); err != nil || got == nil || !got.Sustained || got.OverLimitS != 600 || got.LimitMB != 150 {
		t.Fatalf("揃っているのに読めません: %+v（err=%v）", got, err)
	}
	// 1 つも無い（旧い版）は失敗ではなく未報告。
	if got, err := selfMemoryFromMD(metadata.Pairs("x-os-type", "linux")); got != nil || err != nil {
		t.Fatalf("旧い版の報告を %+v / %v と読みました。未報告（nil, nil）であるべきです", got, err)
	}
}

// ★端末とサーバで名前が 1 つでもずれると、全端末が「未報告」のまま
// 何も落ちない。両側のソースを突き合わせる（注記は落として読む）。
func TestSelfMemoryWireNamesMatchTheAgent(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		code, err := srcscan.ReadCode(path)
		if err != nil {
			t.Fatalf("%s を読めません: %v", path, err)
		}
		return code
	}
	const agentRoot = "../../../agent/"
	grpcAgent := read(agentRoot + "internal/transport/grpc_client.go")
	httpAgent := read(agentRoot + "internal/heartbeat/http_sender.go")
	httpServer := read("../api/handlers/agents_handler.go")
	mainAgent := read(agentRoot + "cmd/agent/main.go")

	for _, k := range []string{mdMemLimitMB, mdMemOverLimitS, mdMemOverLimitSustained} {
		if !strings.Contains(grpcAgent, `"`+k+`"`) {
			t.Errorf("端末の gRPC 送信（grpc_client.go）が %q を載せていません", k)
		}
	}
	for _, k := range []string{"mem_limit_mb", "mem_over_limit_s", "mem_over_limit_sustained"} {
		if !strings.Contains(httpAgent, `"`+k+`"`) {
			t.Errorf("端末の REST 送信（http_sender.go）が %q を載せていません", k)
		}
		if !strings.Contains(httpServer, `json:"`+k+`"`) {
			t.Errorf("サーバの REST の受け口（agents_handler.go）が %q を読んでいません", k)
		}
	}
	if !strings.Contains(httpServer, "h.Store.UpdateSelfMemory(") {
		t.Error("サーバの REST の受け口が自身のメモリを保存していません")
	}
	// 送る側が繋がっていなければ、上の名前が全部合っていても何も届かない。
	if !strings.Contains(mainAgent, "SetSelfMemoryFunc(") {
		t.Error("端末の main.go がハートビートに自身のメモリを繋いでいません")
	}
}
