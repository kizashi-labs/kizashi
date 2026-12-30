package ingestion

import (
	"context"
	"strings"
	"testing"

	"google.golang.org/grpc/metadata"

	v1 "github.com/edr-platform/proto/agent/v1"
	"github.com/edr-platform/server/internal/srcscan"
)

// 台帳 P4-21 の残り 1: 端末は自分が適用したルールバンドルの版を申告して
// いなかった。どの端末に一式が届いたかは、端末のログを SSM で読むしか
// 確かめられなかった。ここで守るのは「端末が送った版が agents の列まで
// 届くこと」と「送らない古い版が前の値を消さないこと」。列の書き方
// （空なら書かない）は store の DB 付き試験が見る。

type ruleVersionRecorder struct {
	covStubStore
	calls []string
}

func (r *ruleVersionRecorder) UpdateRuleBundleVersion(_ context.Context, _ string, v string) error {
	r.calls = append(r.calls, v)
	return nil
}

func ruleVersionHeartbeat(t *testing.T, kv ...string) *ruleVersionRecorder {
	t.Helper()
	rec := &ruleVersionRecorder{}
	s := &Server{store: rec}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(kv...))
	if _, err := s.Heartbeat(ctx, &v1.HeartbeatRequest{AgentId: "11111111-1111-1111-1111-111111111111"}); err != nil {
		t.Fatalf("Heartbeat: %v", err)
	}
	return rec
}

const appliedVersion = "4b092f95c0ffee00112233445566778899aabbccddeeff00112233445566aabb"

func TestHeartbeatStoresTheAppliedRuleBundleVersion(t *testing.T) {
	rec := ruleVersionHeartbeat(t, mdRuleBundleVersion, appliedVersion)
	if len(rec.calls) != 1 || rec.calls[0] != appliedVersion {
		t.Fatalf("保存した版 = %v、want [%s]", rec.calls, appliedVersion)
	}
}

// 申告しない古い版の端末では呼ばない。空で呼ぶと、前に申告された版が
// 消え、「届いていた」が「分からない」に化ける。
func TestHeartbeatWithoutTheVersionLeavesTheColumnAlone(t *testing.T) {
	if rec := ruleVersionHeartbeat(t, "x-os-type", "linux"); len(rec.calls) != 0 {
		t.Fatalf("申告が無いのに書いています: %q", rec.calls)
	}
}

// ★端末とサーバで名前が 1 つでもずれると、全端末が「申告なし」のまま
// 何も落ちない。両側のソースを突き合わせる（注記は落として読む）。
func TestRuleBundleVersionWireNamesMatchTheAgent(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		code, err := srcscan.ReadCode(path)
		if err != nil {
			t.Fatalf("%s を読めません: %v", path, err)
		}
		return code
	}
	const agentRoot = "../../../agent/"
	if !strings.Contains(read(agentRoot+"internal/transport/grpc_client.go"), `"`+mdRuleBundleVersion+`"`) {
		t.Errorf("端末の gRPC 送信（grpc_client.go）が %q を載せていません", mdRuleBundleVersion)
	}
	if !strings.Contains(read(agentRoot+"internal/heartbeat/http_sender.go"), `"rule_bundle_version"`) {
		t.Error("端末の REST 送信（http_sender.go）が rule_bundle_version を載せていません")
	}
	httpServer := read("../api/handlers/agents_handler.go")
	if !strings.Contains(httpServer, `json:"rule_bundle_version"`) {
		t.Error("サーバの REST の受け口（agents_handler.go）が rule_bundle_version を読んでいません")
	}
	if !strings.Contains(httpServer, "h.Store.UpdateRuleBundleVersion(") {
		t.Error("サーバの REST の受け口が適用済みの版を保存していません")
	}
	// 送る側が繋がっていなければ、名前が全部合っていても何も届かない。
	if !strings.Contains(read(agentRoot+"cmd/agent/main.go"), "SetRuleBundleVersionFunc(") {
		t.Error("端末の main.go がハートビートに適用済みの版を繋いでいません")
	}
}
