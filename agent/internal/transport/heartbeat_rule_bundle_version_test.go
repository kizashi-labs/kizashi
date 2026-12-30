package transport

import (
	"testing"

	"github.com/edr-platform/agent/internal/heartbeat"
)

// 台帳 P4-21 の残り 1: 通常時の経路（gRPC）で、適用済みのルールバンドルの版が
// メタデータに載ること。キーの名前はサーバの ingestion/heartbeat_md.go の
// 定数と一致している必要がある（サーバ側の TestRuleBundleVersionWireNamesMatchTheAgent）。
func TestGRPCHeartbeatCarriesTheAppliedRuleBundleVersion(t *testing.T) {
	const v = "4b092f95c0ffee00112233445566778899aabbccddeeff00112233445566aabb"
	md := sendOverGRPC(t, &heartbeat.HeartbeatRequest{
		AgentID:           "11111111-1111-1111-1111-111111111111",
		RuleBundleVersion: v,
	})
	if got := md.Get("x-rule-bundle-version"); len(got) != 1 || got[0] != v {
		t.Fatalf("x-rule-bundle-version = %v、want %q", got, v)
	}
}

// まだ一式を持っていない端末は付けない（サーバは前の値を保つ）。
func TestGRPCHeartbeatOmitsTheRuleBundleVersionWhenNoneIsApplied(t *testing.T) {
	md := sendOverGRPC(t, &heartbeat.HeartbeatRequest{AgentID: "11111111-1111-1111-1111-111111111111"})
	for _, k := range []string{"x-rule-bundle-version", "x-rule-bundle-version-bin"} {
		if got := md.Get(k); len(got) > 0 {
			t.Fatalf("適用版が無いのに %s を載せています（%v）", k, got)
		}
	}
}
