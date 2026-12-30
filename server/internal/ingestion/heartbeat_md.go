package ingestion

import (
	"fmt"
	"strconv"

	"google.golang.org/grpc/metadata"

	"github.com/edr-platform/server/internal/store"
)

// heartbeatMD はハートビートのメタデータを 1 つ読む。`<key>-bin` があれば
// そちらを優先する。
//
// ★**gRPC のメタデータ値は印字可能な ASCII しか通らない。** grpc-go は
// それ以外を含む値を送信前に拒否し、RPC ごと失敗させる。Windows の端末は
// `x-telemetry-detail` に `memscan=failed(開けなかったプロセス 12 件 / 列挙 117 件)`
// を載せていたため、**gRPC のハートビートが毎回失敗して REST に落ちていた**。
// REST はメトリクスを受け取らないので `cpu_usage` が 1 日前の 100% のまま
// 残り、ヘルス警告が毎時鳴り続けた（2026-10-21、WIN-ENDPOINT-02 と
// WIN-ENDPOINT-01。Linux の説明文は ASCII なので起きない）。
//
// 端末は ASCII 以外を含む値を `-bin`（任意のバイト列。gRPC が base64 で運び、
// 受け側では復号済みで見える）で送る。古い端末は今までどおり素のキーで送る。
func heartbeatMD(md metadata.MD, key string) string {
	if vals := md.Get(key + "-bin"); len(vals) > 0 && vals[0] != "" {
		return vals[0]
	}
	if vals := md.Get(key); len(vals) > 0 {
		return vals[0]
	}
	return ""
}

// The agent's own memory-ceiling state (P5-45), as the agent's
// transport/grpc_client.go names it. ★TestSelfMemoryWireNamesMatchTheAgent
// holds these against the agent's source: a rename on one side only would
// leave every endpoint "not reported" with nothing failing.
const (
	mdMemLimitMB            = "x-mem-limit-mb"
	mdMemOverLimitS         = "x-mem-over-limit-s"
	mdMemOverLimitSustained = "x-mem-over-limit-sustained"
)

// mdRuleBundleVersion is the rule-bundle version the endpoint has applied
// (台帳 P4-21), as the agent's transport/grpc_client.go names it.
// ★TestRuleBundleVersionWireNamesMatchTheAgent holds it against the agent.
const mdRuleBundleVersion = "x-rule-bundle-version"

// selfMemoryFromMD reads the agent's own memory-ceiling state (P5-45) from the
// heartbeat metadata.
//
//	(nil, nil)   none of the three keys — an older agent; "not reported"
//	(m, nil)     all three, all readable
//	(nil, err)   some but not all, or one unreadable
//
// ★All three or nothing. A half-parsed report written as-is would store, say,
// sustained=false next to a limit of 0 — a value that reads as a measurement.
// ★And an unreadable report is an error, not "not reported": folding it into
// nil would make an agent/server mismatch look exactly like an old agent, with
// nothing anywhere saying so.
func selfMemoryFromMD(md metadata.MD) (*store.AgentSelfMemory, error) {
	rawSustained := heartbeatMD(md, mdMemOverLimitSustained)
	rawOverS := heartbeatMD(md, mdMemOverLimitS)
	rawLimit := heartbeatMD(md, mdMemLimitMB)
	if rawSustained == "" && rawOverS == "" && rawLimit == "" {
		return nil, nil
	}
	sustained, err := strconv.ParseBool(rawSustained)
	if err != nil {
		return nil, fmt.Errorf("%s=%q: %w", mdMemOverLimitSustained, rawSustained, err)
	}
	overS, err := strconv.ParseUint(rawOverS, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%s=%q: %w", mdMemOverLimitS, rawOverS, err)
	}
	limit, err := strconv.ParseUint(rawLimit, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%s=%q: %w", mdMemLimitMB, rawLimit, err)
	}
	return &store.AgentSelfMemory{LimitMB: limit, OverLimitS: overS, Sustained: sustained}, nil
}
