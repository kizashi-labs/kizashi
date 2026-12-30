#!/usr/bin/env python3
"""超え続けている端末を、サーバ側で数えて鳴らせること（P5-45）。

対象:
  server/internal/ingestion/handler.go, heartbeat_md.go   （gRPC の受け口）
  server/internal/api/handlers/agents_handler.go           （REST の受け口）
  server/internal/store/agents.go                          （列と数え方）
  server/internal/scheduler/agent_health_alerter.go        （警報）
  agent/cmd/agent/main.go, agent/internal/transport/grpc_client.go （名前の突き合わせ）

守っている検査:
  server/internal/ingestion/self_memory_test.go
  server/internal/store/agent_self_memory_test.go           （DB 付き）
  server/internal/scheduler/self_memory_alert_test.go       （DB 付き）
  server/internal/api/agent_heartbeat_unauth_test.go        （DB 付き）

**DB が要ります。** `TEST_DATABASE_URL` が無いと store / scheduler / api の
検査は skip し、そこを壊す変異は SURVIVED になります（検査が弱いのではなく、
走っていません）。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

ING = 'server/internal/ingestion/'
STORE = 'server/internal/store/agents.go'
ALERT = 'server/internal/scheduler/agent_health_alerter.go'

CASES = [
    # ── 受け口 ───────────────────────────────────────────────────────────
    (ING + 'handler.go',
     '\t\tif m, perr := selfMemoryFromMD(md); perr != nil {',
     '\t\tif m, perr := selfMemoryFromMD(md); perr == nil || m != nil {',
     'gRPC のハートビートが自身のメモリを保存しなくなる'),
    (ING + 'heartbeat_md.go',
     '\tlimit, err := strconv.ParseUint(rawLimit, 10, 64)\n\tif err != nil {\n\t\treturn nil, fmt.Errorf("%s=%q: %w", mdMemLimitMB, rawLimit, err)\n\t}',
     '\tlimit, _ := strconv.ParseUint(rawLimit, 10, 64)',
     '上限が読めないのに、0 を測定値として書く'),
    (ING + 'heartbeat_md.go',
     '\t\treturn nil, fmt.Errorf("%s=%q: %w", mdMemOverLimitSustained, rawSustained, err)',
     '\t\treturn nil, nil',
     '読めない報告を「未報告」に畳む（端末とサーバの食い違いが旧い版と同じ顔になる）'),
    (ING + 'heartbeat_md.go', 'mdMemOverLimitSustained = "x-mem-over-limit-sustained"',
     'mdMemOverLimitSustained = "x-mem-over-limit-sustain"',
     'サーバ側だけ名前を変える（全端末が未報告のまま）'),
    ('server/internal/api/handlers/agents_handler.go',
     '\tif authenticated && body.MemLimitMB != nil && body.MemOverLimitS != nil',
     '\tif false && authenticated && body.MemLimitMB != nil && body.MemOverLimitS != nil',
     'REST のハートビートが自身のメモリを保存しなくなる'),
    ('server/internal/api/handlers/agents_handler.go',
     '\tif authenticated && body.MemLimitMB != nil && body.MemOverLimitS != nil',
     '\tif body.MemLimitMB != nil && body.MemOverLimitS != nil',
     '未認証の要求の値まで書く（なりすましで警報を鳴らす・止められる）'),
    ('agent/cmd/agent/main.go', '\t\thbReporter.SetSelfMemoryFunc(func() *heartbeat.SelfMemory {',
     '\t\t_ = (func() *heartbeat.SelfMemory {',
     '端末がハートビートに自身のメモリを繋がなくなる'),
    ('agent/internal/transport/grpc_client.go', '"x-mem-over-limit-s"', '"x-mem-over-limit-sec"',
     '端末側だけ名前を変える'),

    # ── 数え方 ───────────────────────────────────────────────────────────
    (STORE, "const SelfMemorySustainedSQL = `status = 'online'\n\tAND mem_over_limit_sustained IS TRUE\n\tAND ` + selfMemoryFreshSQL",
            "const SelfMemorySustainedSQL = `status = 'online'\n\tAND mem_over_limit_sustained IS TRUE`",
     '報告が止まった端末を「まだ超えている」と数え続ける'),
    (STORE, "const SelfMemorySustainedSQL = `status = 'online'\n\tAND ",
            "const SelfMemorySustainedSQL = `status IS NOT NULL\n\tAND ",
     'オフラインの端末まで数える'),
    (STORE, "\tAND mem_over_limit_sustained IS TRUE\n", "\tAND mem_over_limit_sustained IS NOT NULL\n",
     '一瞬だけ超えた端末まで数える'),
    (STORE, '\tif m == nil {\n\t\treturn nil\n\t}\n\t_, err := s.pool.Exec(ctx,\n\t\t`UPDATE agents\n\t\t    SET mem_limit_mb',
            '\tif m == nil {\n\t\tm = &AgentSelfMemory{}\n\t}\n\t_, err := s.pool.Exec(ctx,\n\t\t`UPDATE agents\n\t\t    SET mem_limit_mb',
     '報告の無い端末に false を書く（未報告が「超えていない」に化ける）'),

    # ── 警報 ─────────────────────────────────────────────────────────────
    (ALERT, '\tissues = append(issues, a.checkSelfMemorySustained(ctx)...)\n', '',
     '周期の中で判定を呼ばなくなる'),
    (ALERT, '\ta.resolveRecoveredSelfMemoryAlerts(ctx)\n', '',
     '周期の中で自動クローズを呼ばなくなる'),
    (STORE, "const SelfMemoryRecoveredSQL = `mem_over_limit_sustained IS FALSE\n\tAND ` + selfMemoryFreshSQL",
            "const SelfMemoryRecoveredSQL = `mem_over_limit_sustained IS NOT TRUE`",
     '報告が止まっただけで警報を閉じる'),
]

RUN = ('TestHeartbeatStoresTheSelfMemoryState|TestHeartbeatLeavesSelfMemoryAloneWithoutTheKeys|'
       'TestSelfMemoryFromMDNeedsAllThree|TestSelfMemoryWireNamesMatchTheAgent|'
       'TestCountSelfMemorySustained|TestSelfMemoryAlertFiresOnlyOnSustainedFreshOnline|'
       'TestSelfMemoryAlertClosesOnlyOnAFreshRecovery|TestCheckHealthRunsTheSelfMemoryCheck|'
       'TestHeartbeat_SelfMemoryIsWrittenOnlyWhenAuthenticated')

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=['go', 'test', '-count=1', '-run', RUN,
         './internal/ingestion/', './internal/store/', './internal/scheduler/', './internal/api/'],
    cwd='server',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
