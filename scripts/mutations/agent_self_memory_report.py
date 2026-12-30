#!/usr/bin/env python3
"""エージェント自身のメモリ上限超過を、端末がハートビートでサーバへ送ること（P5-45）。

対象:
  agent/internal/heartbeat/heartbeat.go
  agent/internal/heartbeat/http_sender.go
  agent/internal/transport/grpc_client.go

守っている検査:
  agent/internal/heartbeat/self_memory_test.go
  agent/internal/transport/heartbeat_self_memory_test.go

1.4.55 では、上限を超え続けていることは端末のログにしか出ていなかった。
RHEL 機は 12 日間超え続け、サーバからは何も見えなかった。下のどれを戻しても
コードは通り、サーバは「未報告」のまま何も言わない。

受け側（サーバ）と main.go の配線は server_self_memory_report.py が見る。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

HB = 'agent/internal/heartbeat/heartbeat.go'
HTTP = 'agent/internal/heartbeat/http_sender.go'
GRPC = 'agent/internal/transport/grpc_client.go'

CASES = [
    (HB, '\t\treq.SelfMemory = r.selfMemory()', '',
     'ハートビートに自身のメモリを載せなくなる'),
    (HTTP, '\t\tfields["mem_over_limit_sustained"] = m.Sustained\n', '',
     'REST の経路が「超え続けている」を落とす'),
    (HTTP, '\tif m := req.SelfMemory; m != nil {\n\t\tfields["mem_limit_mb"]',
           '\tif m := req.SelfMemory; m == nil {\n\t\tm = &SelfMemory{}\n\t\tfields["mem_limit_mb"]',
     '報告が無いときに 0/false を送る（サーバで「超えていない」に化ける）'),
    (GRPC, '\t\tctx = appendHeartbeatMD(ctx, "x-mem-over-limit-sustained", strconv.FormatBool(m.Sustained))\n', '',
     'gRPC の経路が「超え続けている」を落とす'),
    (GRPC, 'strconv.FormatUint(m.OverLimitS, 10)', 'strconv.FormatUint(m.LimitMB, 10)',
     'gRPC の経路が続いた秒数の代わりに上限を送る'),
]

RUN = ('TestReporterCarriesTheSelfMemoryState|TestReporterWithoutTheFuncSendsNothing|'
       'TestHTTPSenderCarriesTheSelfMemoryState|TestHTTPSenderOmitsTheKeysWhenNotReported|'
       'TestGRPCHeartbeatCarriesTheSelfMemoryState|TestGRPCHeartbeatOmitsTheKeysWhenNotReported')

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=['go', 'test', '-count=1', '-run', RUN,
         './internal/heartbeat/', './internal/transport/'],
    cwd='agent',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
