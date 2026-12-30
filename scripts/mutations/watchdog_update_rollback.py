#!/usr/bin/env python3
"""更新を用意して正常終了した新しい版を、ウォッチドッグがクラッシュとして巻き戻さないこと。

対象:
  agent/cmd/watchdog/main.go （shouldRollback と、監督ループでの呼び出し）

2026-10-06、1.4.21 → 1.4.25 で検証端末 2 台（ENDPOINT-01・ENDPOINT-02）とも実測。
入れ替えの約 30 秒後、新しい agent がウォッチドッグの更新を用意して exit 0 した
のを「アップデート後にクラッシュ」と読み、1.4.25 を捨てて 1.4.21 へ戻していた。
同じ終了を改ざん判定（updatePending）は正しく見分けていた。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

M = 'agent/cmd/watchdog/main.go'

CASES = [
    (M, '\tif stagedUpdate && runErr == nil && exitCode == 0 {',
        '\tif false && stagedUpdate && runErr == nil && exitCode == 0 {',
     '更新を用意した終了も巻き戻す（修正前の挙動）'),
    (M, '\tif stagedUpdate && runErr == nil && exitCode == 0 {',
        '\tif stagedUpdate {',
     '印さえあれば、異常終了でも巻き戻さない'),
    (M, '\tif !wasUpdateRun || runDuration >= updateStableThreshold {',
        '\tif runDuration >= updateStableThreshold {',
     '入れ替えていない回でも、早く落ちたら巻き戻す'),
    (M, 'rolledBack := shouldRollback(wasUpdateRun, runDuration, stagedUpdate, exitCode, err)',
        'rolledBack := shouldRollback(wasUpdateRun, runDuration, false, exitCode, err)',
     '監督ループが更新の印を渡さない'),
    (M, 'rolledBack := shouldRollback(wasUpdateRun, runDuration, stagedUpdate, exitCode, err)',
        'rolledBack := wasUpdateRun && runDuration < updateStableThreshold',
     '監督ループが判定関数を通らない（修正前の形）'),
]

RUN = 'TestShouldRollback|TestRollbackIsGuardedByStagedUpdate|TestStagedUpdateIsDistinguishableFromTampering|TestDeathReportIsGuardedByStagedUpdate'

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=['go', 'test', '-count=1', '-run', RUN, './cmd/watchdog/'],
    cwd='agent',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
