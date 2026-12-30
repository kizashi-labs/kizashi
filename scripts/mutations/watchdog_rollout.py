#!/usr/bin/env python3
"""ウォッチドッグの更新が段階配布を通る仕組みが骨抜きにされたら。

対象:
  agent/internal/updater/rollout.go   （サーバへの問い合わせと答えの読み方）
  agent/internal/updater/watchdog.go  （問い合わせの結果に従うこと）
  server/internal/api/handlers/update_handler.go の RolloutCheck

ウォッチドッグの更新は update-check を通らず、署名済みマニフェストを直接読む。
ここが壊れると、カナリアの門を素通りして**ウォッチドッグだけ全台へ同時に
入れ替わる**。外からは何も変わって見えない。

**server の試験は TEST_DATABASE_URL が無いと skip し、変異は SURVIVED になる。**
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

RO = 'agent/internal/updater/rollout.go'
WD = 'agent/internal/updater/watchdog.go'
UPD = 'server/internal/api/handlers/update_handler.go'

CASES = [
    (WD, '\tif !allowed {\n\t\treturn false, nil\n\t}\n',
         '\tif !allowed && false {\n\t\treturn false, nil\n\t}\n',
     '段階配布の答えを無視する（**ウォッチドッグだけ全台へ入れ替わる**）'),
    (RO, '\t\treturn true, nil\n\tdefault:',
         '\t\treturn false, nil\n\tdefault:',
     '段階配布を知らない古いサーバの下で止まる（**新しい agent を入れた瞬間にウォッチドッグの更新が永久に止まる**）'),
    (RO, '\t\treturn false, fmt.Errorf("段階配布の問い合わせ: サーバが %d を返しました", resp.StatusCode)',
         '\t\treturn true, nil',
     '答えられないサーバを「許可」と読む（**門が壊れている間に全台へ出る**）'),
    (RO, '\tif body.Allowed == nil {\n\t\treturn false, fmt.Errorf("段階配布の答えに allowed がありません")\n\t}\n',
         '\tif body.Allowed == nil {\n\t\tt := true\n\t\tbody.Allowed = &t\n\t}\n',
     '別物の 200（プロキシのエラーページなど）を許可と読む'),
    (UPD, '\tc.JSON(http.StatusOK, gin.H{"allowed": r.Allows(agent.Hostname), "stage": r.Stage})',
          '\tc.JSON(http.StatusOK, gin.H{"allowed": r.Allows(agent.Hostname) || true, "stage": r.Stage})',
     'サーバが誰にでも許可する'),
    (UPD, '\t\tr, err = h.rollouts.GetAgentRollout(c.Request.Context(), version)',
          '\t\tr, err = h.rollouts.EnsureAgentRollout(c.Request.Context(), version, h.rolloutStart, h.canaryHosts)',
     '知らない版の段階配布を問い合わせだけで始める'),
    (UPD, '\t\tslog.Error("[update] 段階配布を読めないため、ウォッチドッグの更新を許可しません",\n'
          '\t\t\t"agent_id", agentID, "version", version, "error", err)\n'
          '\t\tc.JSON(http.StatusServiceUnavailable, gin.H{"error": "rollout state unavailable"})',
          '\t\tc.JSON(http.StatusOK, gin.H{"allowed": true, "stage": "unknown"})',
     'サーバが段階配布を読めないときに許可する'),
]

CMD = [sys.executable, '-c',
       'import subprocess,sys;'
       'a=subprocess.run(["go","test","-count=1","./internal/updater/"],cwd="agent").returncode;'
       'b=subprocess.run(["go","test","-count=1","-run","TestRolloutCheck_","./internal/api/handlers/"],cwd="server").returncode;'
       'sys.exit(a or b)']

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=CMD,
    cwd='.',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
