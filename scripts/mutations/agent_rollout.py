#!/usr/bin/env python3
"""エージェント更新の段階配布（migration 505）の門が骨抜きにされたら。

対象:
  server/internal/api/handlers/update_handler.go   （update-check の門）
  server/internal/api/handlers/agent_rollout_handler.go （運用者の操作）
  server/internal/store/agent_rollouts.go          （対象判定・段の移り方）
  deploy/prometheus/rules/edr-alerts.yml の edr_agent_rollout

2026-09-29 の 1.4.20 は全端末へ同時に届き、後退が 2 件出た。門が壊れると、
**外から見ると何も変わらない**（全台に配る = 門が無かった頃と同じ振る舞い）。
だから壊して落ちることを確かめる。

**handlers の試験は TEST_DATABASE_URL が無いと skip し、変異は SURVIVED になる。**
それは「殺せない」ではなく「走らせていない」。

置いていない変異: main.go の既定（AGENT_ROLLOUT_START の既定を all に変える）。
main は試験から呼べないので、この仕様書では殺せない。起動時のログ
（「カナリアの端末が指定されていません」）と EDRAgentRolloutNoCanaryHosts が
代わりに見ている。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

UPD = 'server/internal/api/handlers/update_handler.go'
ADM = 'server/internal/api/handlers/agent_rollout_handler.go'
ST = 'server/internal/store/agent_rollouts.go'
RULES = 'deploy/prometheus/rules/edr-alerts.yml'

CASES = [
    # ── update-check の門 ─────────────────────────────────────────────────
    (UPD, '\t\tif !r.Allows(agent.Hostname) {', '\t\tif false {',
     '門を外す（**全端末に配る＝1.4.20 の状態に戻る**）'),
    (UPD, '\t\t\tc.JSON(http.StatusServiceUnavailable, gin.H{"error": "rollout state unavailable"})',
          '\t\t\tc.JSON(http.StatusOK, gin.H{"up_to_date": true})',
     '段階配布を読めないときに「最新です」と答える（**門が壊れている間、全端末が黙って止まる**）'),

    # ── 対象判定と段の移り方 ─────────────────────────────────────────────
    (ST, '\t\th := strings.ToLower(strings.TrimSpace(hostname))',
         '\t\th := hostname',
     '端末の名乗るホスト名を揃えない（**大文字で名乗る Windows がカナリアから漏れる**）'),
    (ST, '\t\t\t\treturn true\n\t\t\t}\n\t\t}\n\t\treturn false\n\tdefault:',
         '\t\t\t\treturn true\n\t\t\t}\n\t\t}\n\t\treturn true\n\tdefault:',
     'カナリアの段で誰にでも配る'),
    (ST, '\t\tON CONFLICT (version) DO NOTHING`,',
         '\t\tON CONFLICT (version) DO UPDATE SET stage = EXCLUDED.stage`,',
     'api の作り直しで段を既定へ巻き戻す（**人が昇格・停止した判断が消える**）'),
    (ST, '\tRolloutAll:    {RolloutHalted},',
         '\tRolloutAll:    {RolloutHalted, RolloutCanary},',
     '全台に出した版をカナリアへ戻せる（届いた端末は戻らないのに、戻ったように見える）'),

    # ── 運用者の操作 ─────────────────────────────────────────────────────
    (ADM, '\tif stage == store.RolloutHalted && strings.TrimSpace(req.Reason) == "" {',
          '\tif false {',
     '理由なしで止められる（後から止めた理由を誰も辿れない）'),
    (ADM, '\t// 版は必ず名指しさせる。',
          '\treq.Version = h.latestVersion\n\t// 版は必ず名指しさせる。',
     '版の名指しを省略させる（**見ていない版を昇格させる**）'),

    # ── 押し忘れと、誰にも届かない状態を鳴らすルール ─────────────────────
    (RULES, '(edr_agent_rollout_canary_hosts{job="edr-api",stage="canary"}) == 0\n',
            '(edr_agent_rollout_canary_hosts{job="edr-api",stage="canary"}) == 1\n',
     'カナリアが 0 台でも鳴らない（**新しい版が誰にも届かないまま黙る**）'),
    (RULES, 'stage="canary"}) > 24 * 3600',
            'stage="canary"}) > 240 * 3600',
     'カナリアのまま放置されても鳴らない'),
    (RULES, '          and on (version)\n'
            '          max by (version) (edr_agent_rollout_canary_hosts{job="edr-api",stage="canary"}) > 0\n',
            '',
     'カナリアが 0 台のときに 2 本同時に鳴る（原因が 1 つなのに 2 通）'),
]

_PROM = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                     'deploy', 'prometheus')

CMD = [sys.executable, '-c',
       'import subprocess,sys;'
       f'a=subprocess.run(["docker","run","--rm","-v",{(_PROM + ":/p:ro")!r},"-w","/p/tests",'
       '"--entrypoint","promtool","prom/prometheus:v2.52.0","test","rules","agent-rollout.test.yml"]).returncode;'
       'b=subprocess.run(["go","test","-count=1","-run",'
       '"TestUpdateCheck_|TestAgentRolloutAdmin_|TestAgentRolloutAllows|TestParseRolloutHosts",'
       '"./internal/api/handlers/","./internal/store/"],cwd="server").returncode;'
       # docker が起動しない（125）は promtool の判定ではない
       'print("[build failed] promtool を走らせられませんでした") if a==125 else None;'
       'sys.exit(a or b)']

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=CMD,
    cwd='.',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
