#!/usr/bin/env python3
"""端末ごとの健全性（リリース後の後退の検知）の判定が骨抜きにされたら。

対象:
  deploy/prometheus/rules/edr-alerts.yml の edr_endpoint_health（判定）
  server/internal/scheduler/endpoint_health.go（材料の書き出し）
  server/internal/store/endpoint_health.go（材料の読み取り）

2026-09-29 の 1.4.20 で、RHEL 機の 3 時間の途絶と Windows のファイル監視の
全停止が、**どちらもサーバの外形を正常に保ったまま**起きた。ここの検査が
見るのは「その 2 つが鳴ること」と「普段は鳴らないこと」の両方で、閾値を
1 つ動かすだけでどちらかが崩れる。

**store の変異は TEST_DATABASE_URL が無いと SURVIVED になる**（DB 付きの
試験が skip するため）。それは「殺せない」ではなく「走らせていない」。
TimescaleDB の試験用 DB を用意して回すこと（events_hourly が要る）。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

RULES = 'deploy/prometheus/rules/edr-alerts.yml'
PUB = 'server/internal/scheduler/endpoint_health.go'
SQL = 'server/internal/store/endpoint_health.go'

CASES = [
    # ── 判定（promtool） ──────────────────────────────────────────────────
    (RULES, 'edr_endpoint_events_baseline_min{job="edr-api"}[3d]) >= 30\n',
            'edr_endpoint_events_baseline_min{job="edr-api"}[3d]) >= 30000\n',
     '0 件になった種別を鳴らさない（**1.4.20 の file 停止が黙る**）'),
    (RULES, '          edr_endpoint_events_recent{job="edr-api"} == 0\n',
            '          edr_endpoint_events_recent{job="edr-api"} >= 0\n',
     '0 件でなくても鳴る（**健全な端末の全種別が鳴る**）'),
    (RULES, '          edr_endpoint_events_recent{job="edr-api"} == 0\n'
            '            and on (hostname)\n'
            '          (time() - edr_endpoint_last_seen_timestamp_seconds{job="edr-api"}) < 600\n',
            '          edr_endpoint_events_recent{job="edr-api"} == 0\n',
     '端末ごと黙ったときに全種別が「0 件」として一斉に鳴る（受信途絶と区別できない）'),
    (RULES, '          max_over_time(edr_endpoint_events_baseline_min{job="edr-api"}[3d]) >= 30\n',
            '          edr_endpoint_events_baseline_min{job="edr-api"} >= 30\n',
     '基準を覚えない（**後退が 1 日続くと黙って解ける**）'),
    (RULES, '            < 0.1 * max_over_time(',
            '            < 0.2 * max_over_time(',
     '減少の閾値を緩める（1 割以上残っている種別で鳴る）'),
    (RULES, 'edr_endpoint_events_baseline_min{job="edr-api"}[3d]) >= 300\n',
            'edr_endpoint_events_baseline_min{job="edr-api"}[3d]) >= 100\n',
     '小さい種別の 1 割割れで鳴る（**活動で動く auth が誤報する**）'),
    (RULES, '(edr_endpoint_last_seen_timestamp_seconds{job="edr-api"}) > 600\n',
            '(edr_endpoint_last_seen_timestamp_seconds{job="edr-api"}) > 60000\n',
     '受信途絶を鳴らさない（**RHEL 機の 3 時間が黙る**）'),
    (RULES, '          absent(edr_endpoint_health_window_end_timestamp_seconds{job="edr-api"})\n'
            '            and on ()\n'
            '          edr_active_agents{job="edr-api"} > 0\n',
            '          absent(edr_endpoint_health_window_end_timestamp_seconds{job="edr-api"})\n',
     '端末の居ない新規の設置で「材料が無い」が鳴り続ける'),
    (RULES, 'edr_endpoint_health_window_end_timestamp_seconds{job="edr-api"} > 4 * 3600',
            'edr_endpoint_health_window_end_timestamp_seconds{job="edr-api"} > 40 * 3600',
     '材料が古びても鳴らない（refresh が止まると古い数字が「正常」に見え続ける）'),

    # ── 材料の書き出し（Go、DB 不要） ─────────────────────────────────────
    (PUB, '\t\tif v.BaselineDays >= store.EndpointHealthMinBaselineDays {',
          '\t\tif v.BaselineDays >= 0 {',
     '基準日の足りない組も出す（登録したばかりの端末が誤報する）'),
    (PUB, '\tmetrics.EndpointLastSeen.Reset()\n', '',
     '前の回の系列を消さない（**読めなかった回に古い最終受信が残り、全端末が「黙った」に見える**）'),
    (PUB, '\tif h.WindowEnd.IsZero() {\n\t\treturn\n\t}\n', '',
     '集計が無いのに件数を出す（全種別 0 件に読まれる）'),

    # ── 材料の読み取り（SQL、DB 必須） ────────────────────────────────────
    (SQL, 'SELECT a.id, l.host FROM agents a JOIN live l ON l.host = lower(a.hostname)',
          'SELECT a.id, l.host FROM agents a JOIN live l ON l.host = a.hostname',
     '大文字のホスト名の行の履歴を落とす（**ID が変わった端末の比較相手が消える**）'),
    (SQL, '\t\t\t  JOIN up u ON u.host = p.host\n',
          '\t\t\t  JOIN (SELECT DISTINCT host, g AS d FROM counts, generate_series(1, 7) AS g) u\n'
          '\t\t\t    ON u.host = p.host\n',
     '端末ごと止まっていた日を 0 件として基準に混ぜる（最小値が 0 になり何も比べられない）'),
    (SQL, '\t\t\t       MIN(n) AS lowest,', '\t\t\t       MAX(n) AS lowest,',
     '最小値でなく最大値を基準にする（ある日だけ多い日が基準になる）'),
    (SQL, "\t\t WHERE status NOT IN ('inactive', 'deleted')\n\t\t   AND last_seen IS NOT NULL\n",
          "\t\t WHERE last_seen IS NOT NULL\n",
     '退役・削除した端末を数える（**永久に鳴り続けるアラート**）'),
]

# Windows では PATH の `bash` が WSL の bash.exe（System32）に当たり、起動に
# 失敗してベースラインから赤くなる（実測）。Git Bash があればそれを使う。
BASH = next((p for p in (os.environ.get('MUTATE_BASH'),
                         os.path.join(os.environ.get('ProgramFiles', 'C:' + os.sep + 'Program Files'), 'Git', 'bin', 'bash.exe'))
             if p and os.path.exists(p)), 'bash')

CMD = [sys.executable, '-c',
       'import subprocess,sys;'
       f'a=subprocess.run([{BASH!r},"scripts/check-prometheus-rule-tests.sh"]).returncode;'
       'b=subprocess.run(["go","test","-count=1","-run",'
       '"TestPublishEndpointHealth|TestEndpointHealthGroupsByHostAndComparesSameWindow",'
       '"./internal/scheduler/","./internal/store/"],cwd="server").returncode;'
       # 2 は「promtool を走らせられなかった」。変異を殺したことにしない
       # （[build failed] はハーネスが NOT-A-KILL と読む印）。
       'print("[build failed] promtool を走らせられませんでした") if a==2 else None;'
       'sys.exit(a or b)']

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=CMD,
    cwd='.',
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
