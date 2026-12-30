#!/usr/bin/env python3
"""出荷しているアラートが本当に読まれているか — の判定が骨抜きにされたら。

対象:
  scripts/check_prometheus_rules.py          （配線: 参照⇔マウント、名前の重複）
  server/internal/metrics/alert_rules_contract_test.go （expr の metric が実在するか）
  deploy/prometheus/config/prometheus.yml / deploy/prometheus_alerts.yml / deploy/prometheus/rules/edr-alerts.yml

`deploy/prometheus_alerts.yml` は19本のアラートを持ったまま、コンテナには
マウントされているのに rule_files から消えていました。**ファイルがあることと、
読まれていることは別です。** 外から見ると、書いたアラートは確かにそこにあります。

判定は2箇所に分かれています。配線は Python 側、metric 名は Go 側です。
同じ事実を両方で判定しようとして実際に結論が割れたので、片方を消しました。
なので変異もその線で分けています。

一つだけ、1箇所の変異では殺せないものがあります: main() が problems() の
返り値を無視する、という壊し方です。木がきれいなあいだは問題が0件なので、
無視してもしなくても出力が同じになります。汚した木を渡さないと見分けが
つかないため、check_prometheus_rules_test.py の TestMainActsOnWhatItFound が
collect() を差し替えてそこを見ています。ここではその検査自身を変異させます。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from mutate import Harness  # noqa: E402

CHK = 'scripts/check_prometheus_rules.py'
CHKT = 'scripts/check_prometheus_rules_test.py'
GO = 'server/internal/metrics/alert_rules_contract_test.go'
PROM = 'deploy/prometheus/config/prometheus.yml'
# 2026-11-09 に deploy/prometheus_alerts.yml から移動。単一ファイルの
# bind mount だと中身がコンテナに届かなかった（Docker はファイルを inode で
# 結びつけるため。実測: critical の警報が 20 日間読み込まれていなかった）。
LEGACY = 'deploy/prometheus/rules/edr-infra-alerts.yml'
NEW = 'deploy/prometheus/rules/edr-alerts.yml'
REC = 'deploy/prometheus/rules/edr-recording-rules.yml'
AM = 'deploy/alertmanager/alertmanager.yml'
RB = 'docs/ops/監視ランブック.md'

CASES = [
    # ── 守られている設定そのもの ───────────────────────────────────────────
    (PROM, '  - /etc/prometheus/rules/edr-infra-alerts.yml', '',
     '21本入りのファイルが、また誰にも読まれなくなる'),
    (PROM, '  - /etc/prometheus/rules/edr-alerts.yml',
           '  - /etc/prometheus/rules/nope.yml',
     'rule_files が、何もマウントされていないパスを指す'),
    (NEW, '      - alert: EDRBackgroundComponentFailing',
          '      - alert: EDRAPIHighLatency',
     'アラート名が重複し、片方が静かに消える'),
    (LEGACY, 'increase(edr_alerts_created_total[1h]) > 1000',
             'increase(edr_alerts_invented_total[1h]) > 1000',
     'アラートが、サーバが出していない metric を見る'),
    (NEW, 'edr_background_failures_total', 'edr_background_failures',
     '新しい背景失敗アラートが、存在しない名前を見る'),

    # ── 配線の判定（Python） ───────────────────────────────────────────────
    (CHK, '        if ref not in mounts:', '        if False:',
     '参照されているのにマウントが無い、を言わなくなる'),
    (CHK, '        if container not in referenced:', '        if False:',
     'マウントされているのに参照が無い、を言わなくなる'),
    (CHK, '                if name in seen:', '                if False:',
     'アラート名の重複を言わなくなる'),
    (CHK, '                if key in folded and folded[key][0] != name:',
          '                if False:',
     '大文字小文字だけ違う名前を言わなくなる（2回発火が見えなくなる）'),
    (CHK, "                key = re.sub(r'[^a-z0-9]', '', name.lower())",
          '                key = name',
     '名前を畳まなくなる（完全一致しか見なくなる）'),
    (CHK, '                if key in folded and folded[key][0] != name:',
          '                if key in folded:',
     '完全に同じ名前まで「綴り違い」として報告する'),
    (CHK, "        if not isinstance(doc, dict) or 'groups' not in doc:\n"
          "            continue  # ルールファイルではない",
          "        if not isinstance(doc, dict):\n"
          "            continue  # ルールファイルではない",
     'prometheus.yml 自体を「読まれていないルールファイル」と誤って言う'),
    # `if host.startswith('./'):` を反転させた形に書き換わったので、変異も
    # 反転しています。**意図は同じ** —— 早期 continue を殺すと、名前付き
    # ボリュームがマウント済みルールファイルとして数えられます。
    (CHK, "        if not host.startswith('./'):\n            continue",
          "        if False:\n            continue",
     '名前付きボリュームをマウント済みルールファイルとして数える'),
    (CHK, "    referenced = list(prom.get('rule_files') or [])",
          '    referenced = []',
     '走査が rule_files を読まなくなる'),

    # ── 通知の配線 ─────────────────────────────────────────────────────────
    (PROM, "alerting:\n  alertmanagers:\n    - static_configs:\n"
           "        - targets: ['alertmanager:9093']",
           "# alerting:\n#   alertmanagers:\n#     - static_configs:\n"
           "#         - targets: ['alertmanager:9093']",
     'alerting: がまたコメントに戻る（30本がどこにも届かなくなる）'),
    (AM, "      - api_url_file: /etc/alertmanager/secrets/slack_webhook_url",
         "      - api_url: https://hooks.slack.com/services/T0/B0/XXXX",
     'Slack の webhook をリポジトリに直書きする'),
    (AM, "  receiver: 'edr-email'", "  receiver: 'edr-nonexistent'",
     'route が、定義の無い receiver を指す'),
    (AM, "      - alertname =~ \"EDRHighAPIErrorRate|EDRAPIHighLatency|EDRApiHighRequestRate\"",
         "      - alertname =~ \"EDRApiHighErrorRate|EDRApiHighLatency\"",
     '抑制が、もう存在しないアラート名を指す'),
    (CHK, '        if host not in services:', '        if False:',
     '実体の無い alertmanager を指していても言わなくなる'),
    (CHK, '    for name in sorted(used - receivers):', '    for name in []:',
     '定義の無い receiver を指す route を言わなくなる'),
    (CHK, '    for name in sorted(receivers - used):', '    for name in []:',
     'どこからも使われない receiver を言わなくなる'),
    (CHK, '                if name not in alert_names:', '                if False:',
     '幽霊を指す抑制ルールを言わなくなる'),
    (CHK, '                    if bad in cfg:', '                    if False:',
     '直書きされた秘密を言わなくなる'),
    (CHK, "        for r in node.get('routes') or []:\n"
          "            out.extend(_routes(r))",
          '',
     '入れ子の route をたどらなくなる（critical の振り分けが見えなくなる）'),
    # ★**2026-09-11 に再アンカーしました。** 宛先の検査を「prometheus.yml を
    # 配る compose」ごとに回すようにしたので、main の 1 行が 2 箇所に分かれました。
    # 片方だけを変異させると、もう片方が拾ってしまい生き残ります。
    (CHK, """    for compose, services in sorted(collect_stack_services().items()):
        found += alertmanager_target_problems(am_targets, services, compose)
    # 経路の中身(route/receiver/inhibit)は compose に依らないので 1 回だけ。
    _, _, am_doc, am_names = collect_alerting()
    found += alerting_problems([], [], am_doc, am_names)""",
     '''    for compose, services in sorted(collect_stack_services().items()):
        pass''',
     'main が通知の配線を一切見なくなる'),

    # ── 手順への行き先 ─────────────────────────────────────────────────────
    # 錨は EDRAgentsOffline（端末が来ない）。公開版にも必ず残る規則なので、
    # 公開版の生成（prune-alert-rules.py）が規則を刈っても当たり続ける。
    # 以前の EDRBackupStale はバックアップを同梱しない公開版で刈られる。
    (NEW, '#edragentsoffline"', '#wrong-anchor"',
     'runbook_url が、見出しと違う場所に飛ぶ'),
    (RB, '### EDRAgentsOffline\n', '### EDRAgentsOfflineOld\n',
     '手順の見出しが、アラート名から外れる（リンク先が消える）'),
    (CHK, '        if url and not has:', '        if False:',
     '存在しない手順を指すリンクを言わなくなる'),
    (CHK, '        if has and not url:', '        if False:',
     '手順があるのにリンクが無い、を言わなくなる'),
    (CHK, "        if url and 'wiki.internal' in url:", '        if False:',
     'wiki.internal に戻しても言わなくなる'),
    (CHK, "        if url and has and url.rsplit('#', 1)[-1] != name.lower():",
          '        if False:',
     'アンカーの食い違いを言わなくなる'),
    (CHK, '    for name in sorted(sections - set(alerts)):', '    for name in []:',
     '誰も辿り着かない手順を言わなくなる'),
    (CHK, "    return set(re.findall(r'^### ([A-Za-z][A-Za-z0-9_]*)\\s*$', text, re.M))",
          "    return set(re.findall(r'^### (.+)$', text, re.M))",
     '見出しの取り出しが、アラート名でないものまで拾う'),
    (CHK, '    found += runbook_problems(*collect_runbook())', '',
     'main が手順への行き先を一切見なくなる'),

    # ── 判定を動かす側 ─────────────────────────────────────────────────────
    (CHK, '    if found:', '    if False:',
     'main が、見つけた問題を無視して ok と言う'),
    (CHKT, "    '/etc/prometheus/rules/edr-infra-alerts.yml',\n", '',
     '実物を読んでいることの確認から、21本入りのファイルが抜ける'),
    (CHKT, "REQUIRED_RULE_DOCS = ['edr-infra-alerts.yml', 'edr-alerts.yml']",
           "REQUIRED_RULE_DOCS = []",
     '実物を読んでいることの確認が、何も求めなくなる'),

    # ── metric 名の判定（Go） ──────────────────────────────────────────────
    (GO, '\t\tfilepath.Join(base, "prometheus", "rules", "edr-alerts.yml"),', '',
     'Go の契約が、ルールファイルを1本しか読まなくなる'),
    (GO, '\tfor name := range declaredMetricNames(t) {\n\t\texported[name] = true\n\t}',
         '',
     'ラベルが1つも観測されていない CounterVec が「誰も出していない」に見える'),

    # ── scrape している先の死活（2026-09-14 追加）─────────────────────────
    #
    # **8 つの job のうち 5 つしか覆われていませんでした。** 欠けていたのは
    # ingestion / node / prometheus です。exporter が**最初から居ない**のとは
    # 別の壊れ方で、**居たものが消えると警報は「異常なし」ではなく
    # 評価不能**になります。
    (CHK, '    for job in sorted(jobs - covered):', '    for job in sorted(covered - covered):',
     '覆われていない job を数えなくなる（**抜けがあっても緑**）'),
    (CHK, '    for job in sorted(covered - jobs):', '    for job in sorted(set()):',
     '居ない job を鳴らすルールを見逃す（**一覧が腐っても緑**）'),
    (CHK, chr(92)+'s*=='+chr(92)+'s*0', chr(92)+'s*[=><]+'+chr(92)+'s*0',
     '`up > 0` を死活監視と数える（**条件が逆でも覆いになります**）'),
    # ── 止まったワーカーを鳴らす 2 本（2026-09-14 追加）──────────────────
    #
    # **81 のうち 1 本しか覆われていませんでした。** 丸ごと止まると last_run と
    # last_success が同時に固まるので、既存の 2 本はどちらも沈黙します。
    (NEW, '          and edr_scheduler_runs_total >= 3',
             '          and edr_scheduler_runs_total >= 0',
     '平均が意味を持つ前に判定する（**24h 周期のワーカーが起動直後に誤爆**）'),
    # ★ 見る指標を last_run から last_tick に変えた（2026-09-24）。譲った
    # インスタンスでは last_run が凍り、健全なクラスタで永久に鳴り続けたため。
    (NEW, '        expr: (time() - edr_scheduler_last_tick_timestamp_seconds) > 8 * 24 * 3600',
             '        expr: increase(edr_scheduler_runs_total[26h]) == 0',
     'increase() で測る（**実測で 24h 周期 3 本に誤爆した式**）'),
    (NEW, '            (time() - edr_scheduler_last_tick_timestamp_seconds)',
             '            (time() - edr_scheduler_last_run_timestamp_seconds)',
     '譲った側で凍る指標で沈黙を測る（**健全なクラスタで永久に鳴る**）'),
    (NEW, '> 8 * 24 * 3600', '> 12 * 3600',
     'コード上の最長周期(7日)より短い閾値にする（**健全でも鳴ります**。実際に 26 時間で健全な 2 本が 94 時間鳴り続けました）'),
    (CHK, "    'process_': (None, None),", '',
     '平均周期の材料の出所を消す（**出す側が居なくても通ります**）'),


    # ── アラート → recording rule → 指標（2026-09-15 追加）────────────────
    #
    # **2 つの穴が重なって、1 本のアラートが永久に沈黙していました。**
    # `edr:agents:online_ratio` が存在しない `edr_agents_offline_total` を
    # 参照していて、系列を一度も作れていません。EDRAgentsOffline は端末が
    # 何台落ちても鳴りませんでした。
    #
    # 穴は 2 つ別々です。**片方だけ塞いでも通り抜けます。**
    (REC, 'edr_agents_offline{job="edr-api"}', 'edr_agents_offline_total{job="edr-api"}',
     '欠陥そのものを戻す（**recording rule が実在しない指標を指す**）'),
    (GO, '\t\tfilepath.Join(base, "prometheus", "rules", "edr-recording-rules.yml"),', '',
     '2 段目を読まなくする（**アラートが record 経由だと素通り**）'),
    (GO, 'for _, suf := range []string{"_bucket", "_sum", "_count"} {',
         'for _, suf := range []string{"_total", "_bucket", "_sum", "_count"} {',
     '`_total` を足す許容を戻す（**宣言名から存在しない _total 付きを'
     '実在扱いします**。これが今日の欠陥がすり抜けた真の理由）'),

]

CMD = [sys.executable, '-c',
       'import subprocess,sys;'
       'a=subprocess.run([sys.executable,"scripts/check_prometheus_rules.py"]).returncode;'
       'b=subprocess.run([sys.executable,"scripts/check_prometheus_rules_test.py"]).returncode;'
       'c=subprocess.run(["go","test","-count=1","./internal/metrics/"],cwd="server").returncode;'
       'sys.exit(a or b or c)']

HARNESS = Harness(
    root=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
    cmd=CMD,
    cwd='.',
    # Python 側は構文エラーだけがビルド失敗です。unittest の失敗を
    # Traceback で判定していた頃は、本物の失敗をビルド失敗に数えていました。
    build_markers=('SyntaxError:', 'IndentationError:'),
)

if __name__ == '__main__':
    sys.exit(HARNESS.run(CASES))
