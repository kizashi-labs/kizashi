#!/usr/bin/env python3
"""Are the alert rules we ship actually loaded?

`deploy/prometheus_alerts.yml` は19本のアラートを持ったまま、どこからも
読まれていませんでした。docker-compose はコンテナにマウントしているのに、
prometheus.yml の rule_files からだけ消えていた — 一度「存在しない死んだ
参照」として整理されたときに、マウントの方は残ったためです。

中身は EDRApiDown / PostgresDown / NATSDown / EDRDetectionDown。いちばん
基本的な「落ちている」の検知が、リポジトリを見れば確かにそこにあるのに、
一度も評価されていません。**ファイルがあることと、読まれていることは別です。**

このキャンペーンで何度も出てきた形と同じです。「無い」と「見えていない」
「読まれていない」が、外からは同じ顔をしています。

確かめること:

  1. rule_files が挙げる各パスに、マウントが1つずつあること
  2. prometheus のコンテナにマウントされたルールファイルが、すべて
     rule_files に載っていること
  3. アラート名が重複していないこと（同名は後勝ちで静かに消えます）

expr が実在する metric を指しているかは、ここでは見ません。
`server/internal/metrics/alert_rules_contract_test.go` が同じことを、
実際の /metrics 出力と宣言の両方を見て確かめています。**同じ事実を2箇所で
判定すると、片方だけを直したときに食い違い、どちらが正しいか分からなく
なります** — 実際にこの検査を書いた直後、Go 側と結論が割れました。

`python3 scripts/check_prometheus_rules.py` で走ります。判定そのものは
`scripts/check_prometheus_rules_test.py` が動かします。
"""
from __future__ import annotations

import glob
import os
import posixpath
import re
import sys

import yaml

# **手元（Windows の cp932）でも読める形で出す。** 既定のままだと日本語の
# 書き出しで UnicodeEncodeError になり、**検査の中身ではなく環境のせいで落ちる**
# （通ったのに非ゼロで終わるので「手元で回したら赤だった」と読めてしまう）。
#
# ★**共通モジュールに出せない。** CI は `python3 -I` で流すので、兄弟モジュールの
#   import が通らない（`-I` は `-P` を含む。実測 2026-11-16: ModuleNotFoundError）。
#   この 6 行の重複はそのための形である。まとめないこと。
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# 設定本体も専用のディレクトリに置き、ディレクトリごと配る（P4-25）。
# 以前の `deploy/prometheus.yml` は単一ファイルの mount で、置き換えると
# コンテナに届かなかった。
PROM = os.path.join(ROOT, 'deploy', 'prometheus', 'config', 'prometheus.yml')
PROM_CONTAINER = '/etc/prometheus/config/prometheus.yml'
# 無ければ経路の検査は空の設定を見て ok を返す。main が無いこと自体を指摘する。
AM_PATH = os.path.join(ROOT, 'deploy', 'alertmanager', 'alertmanager.yml')
COMPOSE = os.path.join(ROOT, 'deploy/docker-compose.monitoring.yml')


def load(path):
    with open(path, encoding='utf-8') as f:
        return yaml.safe_load(f)


def prometheus_mounts(compose: dict, base: str = 'deploy') -> dict[str, str]:
    """container path -> repo-relative host path, for the prometheus service.

    `base` は compose ファイルが置かれているディレクトリ（リポジトリ相対）です。
    **同じ `./prometheus.yml` でも、deploy/ の compose と root の compose では
    別のファイルを指します。** root は `./deploy/prometheus.yml` と書くので、
    `deploy/` を決め打ちで前置していたあいだ、root スタックは
    `deploy/deploy/prometheus.yml` という存在しないパスに解決されていました。

    区切りは `/` 固定です。`os.path.join` を使っていたあいだ、この検査は
    Windows でだけ `deploy\\a.yml` を返し、**そこでだけ**単体テストが赤でした
    （CI は Linux なので永久に緑）。返り値は open() に渡すだけなので、
    Windows でも `/` のままで開けます。
    """
    svc = (compose.get('services') or {}).get('prometheus') or {}
    out = {}
    for v in svc.get('volumes', []):
        if not isinstance(v, str) or ':' not in v:
            continue
        parts = v.split(':')
        host, container = parts[0], parts[1]
        if not host.startswith('./'):
            continue
        rel = posixpath.normpath((base + '/' + host[2:]) if base else host[2:])
        # **ディレクトリごとマウントする書き方がある。** root の
        # docker-compose.yml は `./deploy/prometheus/rules` をそのまま配ります。
        # 1 エントリのままだと rule_files の各ファイルが「マウントされていない」
        # と判定され、開こうとして PermissionError になります。中の *.yml に
        # 展開して、ファイル指定と同じ形に揃えます。
        abs_path = os.path.join(ROOT, rel.replace('/', os.sep))
        if os.path.isdir(abs_path):
            for name in sorted(os.listdir(abs_path)):
                if name.endswith(('.yml', '.yaml')):
                    out[container.rstrip('/') + '/' + name] = rel + '/' + name
        else:
            out[container] = rel
    return out


def single_file_rule_mounts(compose: dict, base: str = '',
                            compose_name: str = '?',
                            service: str = 'prometheus') -> list[str]:
    """ルールファイルを「1 ファイルずつ」配っていないこと。

    ★**Docker はファイルの bind mount を inode で結びつける。** ホスト側の
    ファイルが置き換えられると（`git checkout`・`sed -i`・書いて `mv` ——
    どれも新しい inode になる）、**コンテナは古い実体を掴んだまま**になる。
    変えた側からは成功したように見え、コンテナを作り直すまで届かない。

    実測 (2026-11-09、検証EC2): `./deploy/prometheus_alerts.yml` を
    `/etc/prometheus/alerts.yml` へ 1 ファイルで配っていたため、
    コンテナは 2026-09-15 の実体（414 行）を 55 日間掴み続け、ホスト側の
    2026-10-22 の実体（438 行）が届いていなかった。**#1562 が足した
    EDRIngestionPlaintext（severity: critical、「取り込み口が平文で動いて
    います」）は 20 日間、一度も読み込まれていなかった。**

    同じディレクトリの 2 本はずれていなかった —— root の compose が
    `./deploy/prometheus/rules` を**ディレクトリごと**配っていたから。
    **ディレクトリ mount は中のファイルが置き換わっても追随する。**

    だからルールは必ずディレクトリで配る。ここはそれを留める。
    稼働中のずれ自体は `scripts/bind-mount-drift.sh` が測る（こちらは
    静的に「また 1 ファイルずつ配り始めていないか」だけを見る）。
    """
    out: list[str] = []
    # `service` は alertmanager も見る（alertmanager.yml も同じ形でずれる。P4-25）。
    svc = (compose.get('services') or {}).get(service) or {}
    for v in svc.get('volumes', []):
        if not isinstance(v, str) or ':' not in v:
            continue
        parts = v.split(':')
        host, container = parts[0], parts[1]
        if not host.startswith('./'):
            continue
        rel = posixpath.normpath((base + '/' + host[2:]) if base else host[2:])
        abs_path = os.path.join(ROOT, rel.replace('/', os.sep))
        if os.path.isdir(abs_path):
            continue
        if not host.endswith(('.yml', '.yaml')):
            continue
        # prometheus.yml 本体（設定ファイル）も対象にする。以前は「ルールでは
        # ないので」と外していたが、同じ形でずれた（2026-11-12 実測、検証EC2:
        # 作業ツリーを main へ揃えた後もコンテナは古い prometheus.yml を見続け、
        # `/-/reload` では直らなかった）。今は deploy/prometheus/config/ を
        # ディレクトリごと配っている（P4-25）。
        out.append(
            f'{compose_name} が {host} を {container} へ'
            f'**1 ファイルずつ**配っています。'
            f'Docker はファイルを inode で結びつけるので、`git checkout` で'
            f'置き換わるとコンテナは古い実体を掴んだままになります'
            f'（実測: 55 日間届かず、critical の警報が 20 日間読み込まれて'
            f'いませんでした）。ルールは deploy/prometheus/rules/、設定は '
            f'deploy/prometheus/config/・deploy/alertmanager/ に置いて、'
            f'ディレクトリごと配ってください')
    return out


def problems(referenced: list[str], mounts: dict[str, str],
             docs: dict[str, dict],
             compose_name: str = 'docker-compose.monitoring.yml') -> list[str]:
    """The whole rule, as one function over measurements.

    `docs` は host パス -> 読み込んだ YAML。ファイルを読むのは呼び出し側で、
    ここは判定だけです。そうしないと、判定を動かすのに一時ファイルが要ります。

    `compose_name` は判定対象のスタックです。**同じ prometheus.yml を読む
    compose が2つあり、片方だけを見ていたあいだ、もう片方の欠落が見えません
    でした。** 検証EC2（root の docker-compose.yml で動く）はルール 23 本、
    monitoring overlay は 40 本 —— 17 本の差に PostgresDown が入っていました。
    """
    out: list[str] = []

    for ref in referenced:
        if ref not in mounts:
            out.append(
                f'prometheus.yml が {ref} を読もうとしていますが、'
                f'{compose_name} はそこに何もマウントしていません。'
                'そのファイルのルールは、このスタックでは一度も評価されません'
                '（rule_files のパスが無くても Prometheus は**エラーを出しません**）')

    for container, host in mounts.items():
        doc = docs.get(host)
        if not isinstance(doc, dict) or 'groups' not in doc:
            continue  # ルールファイルではない
        if container not in referenced:
            n = sum(len(g.get('rules', [])) for g in doc['groups'])
            out.append(
                f'{host} は {container} にマウントされていますが、'
                f'rule_files に載っていません。{n}本のルールが一度も評価されません')

    seen: dict[str, str] = {}
    # 大文字小文字と区切りを落とした名前。`EDRApiHighLatency` と
    # `EDRAPIHighLatency` は Prometheus にとっては別のアラートなので、
    # 上書きは起きません。**両方とも発火します。**
    #
    # 完全一致だけを見ていたあいだ、この2本は「重複なし」でした。中身は
    # 同じ p95 > 2s / for 5m / severity warning で、違いは `sum by (le)` の
    # 有無だけです。通知を繋いだ瞬間に、1つの事象で2通届きます。
    folded: dict[str, tuple[str, str]] = {}
    for container in referenced:
        host = mounts.get(container)
        doc = docs.get(host) if host else None
        if not isinstance(doc, dict):
            continue
        for g in doc.get('groups', []):
            for r in g.get('rules', []):
                name = r.get('alert')
                if not name:
                    continue
                if name in seen:
                    out.append(
                        f'アラート名 {name} が {seen[name]} と {host} の両方にあります。'
                        'Prometheus は同名を静かに上書きします')
                seen[name] = host
                key = re.sub(r'[^a-z0-9]', '', name.lower())
                if key in folded and folded[key][0] != name:
                    other, ohost = folded[key]
                    out.append(
                        f'アラート名 {other} ({ohost}) と {name} ({host}) が'
                        '大文字小文字の違いだけです。Prometheus は別物として扱うので、'
                        '同じ事象で2回通知されます')
                folded[key] = (name, host)
    return sorted(set(out))


# ── 通知の配線 ───────────────────────────────────────────────────────────────
#
# ルールが読まれることと、発火が誰かに届くことは別です。alerting: が
# コメントのままだったあいだ、30本は評価され、発火し、Prometheus の画面に
# 赤く出て、そこで終わっていました。**「マウントされているが読まれない」と
# 同じ形が、1段上でもう一度ありました。**
#
# ここで見るのは、実際に走らせなくても分かることだけです。Alertmanager の
# スキーマそのもの（フィールド名が v0.27 に合っているか）は起動しないと
# 分からないので、**見ていません。**

def _matcher_names(matchers) -> list[str]:
    """`alertname = "X"` / `alertname =~ "A|B"` から実名だけを取り出す。

    正規表現の実体（`.*` を含むもの）は名前として扱いません。当てずっぽうで
    「存在しない」と言うより、見ないほうがましです。
    """
    out = []
    for m in matchers or []:
        if not isinstance(m, str):
            continue
        mo = re.match(r'\s*alertname\s*(=~|=)\s*"(.*)"\s*$', m)
        if not mo:
            continue
        op, val = mo.groups()
        for part in (val.split('|') if op == '=~' else [val]):
            if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', part):
                out.append(part)
    return out


def _routes(node) -> list[dict]:
    out = []
    if isinstance(node, dict):
        out.append(node)
        for r in node.get('routes') or []:
            out.extend(_routes(r))
    return out


def alertmanager_target_problems(targets: list[str], services: list[str],
                                 compose: str) -> list[str]:
    """Does the compose that runs Prometheus also run its alertmanager?

    ★**この検査は 1 つの compose しか見ていませんでした（2026-09-11 実測）。**

    同じファイルの `PROMETHEUS_STACKS` は「prometheus.yml を配る compose は
    2 つある」と明記していて、ルール搭載の側は両方を見ています。**宛先の側は
    deploy/docker-compose.monitoring.yml だけを見ていました。** エラー文にも
    その名前が直書きされていました。

    取りこぼしていたのは、**実際に稼働している方**です:

        com.docker.compose.project.config_files
          = /home/ubuntu/edr-platform/docker-compose.yml
        docker-compose.yml の alertmanager 定義          : 0 箇所
        deploy/docker-compose.monitoring.yml の定義      : 14 箇所

    結果として、発火した 33 本がすべて `lookup alertmanager ... server
    misbehaving` で捨てられていました。**Prometheus の /api/v1/alertmanagers は
    「登録済み」を返すので、外形は正常です。**

    `PROMETHEUS_STACKS` のコメントが理由まで書いています ——「exporter が片方に
    しか無ければ、もう片方の構成では同じルールが沈黙します」。**その理屈は
    alertmanager にもそのまま当てはまります。** 適用されたのが exporter の側
    だけでした。**範囲を半分だけ広げた検査は、広げた側について正しく、
    残りについて何も言いません。**
    """
    out: list[str] = []
    for t in targets:
        host = t.split(':')[0]
        if host not in services:
            out.append(
                f'prometheus.yml が alertmanager として {t} を指していますが、'
                f'{compose} に {host} サービスがありません。'
                '発火しても誰にも届きません')
    return sorted(set(out))


def alerting_problems(targets: list[str], services: list[str],
                      am: dict, alert_names: set[str]) -> list[str]:
    """Is the notification path wired to something that exists?"""
    out: list[str] = alertmanager_target_problems(
        targets, services, 'docker-compose.monitoring.yml')

    if not isinstance(am, dict) or not am:
        return sorted(set(out))

    receivers = {r.get('name') for r in (am.get('receivers') or []) if r.get('name')}
    routes = _routes(am.get('route') or {})
    used = {r.get('receiver') for r in routes if r.get('receiver')}

    for name in sorted(used - receivers):
        out.append(f'route が receiver {name} を指していますが、定義がありません')
    for name in sorted(receivers - used):
        out.append(
            f'receiver {name} はどの route からも使われていません。'
            '書いてあるのに、そこへは何も送られません')

    # inhibit_rules がアラート名を挙げているなら、その名前が実在すること。
    # 名前を変えると抑制は黙って効かなくなります — 抑制が外れたことは、
    # 通知が増えるまで誰も気づきません。
    for rule in am.get('inhibit_rules') or []:
        for side in ('source_matchers', 'target_matchers'):
            for name in _matcher_names(rule.get(side)):
                if name not in alert_names:
                    out.append(
                        f'inhibit_rules の {side} が {name} を挙げていますが、'
                        'そのアラートは存在しません。抑制は黙って効かなくなります')

    # 秘密が直書きされていないこと。*_file で読む前提です。
    # auth_password は警報メールの SMTP のパスワード（2026-12-04、台帳 P1-20）。
    inline = {'api_url': 'api_url_file', 'routing_key': 'routing_key_file',
              'service_key': 'service_key_file',
              'auth_password': 'auth_password_file'}
    for r in am.get('receivers') or []:
        for key, cfgs in r.items():
            if not isinstance(cfgs, list):
                continue
            for cfg in cfgs:
                if not isinstance(cfg, dict):
                    continue
                for bad, good in inline.items():
                    if bad in cfg:
                        out.append(
                            f'receiver {r.get("name")} が {bad} を直接書いています。'
                            f'{good} を使ってください。リポジトリに秘密が入ります')
    return sorted(set(out))


def _rule_docs(mounts: dict[str, str]) -> dict[str, dict]:
    docs: dict[str, dict] = {}
    for host in mounts.values():
        path = os.path.join(ROOT, host)
        if not os.path.exists(path):
            continue
        try:
            docs[host] = load(path)
        except yaml.YAMLError:
            docs[host] = {}
    return docs


# ── 手順への行き先 ───────────────────────────────────────────────────────────
#
# Slack と PagerDuty の本文は runbook_url を出します。この値が壊れていても、
# 壊れていることが分かるのは**障害の最中に開いた人**です。
#
# 直す前の実測: 12本が https://wiki.internal/... を指していて、そのホストは
# リポジトリのどこにも定義がありません。うち7本は**手順そのものが存在しません**
# でした。逆に、手順が書いてあるのにリンクが無いアラートが4本。さらに、
# アラート名の見出しが4つ、実在しないアラート宛てに書かれていました
# （EDRDatabaseDown / EDRDetectionEngineDown / EDRDetectionConsumerLag は
# 改名前の名前、EDRCertificateExpiry は作られなかったアラート）。
#
# **指す側と指される側が、両方向にずれていました。**

RUNBOOK_DOC = 'docs/ops/監視ランブック.md'


def runbook_sections(text: str) -> set[str]:
    """アラート名の形をした `### 見出し`。"""
    return set(re.findall(r'^### ([A-Za-z][A-Za-z0-9_]*)\s*$', text, re.M))


def runbook_problems(alerts: dict[str, str | None],
                     sections: set[str]) -> list[str]:
    """`alerts` は アラート名 -> runbook_url (無ければ None)。"""
    out: list[str] = []
    for name, url in sorted(alerts.items()):
        has = name in sections
        if url and not has:
            out.append(
                f'{name} の runbook_url が指す手順がありません。'
                f'{RUNBOOK_DOC} に "### {name}" を書くか、リンクを外してください。'
                '障害の最中に開いて初めて分かります')
        if has and not url:
            out.append(
                f'{name} の手順は書いてあるのに runbook_url がありません。'
                '通知を受け取った人はそこへ辿り着けません')
        if url and 'wiki.internal' in url:
            out.append(
                f'{name} の runbook_url が wiki.internal を指しています。'
                'このホストはこのリポジトリのどこにも定義がありません')
        if url and has and url.rsplit('#', 1)[-1] != name.lower():
            out.append(
                f'{name} の runbook_url のアンカーが見出しと一致しません。'
                'ページは開きますが、別の場所に飛びます')
    for name in sorted(sections - set(alerts)):
        out.append(
            f'{RUNBOOK_DOC} に "### {name}" がありますが、'
            'その名前のアラートはありません。誰も辿り着かない手順です')
    return sorted(set(out))


def collect_runbook():
    text = ''
    path = os.path.join(ROOT, RUNBOOK_DOC)
    if os.path.exists(path):
        with open(path, encoding='utf-8') as f:
            text = f.read()
    alerts: dict[str, str | None] = {}
    for doc in _rule_docs(prometheus_mounts(load(COMPOSE))).values():
        if not isinstance(doc, dict):
            continue
        for g in doc.get('groups') or []:
            for r in g.get('rules') or []:
                if r.get('alert'):
                    alerts[r['alert']] = (r.get('annotations') or {}).get('runbook_url')
    return alerts, runbook_sections(text)


# ── 材料の出所 ───────────────────────────────────────────────────────────────
#
# ルールが読み込まれても、expr が名指す metric を誰も出していなければ、その
# ルールは永久に沈黙します。**沈黙は「健全」と同じ顔をしています** —— 赤も
# 出ず、ログも出ず、既存の検査（マウント・rule_files・名前重複）も緑です。
#
# 2026-09-05 時点で、そうなっていたものが2本ありました:
#
#   EDRDiskSpaceLow    node_filesystem_* を見るが、prometheus.yml に job 'node'
#                      が無い。node-exporter は monitoring compose に定義だけ
#                      あって、誰も scrape していなかった。
#   EDRNATSQueueDepth  nats_consumer_num_pending —— **その名前の metric は
#                      どの exporter も出しません**（実測。正しくは
#                      jetstream_consumer_num_pending）。しかも job 'nats' の
#                      向き先 nats:8222/metrics は NATS 標準では 404 で、
#                      Prometheus 形式に変換する exporter が居なかった。
#
# 検証EC2 はディスク枯渇で SSH ごと落ちたことがあり、NATS コンシューマラグは
# 「DBルールが鳴らない」を診断するたびに参照する常習の故障点です。**どちらも、
# それを見張るはずの規則が構造的に沈黙していました。**
#
# ここで見るのは配線だけです —— job ラベルが scrape 設定に実在するか、非 edr_
# の metric を出す exporter が実際に配備されているか。`edr_*` が本当に登録・
# 出力されるかは server/internal/metrics/alert_rules_contract_test.go が
# 実レジストリを見て判定します。**同じ事実を2箇所で判定しない**という、この
# ファイル冒頭の方針をそのまま守っています。

# metric の接頭辞 -> (必要な scrape job, compose に居るべき image / None)
#
# **知らない接頭辞はエラーにします。** 「たぶん誰かが出しているのだろう」で
# 通すと、まさに上の2本と同じ見逃し方をします。新しい exporter を足すときは、
# ここに1行足すのが手順です。
EXPORTERS: dict[str, tuple[str | None, str | None]] = {
    'node_': ('node', 'prom/node-exporter'),
    # 反映状態のずれの検査（scripts/drift-textfile.sh、deploy/drift-check/）が
    # node-exporter の textfile に書く系列。サーバのバイナリは出さないので `edr_` を
    # 名乗らない（alert_rules_contract_test.go は `edr_*` を metrics.go と突き合わせる）。
    'kizashi_drift_': ('node', 'prom/node-exporter'),
    # ビルドキャッシュの剪定（scripts/build-cache-prune.sh、
    # deploy/build-cache-prune/）が同じ textfile ディレクトリに書く系列。
    # `kizashi_drift_` と同じ理由で `edr_` を名乗らない。
    'kizashi_build_cache_': ('node', 'prom/node-exporter'),
    # 古いイメージの片付け（scripts/ec2-image-prune.sh、deploy/image-prune/）。
    # 同じ textfile ディレクトリに書くので出所も同じ。
    'kizashi_image_prune_': ('node', 'prom/node-exporter'),
    # Prometheus が置かれた設定を読んでいるか（scripts/prometheus-reload.sh、
    # deploy/prometheus-reload/）。同じ textfile ディレクトリに書くので出所も同じ。
    'kizashi_prom_reload_': ('node', 'prom/node-exporter'),
    'gnatsd_': ('nats', 'natsio/prometheus-nats-exporter'),
    'jetstream_': ('nats', 'natsio/prometheus-nats-exporter'),
    'pg_': ('postgres', 'prometheuscommunity/postgres-exporter'),
    # ★**`'http_'` は外しました（2026-09-12）。**
    #
    # 「promhttp の既定系列。出すのは api 自身」と書いてありましたが、
    # **api が出しているのは `edr_http_*` で、素の `http_*` ではありません**
    # （`metrics.go:40` の `Name: "edr_http_requests_total"`、実機でも
    # `edr_http_requests_total 3564`）。
    #
    # この 1 行が誤字を正当化していました。**アラート 3 本と記録ルール 4 本、
    # Grafana 1 枚、ランブック 10 箇所が `http_requests_total` を見ており、
    # 一致する系列が存在しないので永久に沈黙していました** ——
    # API のエラー率とレイテンシという、いちばん基本的な警報です。
    #
    # Go 側の契約 (`alert_rules_contract_test.go`) は `edr_` 接頭辞しか
    # 走査しないので、**この誤字は原理的に見えませんでした。** 出所の表から
    # 外したことで、素の `http_` が再び現れたらここが「出所が分かりません」と
    # 言います。
    # Prometheus が自分で合成する系列。job は問いません。
    'up': (None, None),
    # ★**通知の経路そのものを測る系列（2026-09-11 追加）。**
    #
    # `prometheus_notifications_*` は Prometheus 自身が出します（exporter は
    # ありません）。**「Alertmanager へ投函しようとして失敗した回数」**で、
    # 2026-09-11 に 20,402 件まで積み上がっていたのがこれです（#1128 / #1132）。
    #
    'prometheus_': ('prometheus', None),
    # ★**`alertmanager_` を足しました（2026-09-24）。**
    #
    # 以前ここには「どのルールも使っていないので足さない、使うときに足せ」と
    # 書いてありました。そのとおりに足します —— `EDRAlertDeliveryFailing` が
    # `alertmanager_notifications_failed_total` を読みます。
    #
    # **この系列は「合図を出す側」だけが居て「読む側」が居ませんでした。**
    # docker-compose.monitoring.yml の entrypoint が
    # 「webhook の失敗が増えることが armed でない合図です」と書いていた一方、
    # その系列を見るルールが 1 つも無く、検証 EC2 では 13,402 件まで積んで
    # いました（2026-09-24 実測。Prometheus には届いており up{job=
    # "alertmanager"}=1、誰も見ていないだけ）。
    'alertmanager_': ('alertmanager', 'prom/alertmanager'),
    # ★**Go の runtime が出す既定の系列（2026-09-14 追加）。**
    #
    # `process_start_time_seconds` はプロセスの起動時刻で、exporter ではなく
    # api / detection 自身が出します。**ワーカーの平均周期を出すのに使います**
    # —— 周期は設定で変わるため（実測: ticker の引数の約半分が構造体
    # フィールド）、静的な表に書くと必ず実物とずれます。
    # 「起動してからの時間 ÷ 回った回数」なら、その場の実値から出ます。
    'process_': (None, None),
}

# PromQL の予約語。metric 名として数えません。
_PROMQL_KEYWORDS = {
    'by', 'without', 'on', 'ignoring', 'group_left', 'group_right',
    'offset', 'bool', 'and', 'or', 'unless', 'start', 'end', 'inf', 'nan',
}


def metric_names(expr: str) -> set[str]:
    """expr が名指す metric（ラベル名・関数名・予約語を除く）。"""
    s = re.sub(r'\{[^}]*\}', ' ', expr)           # ラベルセレクタ
    s = re.sub(r'\[[^\]]*\]', ' ', s)             # レンジセレクタ
    s = re.sub(r'\b(?:by|without|on|ignoring|group_left|group_right)\s*\([^)]*\)',
               ' ', s)                            # グルーピング句のラベル
    # **期間リテラルを先に落とす。** 下の数値除去は `24h` の `24` だけを消すので、
    # 残った `h` を metric 名として数えてしまう。`offset` は予約語として除いて
    # あるのに、**その引数が metric に化けていた。** レンジセレクタ (`[5m]`) は
    # 上で消えるため、この形は `offset` / `@` でしか出ない。
    #
    # 実測 (2026-09-16): `… offset 24h` を使う最初のルールを足したところ
    # 「EDRCurateInertRulesRising が使う h の出所が分かりません」で落ちた。
    # **走査が入力を読み違えていて、正しいルールを拒んでいた。**
    s = re.sub(r'\b\d+(?:ms|[smhdwy])(?:\d+(?:ms|[smhdwy]))*\b', ' ', s)
    s = re.sub(r'\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b', ' ', s)  # 数値（1e9 の e 対策）
    out = set()
    for m in re.finditer(r'[a-zA-Z_:][a-zA-Z0-9_:]*', s):
        if re.match(r'\s*\(', s[m.end():]):       # 関数
            continue
        if m.group(0) in _PROMQL_KEYWORDS:
            continue
        out.add(m.group(0))
    return out


def job_labels(expr: str) -> set[str]:
    """`job="x"` / `job=~"a|b"` が名指す job 名。

    否定（`!=` / `!~`）は「その job 以外」なので、存在を要求しません。
    """
    out = set()
    for op, val in re.findall(r'job\s*(=~|!~|!=|=)\s*"([^"]*)"', expr):
        if op in ('!=', '!~'):
            continue
        for part in val.split('|'):
            part = part.strip()
            if part and re.fullmatch(r'[A-Za-z0-9_-]+', part):
                out.add(part)
    return out


def exporter_problems(rules: list[tuple[str, str]], jobs: set[str],
                      stacks: dict[str, list[str]]) -> list[str]:
    """配線の判定。

    `rules` は (アラート名, expr)、`jobs` は prometheus.yml の job_name、
    `stacks` は「その prometheus.yml を読む compose」-> そこに並ぶ image。
    """
    out: list[str] = []
    for name, expr in rules:
        for job in job_labels(expr):
            if job not in jobs:
                out.append(
                    f'{name} は job="{job}" を指していますが、prometheus.yml に'
                    'その job_name がありません。一致する系列が存在せず、'
                    '発火しません')
        for metric in metric_names(expr):
            if metric.startswith('edr_') or metric.startswith('edr:'):
                continue  # Go 側の契約テストの担当
            key = next((k for k in EXPORTERS if metric.startswith(k)), None)
            if key is None:
                out.append(
                    f'{name} が使う {metric} の出所が分かりません。'
                    'EXPORTERS に接頭辞と出所を足してください'
                    '（出す側が居ないなら、このルールは永久に沈黙します）')
                continue
            need_job, need_image = EXPORTERS[key]
            if need_job and need_job not in jobs:
                out.append(
                    f'{name} が使う {metric} は job "{need_job}" が出しますが、'
                    'prometheus.yml にその job_name がありません')
            if need_image:
                for compose, images in sorted(stacks.items()):
                    if not any(need_image in i for i in images):
                        out.append(
                            f'{name} が使う {metric} の出所 {need_image} が '
                            f'{compose} にありません。この構成では系列が'
                            '存在しません')
    return sorted(set(out))


# ── textfile で出す指標（kizashi_*）は、名前ごと書き手と突き合わせる ──────
#
# EXPORTERS（上）は**接頭辞**で出所を見る。だから接頭辞が合っていれば
# `kizashi_build_cache_bytez` のような**接尾辞の綴り違いは通る** ——
# 名前が存在しないので、その警報は永久に沈黙する。
#
# `edr_*` の側は alert_rules_contract_test.go が metrics.go と名前ごと
# 突き合わせているが、`kizashi_*` は Go が出さない（シェルが node-exporter の
# textfile に書く）ので、あちらの走査には入らない。ここで埋める。
#
# **実測 (2026-11-24)**: この検査を書いた時点で、警報が名指す `kizashi_*` は
# 15 件、書き手が見つからないものは 0 件だった（誤検知なしで入れられた）。
#
# ★**注記の行は書き手として数えない。** 同じ日、`scripts/tests/build-cache-prune.sh`
# の 3 件が `# HELP kizashi_…_skipped 1 if …` という注記に当たって、**値を一度も
# 測らずに通っていた**。「文字列がどこかにあれば満たされる」検査は、ここでも
# 同じように壊れる（CLAUDE.md の走査ゲートの注意と同じ形）。
TEXTFILE_METRIC_PREFIX = 'kizashi_'
TEXTFILE_WRITER_GLOBS = ('scripts/*.sh', 'server/**/*.go')
# `# HELP <名前> …` / `# TYPE <名前> …`（Prometheus の注記）を落とすための形。
_HELP_OR_TYPE = re.compile(r'#\s*(?:HELP|TYPE)\s+kizashi_[a-z0-9_]+')


def _textfile_writers() -> dict[str, set[str]]:
    """textfile に書く側が**注記以外の行で**名乗っている指標名。"""
    out: dict[str, set[str]] = {}
    pat = re.compile(r'\b' + TEXTFILE_METRIC_PREFIX + r'[a-z0-9_]+')
    for pattern in TEXTFILE_WRITER_GLOBS:
        for path in glob.glob(os.path.join(ROOT, pattern), recursive=True):
            names: set[str] = set()
            try:
                text = open(path, encoding='utf-8', errors='replace').read()
            except OSError:
                continue
            for line in text.splitlines():
                stripped = line.lstrip()
                if stripped.startswith('#') or stripped.startswith('//'):
                    continue          # ★ソースの注記は数えない
                # ★**`# HELP` / `# TYPE` の行も数えない。** これは Prometheus の
                # 注記で、`echo "# HELP kizashi_x 1 if …"` の形で出るので
                # **行頭は echo** になり、上の判定では落ちない。値を出す行が
                # 無くても名前が在ることになり、検査が空振りする。
                #
                # **実測 (2026-11-24)**: 最初の実装はここを落としていて、
                # 値を出す `echo` を消しても緑のままだった（この検査が防ごうと
                # している空振りを、この検査自身がやっていた）。
                line = _HELP_OR_TYPE.sub(' ', line)
                names |= set(pat.findall(line))
            if names:
                out[os.path.relpath(path, ROOT)] = names
    return out


def textfile_metric_problems(rules: list[tuple[str, str]],
                             writers: dict[str, set[str]] | None = None
                             ) -> list[str]:
    """警報が名指す kizashi_* に、名前ごと一致する書き手が居ること。"""
    if writers is None:
        writers = _textfile_writers()
    known: set[str] = set()
    for names in writers.values():
        known |= names
    out: list[str] = []
    seen: set[str] = set()
    for name, expr in rules:
        for metric in metric_names(expr):
            if not metric.startswith(TEXTFILE_METRIC_PREFIX) or metric in seen:
                continue
            seen.add(metric)
            if metric not in known:
                out.append(
                    f'{name} が使う {metric} を書いている所がありません。'
                    '接頭辞だけ合っていても、名前が無ければその警報は永久に'
                    '沈黙します（textfile に出す側の綴りを確かめてください。'
                    '注記の行は書き手として数えません）')
    return out


def _compose_images(doc: dict) -> list[str]:
    return [svc['image'] for svc in (doc.get('services') or {}).values()
            if isinstance(svc, dict) and isinstance(svc.get('image'), str)]


def _mounts_this_prometheus_config(compose_path: str, doc: dict) -> bool:
    """この compose の prometheus が、PROM を設定として読むか。

    パスは compose のあるディレクトリから解決します。root は
    `./deploy/prometheus/config`、monitoring は `./prometheus/config` と書いていて、
    **文字列としては一致しません。** ディレクトリ mount は中のファイルに展開して
    （`prometheus_mounts` と同じ形）、`--config.file` が指すパスの実体を見ます。
    """
    svc = (doc.get('services') or {}).get('prometheus')
    if not isinstance(svc, dict):
        return False
    cmd = svc.get('command') or []
    if isinstance(cmd, str):
        cmd = cmd.split()
    cfg = None
    for a in cmd:
        if isinstance(a, str) and a.startswith('--config.file='):
            cfg = a.split('=', 1)[1]
    if cfg is None:
        return False
    rel_dir = os.path.relpath(os.path.dirname(compose_path), ROOT)
    base = '' if rel_dir == '.' else rel_dir.replace(os.sep, '/')
    host = prometheus_mounts(doc, base).get(cfg)
    if host is None:
        return False
    return (os.path.normpath(os.path.join(ROOT, host.replace('/', os.sep)))
            == os.path.normpath(PROM))


# この prometheus.yml を読む compose。**2つあります。** root の
# docker-compose.yml も deploy/prometheus.yml を配るので、exporter が片方に
# しか無ければ、もう片方の構成では同じルールが沈黙します。
PROMETHEUS_STACKS = ('docker-compose.yml', 'deploy/docker-compose.monitoring.yml')


def collect_exporters():
    """Read what the wiring check needs off disk."""
    prom = load(PROM)
    jobs = {sc.get('job_name') for sc in (prom.get('scrape_configs') or [])
            if isinstance(sc, dict) and sc.get('job_name')}
    rules: list[tuple[str, str]] = []
    for doc in _rule_docs(prometheus_mounts(load(COMPOSE))).values():
        if not isinstance(doc, dict):
            continue
        for g in doc.get('groups') or []:
            for r in g.get('rules') or []:
                expr = r.get('expr')
                if r.get('alert') and isinstance(expr, str):
                    rules.append((r['alert'], expr))
    stacks: dict[str, list[str]] = {}
    for rel in PROMETHEUS_STACKS:
        path = os.path.join(ROOT, rel)
        if not os.path.exists(path):
            continue
        doc = load(path) or {}
        if _mounts_this_prometheus_config(path, doc):
            stacks[rel] = _compose_images(doc)
    return rules, jobs, stacks


def collect_stacks():
    """Read the same, **for every stack that runs this prometheus.yml**.

    返すのは compose の相対パス -> (referenced, mounts, docs)。

    片方だけを見ていたあいだ、root の docker-compose.yml が
    `/etc/prometheus/alerts.yml` を配っていないことは、どの検査にも
    映りませんでした。**Prometheus は rule_files のパスが無くても
    エラーを出さず、黙って 0 本読みます。** 検証EC2 で実測するまで、
    17 本が「在るのに読まれていない」状態でした。
    """
    prom = load(PROM)
    referenced = list(prom.get('rule_files') or [])
    out: dict[str, tuple[list[str], dict[str, str], dict[str, dict]]] = {}
    for rel in PROMETHEUS_STACKS:
        path = os.path.join(ROOT, rel)
        if not os.path.exists(path):
            continue
        doc = load(path) or {}
        if not _mounts_this_prometheus_config(path, doc):
            continue
        base = posixpath.dirname(rel)
        mounts = prometheus_mounts(doc, base)
        out[rel] = (referenced, mounts, _rule_docs(mounts))
    return out


def collect_stack_services() -> dict[str, list[str]]:
    """compose の相対パス -> その compose が定義するサービス名。

    `collect_stacks()` を呼ばずに自分で読みます。あちらは prometheus.yml を
    配っているスタックだけに絞り込みますが、**ここで見たいのは「Prometheus を
    動かす compose が alertmanager も動かすか」**なので、絞り込みの条件が
    同じである必要があります —— つまり同じ絞り込みを使います。
    """
    out: dict[str, list[str]] = {}
    prom_cfg = load(PROM)
    del prom_cfg  # 読めることだけ確かめる（壊れていれば load が投げる）
    for rel in PROMETHEUS_STACKS:
        path = os.path.join(ROOT, rel)
        if not os.path.exists(path):
            continue
        doc = load(path) or {}
        if not _mounts_this_prometheus_config(path, doc):
            continue
        out[rel] = list((doc.get('services') or {}).keys())
    return out


def collect_alerting():
    """Read what the notification path needs off disk."""
    prom = load(PROM)
    targets: list[str] = []
    for am in (prom.get('alerting') or {}).get('alertmanagers') or []:
        for sc in am.get('static_configs') or []:
            targets.extend(sc.get('targets') or [])
    services = list((load(COMPOSE).get('services') or {}).keys())
    am_path = AM_PATH
    am_doc: dict = {}
    if os.path.exists(am_path):
        try:
            am_doc = load(am_path) or {}
        except yaml.YAMLError:
            am_doc = {}
    # ルール名は自分で読みます。collect() を呼ぶと、片方を差し替えたときに
    # もう片方も一緒に動いてしまい、**合成入力の検査に実物が混ざります。**
    # 実際に混ざって、きれいな合成木の検査が落ちました。
    names: set[str] = set()
    docs = _rule_docs(prometheus_mounts(load(COMPOSE)))
    for doc in docs.values():
        if not isinstance(doc, dict):
            continue
        for g in doc.get('groups') or []:
            for r in g.get('rules') or []:
                if r.get('alert'):
                    names.add(r['alert'])
    return targets, services, am_doc, names


def _alert_count(referenced, mounts, docs) -> int:
    return sum(
        len([r for r in g.get('rules', []) if r.get('alert')])
        for container in referenced
        for g in (docs.get(mounts.get(container, ''), {}) or {}).get('groups', [])
    )


# ── scrape している先の死活 ──────────────────────────────────────────────
#
# **実測 (2026-09-14): prometheus.yml の 8 つの job のうち、停止を鳴らせるのは
# 5 つだけでした。** 欠けていたのは ingestion / node / prometheus です。
#
# 見落としの形が厄介です。**exporter が最初から居ない**のは
# `exporter_problems` が拾いますが、これは**居たものが途中で居なくなる**方で、
# そのとき警報は「異常なし」ではなく**評価されなくなります**:
#
#     node が落ちる → node_filesystem_* の系列が消える
#                   → EDRDiskSpaceLow は 0 件を返す（＝鳴らない）
#                   → 「空きがある」と区別が付かない
#
# ingestion は製品の入口（agent からの mTLS gRPC）で、止まればイベントは
# 1 件も入りません。`EDRNoEventsIngested` は間接的に気づけますが、1 時間窓で、
# 原因が入口の死か agent 側かを区別しません。
#
# **新しい job を足した人が、この検査で気づけるようにするのが目的です。**
# 本数の上限ではなく「一覧との突き合わせ」なので、増やしても勝手には緑に
# なりません。
_UP_ALERT = re.compile(r'\bup\s*\{[^}]*\bjob\s*=\s*.([a-zA-Z0-9_-]+).[^}]*\}\s*==\s*0')


def scrape_target_problems(jobs, rules):
    """scrape している job で、停止を鳴らすルールが無いものを返す。"""
    covered = set()
    for _, expr in rules:
        covered.update(_UP_ALERT.findall(expr))
    out = []
    for job in sorted(jobs - covered):
        out.append(
            f'prometheus.yml は job="{job}" を scrape していますが、'
            f'up{{job="{job}"}} == 0 のアラートがありません。'
            '**止まったことに誰も気づけません** —— その job が出す指標を使う'
            'ルールは、異常なしではなく評価不能になります')
    # 逆向き。**一覧が腐らないように**、居ない job を鳴らすルールも落とします。
    for job in sorted(covered - jobs):
        out.append(
            f'up{{job="{job}"}} == 0 のアラートがありますが、prometheus.yml に'
            f'その job_name がありません。永久に沈黙します')
    return out


def main() -> int:
    found: list[str] = []
    stacks = collect_stacks()
    for compose, (referenced, mounts, docs) in sorted(stacks.items()):
        found += problems(referenced, mounts, docs, compose)
    # ルールを 1 ファイルずつ配り始めていないか（inode のずれを作らない）。
    for rel in PROMETHEUS_STACKS:
        path = os.path.join(ROOT, rel)
        if not os.path.exists(path):
            continue
        doc = load(path) or {}
        for service in ('prometheus', 'alertmanager'):
            found += single_file_rule_mounts(doc, posixpath.dirname(rel), rel,
                                            service)
    # ★**宛先は「Prometheus を動かす compose」ごとに見ます。**
    # 1 つだけ見ていたあいだ、実際に稼働している root の docker-compose.yml に
    # alertmanager が無いことは、どの検査にも映りませんでした。
    if not os.path.exists(AM_PATH):
        found.append(f'{os.path.relpath(AM_PATH, ROOT)} がありません。通知の経路'
                     '（route/receiver/inhibit）を何も検査できていません')
    am_targets = collect_alerting()[0]
    for compose, services in sorted(collect_stack_services().items()):
        found += alertmanager_target_problems(am_targets, services, compose)
    # 経路の中身(route/receiver/inhibit)は compose に依らないので 1 回だけ。
    _, _, am_doc, am_names = collect_alerting()
    found += alerting_problems([], [], am_doc, am_names)
    found += runbook_problems(*collect_runbook())
    found += exporter_problems(*collect_exporters())
    # 接頭辞ではなく**名前ごと**の突き合わせ（接尾辞の綴り違いを拾う）。
    found += textfile_metric_problems(collect_exporters()[0])
    # scrape 先の死活。**exporter が居ないことの検査とは別**です ——
    # あちらは「最初から居ない」、こちらは「居たものが消えたときに気づけるか」。
    _rules, _jobs, _ = collect_exporters()
    found += scrape_target_problems(_jobs, _rules)
    if found:
        print('見つかった問題:')
        for p in found:
            print(f'  - {p}')
        return 1
    # スタックごとに本数を出します。**同じ数になっていることが要点**です ——
    # 数が割れていたら、どちらかのスタックで一部が評価されていません。
    for compose, (referenced, mounts, docs) in sorted(stacks.items()):
        print(f'ok — {compose}: 参照 {len(referenced)} ファイル、'
              f'アラート {_alert_count(referenced, mounts, docs)} 本、'
              'すべてマウント済みで名前の重複なし')
    return 0


if __name__ == '__main__':
    sys.exit(main())
