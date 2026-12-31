#!/usr/bin/env python3
"""Drive the prometheus-rule check directly.

木がきれいな状態では、判定はどの肯定側の分岐にも入りません。見つけるものが
無い走査と、どこも見ていない走査は、出力が同じです。

`python3 scripts/check_prometheus_rules_test.py` で走ります。
"""
from __future__ import annotations

import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import check_prometheus_rules  # noqa: E402
from check_prometheus_rules import (  # noqa: E402
    _matcher_names, alerting_problems, collect_alerting,
    collect_exporters, collect_runbook, exporter_problems, job_labels,
    scrape_target_problems,
    metric_names, problems, prometheus_mounts, runbook_problems,
    runbook_sections,
    textfile_metric_problems, _textfile_writers,
)

RULES = {'groups': [{'name': 'g', 'rules': [
    {'alert': 'A', 'expr': 'edr_thing_total > 0'},
]}]}


class TestTheRuleFires(unittest.TestCase):
    def test_clean(self):
        self.assertEqual(
            problems(['/c/a.yml'], {'/c/a.yml': 'deploy/a.yml'},
                     {'deploy/a.yml': RULES}),
            [])

    def test_referenced_but_not_mounted(self):
        """**Prometheus は落ちません。** rule_files のパスが無くても
        エラーを出さず、黙って 0 本読みます。検証EC2 はそれで 17 本を
        取りこぼしていました（root の docker-compose.yml が
        /etc/prometheus/alerts.yml を配っていなかった）。文言が
        「起動時に失敗します」だったので、**この検査は起きていない事故を
        説明していました。**"""
        found = problems(['/c/missing.yml'], {}, {})
        self.assertEqual(len(found), 1)
        self.assertIn('一度も評価されません', found[0])
        self.assertIn('docker-compose.monitoring.yml', found[0])

    def test_the_message_names_the_stack_it_checked(self):
        """同じ prometheus.yml を読む compose が2つあるので、どちらの話かが
        分からないと直せません。"""
        found = problems(['/c/missing.yml'], {}, {}, 'docker-compose.yml')
        self.assertIn('docker-compose.yml', found[0])
        self.assertNotIn('monitoring', found[0])

    def test_mounted_but_not_referenced(self):
        """prometheus_alerts.yml がこれでした。19本が一度も評価されません。"""
        found = problems([], {'/c/a.yml': 'deploy/a.yml'},
                         {'deploy/a.yml': RULES})
        self.assertEqual(len(found), 1)
        self.assertIn('一度も評価されません', found[0])
        self.assertIn('1本', found[0])

    def test_a_mounted_non_rule_file_is_not_a_problem(self):
        """prometheus.yml 自体もマウントされています。ルールではありません。"""
        self.assertEqual(
            problems([], {'/c/prometheus.yml': 'deploy/prometheus.yml'},
                     {'deploy/prometheus.yml': {'scrape_configs': []}}),
            [])

    def test_names_differing_only_in_case(self):
        """EDRApiHighLatency と EDRAPIHighLatency が実際にこれでした。

        完全一致しか見ていないと「重複なし」です。Prometheus も別物として
        扱うので上書きは起きず、**両方が発火します。** 通知を繋いだ瞬間に、
        1つの事象で2通届きます。
        """
        other = {'groups': [{'name': 'g2', 'rules': [
            {'alert': 'a', 'expr': 'edr_thing_total > 1'},
        ]}]}
        found = problems(['/c/a.yml', '/c/b.yml'],
                         {'/c/a.yml': 'deploy/a.yml', '/c/b.yml': 'deploy/b.yml'},
                         {'deploy/a.yml': RULES, 'deploy/b.yml': other})
        self.assertEqual(len(found), 1)
        self.assertIn('大文字小文字の違いだけ', found[0])

    def test_the_same_name_twice_is_not_reported_as_a_case_clash(self):
        """完全一致は「上書き」で、綴り違いは「2回発火」です。別の問題なので
        別の文言で出ます。同じ名前を両方で報告すると、読んだ人はどちらが
        起きているのか分かりません。"""
        found = problems(['/c/a.yml', '/c/b.yml'],
                         {'/c/a.yml': 'deploy/a.yml', '/c/b.yml': 'deploy/b.yml'},
                         {'deploy/a.yml': RULES, 'deploy/b.yml': RULES})
        self.assertEqual(len(found), 1)
        self.assertIn('静かに上書き', found[0])

    def test_duplicate_alert_names(self):
        dup = {'groups': [{'name': 'g2', 'rules': [{'alert': 'A', 'expr': 'edr_thing_total > 1'}]}]}
        found = problems(['/c/a.yml', '/c/b.yml'],
                         {'/c/a.yml': 'deploy/a.yml', '/c/b.yml': 'deploy/b.yml'},
                         {'deploy/a.yml': RULES, 'deploy/b.yml': dup})
        self.assertEqual(len(found), 1)
        self.assertIn('静かに上書き', found[0])


class TestMounts(unittest.TestCase):
    def test_reads_the_prometheus_service_only(self):
        compose = {'services': {
            'prometheus': {'volumes': ['./a.yml:/c/a.yml:ro']},
            'grafana': {'volumes': ['./b.yml:/c/b.yml:ro']},
        }}
        self.assertEqual(prometheus_mounts(compose), {'/c/a.yml': 'deploy/a.yml'})

    def test_named_volumes_are_ignored(self):
        compose = {'services': {'prometheus': {'volumes': ['prometheus_data:/prometheus']}}}
        self.assertEqual(prometheus_mounts(compose), {})


class TestBothStacksAreChecked(unittest.TestCase):
    """同じ `deploy/prometheus.yml` を読む compose は2つあります。

    片方（monitoring overlay）だけを見ていたあいだ、root の
    docker-compose.yml が `/etc/prometheus/alerts.yml` を配っていないことは
    どの検査にも映りませんでした。検証EC2 で実測してはじめて、ロードされて
    いるルールが 23 本（overlay は 40 本）だと分かりました。
    """

    def test_it_finds_both_stacks(self):
        stacks = check_prometheus_rules.collect_stacks()
        self.assertEqual(set(stacks),
                         {'docker-compose.yml',
                          'deploy/docker-compose.monitoring.yml'})

    def test_both_stacks_load_the_same_rules(self):
        """**本数が割れていたら、どちらかで一部が評価されていません。**"""
        counts = {
            name: check_prometheus_rules._alert_count(*data)
            for name, data in check_prometheus_rules.collect_stacks().items()
        }
        self.assertEqual(len(set(counts.values())), 1, counts)
        self.assertGreater(min(counts.values()), 25, counts)

    def test_a_directory_mount_expands_to_its_files(self):
        """root の compose は `./deploy/prometheus/rules` をディレクトリごと
        配ります。1エントリのままだと rule_files の各ファイルが
        「マウントされていない」と判定され、開こうとして落ちます。"""
        compose = {'services': {'prometheus': {'volumes': [
            './prometheus/rules:/etc/prometheus/rules:ro']}}}
        mounts = prometheus_mounts(compose)
        self.assertIn('/etc/prometheus/rules/edr-alerts.yml', mounts)
        self.assertEqual(mounts['/etc/prometheus/rules/edr-alerts.yml'],
                         'deploy/prometheus/rules/edr-alerts.yml')

    def test_the_base_directory_decides_what_a_relative_path_means(self):
        """`./deploy/prometheus.yml`（root）と `./prometheus.yml`（overlay）は
        同じファイルです。`deploy/` を決め打ちしていたあいだ、root 側は
        `deploy/deploy/prometheus.yml` に解決されていました。"""
        compose = {'services': {'prometheus': {'volumes': [
            './deploy/prometheus.yml:/etc/prometheus/prometheus.yml:ro']}}}
        self.assertEqual(prometheus_mounts(compose, ''),
                         {'/etc/prometheus/prometheus.yml': 'deploy/prometheus.yml'})


class TestMainActsOnWhatItFound(unittest.TestCase):
    """判定が問題を返しても、main がそれを無視したら出力は「ok」です。

    木がきれいなあいだ、この2つは見分けがつきません。問題が0件なら、
    無視する実装も無視しない実装も同じ0を返すからです。汚した木を
    渡さないと確かめられません。
    """

    def _main_with(self, referenced, mounts, docs):
        # 通知側も一緒に差し替えます。片方だけだと、合成の木を渡したつもりで
        # 実物の alertmanager.yml が混ざります。実際に混ざって、きれいな木の
        # 検査が落ちました。**「渡したもので判定している」つもりが、
        # 半分は実物でした。**
        real = check_prometheus_rules.collect_stacks
        real_alerting = check_prometheus_rules.collect_alerting
        real_runbook = check_prometheus_rules.collect_runbook
        check_prometheus_rules.collect_stacks = lambda: {
            'docker-compose.yml': (referenced, mounts, docs)}
        check_prometheus_rules.collect_alerting = lambda: ([], [], {}, set())
        check_prometheus_rules.collect_runbook = lambda: ({}, set())
        try:
            return check_prometheus_rules.main()
        finally:
            check_prometheus_rules.collect_stacks = real
            check_prometheus_rules.collect_alerting = real_alerting
            check_prometheus_rules.collect_runbook = real_runbook

    def test_a_problem_fails(self):
        self.assertEqual(self._main_with(['/c/missing.yml'], {}, {}), 1)

    def test_a_clean_tree_passes(self):
        self.assertEqual(
            self._main_with(['/c/a.yml'], {'/c/a.yml': 'deploy/a.yml'},
                            {'deploy/a.yml': RULES}),
            0)

    def test_a_runbook_problem_also_fails(self):
        """手順への行き先の判定を main が呼んでいること。呼ばなくても、
        木がきれいなあいだは 0 のままです。"""
        real = check_prometheus_rules.collect_stacks
        real_alerting = check_prometheus_rules.collect_alerting
        real_runbook = check_prometheus_rules.collect_runbook
        check_prometheus_rules.collect_stacks = lambda: {'docker-compose.yml': (
            ['/c/a.yml'], {'/c/a.yml': 'deploy/a.yml'}, {'deploy/a.yml': RULES})}
        check_prometheus_rules.collect_alerting = lambda: ([], [], {}, set())
        # 手順の無いところへリンクしている状態。
        check_prometheus_rules.collect_runbook = lambda: ({'A': 'http://x#a'}, set())
        try:
            self.assertEqual(check_prometheus_rules.main(), 1)
        finally:
            check_prometheus_rules.collect_stacks = real
            check_prometheus_rules.collect_alerting = real_alerting
            check_prometheus_rules.collect_runbook = real_runbook

    def test_an_alerting_problem_also_fails(self):
        """通知側の判定を main が呼んでいること。

        呼ばなくても、木がきれいなあいだは 0 のままです。**足した判定を
        main から外す変更が、変異で生き残りました。** ルールの側だけを
        汚しても捕まりません。汚すのは通知の側です。
        """
        real = check_prometheus_rules.collect_stacks
        real_alerting = check_prometheus_rules.collect_alerting
        real_services = check_prometheus_rules.collect_stack_services
        check_prometheus_rules.collect_stacks = lambda: {'docker-compose.yml': (
            ['/c/a.yml'], {'/c/a.yml': 'deploy/a.yml'}, {'deploy/a.yml': RULES})}
        # alertmanager を指しているのに、そのサービスが無い状態。
        check_prometheus_rules.collect_alerting = lambda: (
            ['alertmanager:9093'], ['prometheus'], {}, set())
        # ★**2026-09-11: サービス一覧の出どころが移りました。**
        # 宛先の検査は「prometheus.yml を配る compose」ごとに回すように
        # なったので、合成入力もスタック単位で渡します。ここを実物のまま
        # にすると、**合成木の検査に実物が混ざり**、本物の compose に
        # alertmanager があるせいで 0 が返ります（実際そうなりました）。
        # 固定している中身は変わりません —— main から宛先の判定を外す変異は、
        # いまも 0 を返して落ちます。
        check_prometheus_rules.collect_stack_services = lambda: {
            'docker-compose.yml': ['prometheus']}
        try:
            self.assertEqual(check_prometheus_rules.main(), 1)
        finally:
            check_prometheus_rules.collect_stacks = real
            check_prometheus_rules.collect_alerting = real_alerting
            check_prometheus_rules.collect_stack_services = real_services


# prometheus.yml が読むと言っていなければならないルールファイル。
#
# 一覧にしてあるのは、逆向きに確かめるためです。assertIn を並べると、
# 1行消すだけでその確認は消え、木がきれいなあいだは誰も気づけません
# — 実際、この検査を変異させたらそれが生き残りました。
REQUIRED_RULE_FILES = [
    '/etc/prometheus/rules/edr-infra-alerts.yml',
    '/etc/prometheus/rules/edr-alerts.yml',
    '/etc/prometheus/rules/edr-recording-rules.yml',
]

REQUIRED_RULE_DOCS = ['edr-infra-alerts.yml', 'edr-alerts.yml']


def missing_from(haystacks, required):
    return [r for r in required if not any(r in h for h in haystacks)]


class TestTheRealTree(unittest.TestCase):
    """走査が本物の設定に届いていること。合成入力だけだと、実物を1つも
    読んでいない判定でも全部通ります。"""

    def test_it_reads_the_actual_files(self):
        """**スタックごとに**確かめます。片方だけ見ていたあいだ、root の
        docker-compose.yml が alerts.yml を配っていないことが映りません
        でした。"""
        stacks = check_prometheus_rules.collect_stacks()
        self.assertTrue(stacks)
        for name, (referenced, _mounts, docs) in stacks.items():
            self.assertEqual(missing_from(referenced, REQUIRED_RULE_FILES), [],
                             name)
            self.assertEqual(missing_from(docs, REQUIRED_RULE_DOCS), [], name)

    def test_the_required_lists_are_not_hollow(self):
        """一覧が空や短くなっていたら、上の確認は何でも通ります。

        求める答えをここに書き下しているのは、`missing_from([], LIST) ==
        LIST` だと一覧が空でも通ってしまうためです。**一覧そのものを
        期待値に使うと、一覧を消す変更を捕まえられません。**
        """
        self.assertEqual(missing_from([], REQUIRED_RULE_FILES), [
            '/etc/prometheus/rules/edr-infra-alerts.yml',
            '/etc/prometheus/rules/edr-alerts.yml',
            '/etc/prometheus/rules/edr-recording-rules.yml',
        ])
        self.assertEqual(
            missing_from(['/etc/prometheus/rules/edr-infra-alerts.yml'], REQUIRED_RULE_FILES), [
                '/etc/prometheus/rules/edr-alerts.yml',
                '/etc/prometheus/rules/edr-recording-rules.yml',
            ])
        self.assertEqual(missing_from([], REQUIRED_RULE_DOCS),
                         ['edr-infra-alerts.yml', 'edr-alerts.yml'])


MIN_AM = {'route': {'receiver': 'a'}, 'receivers': [{'name': 'a'}]}


class TestTheAlertingRuleFires(unittest.TestCase):
    """通知の配線。ルールが読まれることと、発火が届くことは別です。

    alerting: がコメントのままだったあいだ、30本は評価され、発火し、
    Prometheus の画面に赤く出て、そこで終わっていました。
    「マウントされているが読まれない」と同じ形が、1段上にありました。
    """

    def test_clean(self):
        self.assertEqual(
            alerting_problems(['alertmanager:9093'], ['alertmanager'], MIN_AM, set()),
            [])

    def test_target_with_no_service(self):
        """これが直前の状態でした（サービスが無く、参照もコメント）。"""
        found = alerting_problems(['alertmanager:9093'], ['prometheus'], {}, set())
        self.assertEqual(len(found), 1)
        self.assertIn('誰にも届きません', found[0])

    def test_route_points_at_a_missing_receiver(self):
        found = alerting_problems([], [], {'route': {'receiver': 'nope'},
                                           'receivers': []}, set())
        self.assertEqual(len(found), 1)
        self.assertIn('定義がありません', found[0])

    def test_a_receiver_nobody_routes_to(self):
        """書いてあるのに何も送られない receiver。設定を読んだ人は
        「PagerDuty に出る」と思います。"""
        found = alerting_problems([], [], {'route': {'receiver': 'a'},
                                           'receivers': [{'name': 'a'}, {'name': 'b'}]},
                                  set())
        self.assertEqual(len(found), 1)
        self.assertIn('どの route からも使われていません', found[0])

    def test_a_nested_route_counts_as_using_a_receiver(self):
        """critical の振り分けは route.routes[] の中にあります。入れ子を
        たどらないと、実際に使っている receiver を「死んでいる」と言います。"""
        am = {'route': {'receiver': 'a', 'routes': [{'receiver': 'b'}]},
              'receivers': [{'name': 'a'}, {'name': 'b'}]}
        self.assertEqual(alerting_problems([], [], am, set()), [])

    def test_inhibit_naming_an_alert_that_does_not_exist(self):
        """アラート名を変えると、抑制は黙って効かなくなります。効かなく
        なったことは、通知が増えるまで誰も気づきません。"""
        am = dict(MIN_AM, inhibit_rules=[
            {'source_matchers': ['alertname = "Gone"'], 'target_matchers': []}])
        found = alerting_problems([], [], am, {'Real'})
        self.assertEqual(len(found), 1)
        self.assertIn('抑制は黙って効かなくなります', found[0])

    def test_inhibit_naming_alerts_that_exist(self):
        am = dict(MIN_AM, inhibit_rules=[
            {'source_matchers': ['alertname = "Real"'],
             'target_matchers': ['alertname =~ "Other|Third"']}])
        self.assertEqual(
            alerting_problems([], [], am, {'Real', 'Other', 'Third'}), [])

    def test_an_inlined_secret(self):
        am = {'route': {'receiver': 'a'}, 'receivers': [
            {'name': 'a', 'slack_configs': [{'api_url': 'https://hooks.slack.com/x'}]}]}
        found = alerting_problems([], [], am, set())
        self.assertEqual(len(found), 1)
        self.assertIn('リポジトリに秘密が入ります', found[0])

    def test_the_file_reference_form_is_fine(self):
        am = {'route': {'receiver': 'a'}, 'receivers': [
            {'name': 'a', 'slack_configs': [{'api_url_file': '/run/secrets/x'}]}]}
        self.assertEqual(alerting_problems([], [], am, set()), [])

    def test_no_alertmanager_config_is_not_a_crash(self):
        """設定ファイルがまだ無い状態でも、判定は落ちないこと。"""
        self.assertEqual(alerting_problems([], [], {}, set()), [])


class TestMatcherNames(unittest.TestCase):
    """正規表現の実体を名前として扱わないこと。当てずっぽうで
    「存在しない」と言うより、見ないほうがましです。"""

    def test_it_reads_names_and_skips_patterns(self):
        for text, want in [
            ('alertname = "X"', ['X']),
            ('alertname =~ "A|B"', ['A', 'B']),
            ('alertname =~ "EDRConsumerLag.*"', []),
            ('severity = "critical"', []),
            ('not a matcher', []),
        ]:
            self.assertEqual(_matcher_names([text]), want, text)


class TestTheRealAlertingTree(unittest.TestCase):
    """合成入力だけだと、実物を1つも読んでいない判定でも全部通ります。"""

    def test_it_reads_the_actual_wiring(self):
        targets, services, am, names = collect_alerting()
        self.assertIn('alertmanager:9093', targets)
        self.assertIn('alertmanager', services)
        self.assertIn('edr-slack', [r.get('name') for r in am.get('receivers', [])])
        self.assertIn('edr-email', [r.get('name') for r in am.get('receivers', [])])
        self.assertGreater(len(am.get('inhibit_rules', [])), 0)
        self.assertGreater(len(names), 20)


class TestTheRunbookRuleFires(unittest.TestCase):
    """通知が指す手順が、実在すること。

    直す前の実測: 12本が wiki.internal を指し（このリポジトリのどこにも
    定義が無いホスト）、うち7本は**手順そのものが存在しません**でした。
    逆に手順があるのにリンクの無いアラートが4本、実在しないアラート宛ての
    手順が4つ。**指す側と指される側が、両方向にずれていました。**
    """

    def test_clean(self):
        self.assertEqual(runbook_problems({'A': 'http://x#a'}, {'A'}), [])

    def test_a_link_to_a_procedure_that_does_not_exist(self):
        found = runbook_problems({'A': 'http://x#a'}, set())
        self.assertEqual(len(found), 1)
        self.assertIn('障害の最中に開いて初めて分かります', found[0])

    def test_a_procedure_with_no_link(self):
        found = runbook_problems({'A': None}, {'A'})
        self.assertEqual(len(found), 1)
        self.assertIn('そこへ辿り着けません', found[0])

    def test_the_placeholder_host(self):
        found = runbook_problems({'A': 'https://wiki.internal/runbooks/a#a'}, {'A'})
        self.assertEqual(len(found), 1)
        self.assertIn('wiki.internal', found[0])

    def test_an_anchor_that_points_elsewhere(self):
        """ページは開きます。開いた先が違うだけです — 障害の最中に。"""
        found = runbook_problems({'A': 'http://x#somewhere-else'}, {'A'})
        self.assertEqual(len(found), 1)
        self.assertIn('別の場所に飛びます', found[0])

    def test_a_procedure_for_an_alert_that_does_not_exist(self):
        """EDRDatabaseDown / EDRDetectionEngineDown / EDRDetectionConsumerLag が
        これでした。改名前の名前のまま残り、誰も辿り着けません。"""
        found = runbook_problems({}, {'Ghost'})
        self.assertEqual(len(found), 1)
        self.assertIn('誰も辿り着かない手順です', found[0])

    def test_an_alert_with_neither_is_not_a_problem(self):
        """手順が無く、リンクも無いのは、ずれてはいません。"""
        self.assertEqual(runbook_problems({'A': None}, set()), [])

    def test_headings_that_are_not_alert_names_are_ignored(self):
        text = ('### EDRAgentsOffline\n'
                '### 証明書の期限（Prometheus のアラートではありません）\n'
                '### ダッシュボード一覧\n')
        self.assertEqual(runbook_sections(text), {'EDRAgentsOffline'})


STACKS = {'docker-compose.yml': ['prom/node-exporter:v1.7.0',
                                 'natsio/prometheus-nats-exporter:0.15.0',
                                 'quay.io/prometheuscommunity/postgres-exporter:v0.15.0']}
JOBS = {'edr-api', 'node', 'nats', 'postgres'}


class TestTheMetricExtractor(unittest.TestCase):
    """PromQL から metric 名だけを取り出せること。

    ラベル名や関数名を metric と数えると、EXPORTERS に載っていない名前として
    **本物の欠陥と同じ文言で**偽陽性が出ます。判定が信用されなくなる形なので、
    ここは分けて留めます。
    """

    def test_labels_and_functions_are_not_metrics(self):
        expr = ('sum by (le, handler) (rate('
                'http_request_duration_seconds_bucket{job="edr-api"}[5m]))')
        self.assertEqual(metric_names(expr),
                         {'http_request_duration_seconds_bucket'})

    def test_scientific_notation_does_not_leak_an_e(self):
        """`1e9` の `e` を metric と数えていた版がありました。"""
        self.assertEqual(metric_names('edr_x > 1e9'), {'edr_x'})

    def test_set_operators_are_not_metrics(self):
        self.assertEqual(metric_names('edr_a unless edr_b'), {'edr_a', 'edr_b'})

    def test_negated_job_does_not_demand_a_scrape_job(self):
        """`job!="x"` は「x 以外」であって、x の存在を要求しません。"""
        self.assertEqual(job_labels('up{job!="ghost"}'), set())
        self.assertEqual(job_labels('up{job=~"node|nats"}'), {'node', 'nats'})


class TestTheWiringRule(unittest.TestCase):
    def test_clean(self):
        rules = [('A', 'node_filesystem_avail_bytes{job="node"} < 1')]
        self.assertEqual(exporter_problems(rules, JOBS, STACKS), [])

    def test_a_metric_nobody_emits(self):
        """EDRNATSQueueDepth がこれでした。`nats_consumer_num_pending` を出す
        exporter は存在せず、規則は永久に沈黙していました。"""
        rules = [('EDRNATSQueueDepth', 'nats_consumer_num_pending{job="nats"} > 1')]
        found = exporter_problems(rules, JOBS, STACKS)
        self.assertEqual(len(found), 1)
        self.assertIn('出所が分かりません', found[0])

    def test_a_job_label_with_no_scrape_job(self):
        """PostgresDown がこれでした。job 'postgres' が scrape 設定に無く、
        「データベースが落ちた」という最も基本的な警報が発火できませんでした。"""
        found = exporter_problems([('PostgresDown', 'up{job="postgres"} == 0')],
                                  JOBS - {'postgres'}, STACKS)
        self.assertEqual(len(found), 1)
        self.assertIn('その job_name がありません', found[0])

    def test_an_exporter_missing_from_one_stack(self):
        """deploy/prometheus.yml は2つの compose が配ります。片方にしか
        exporter が無ければ、もう片方の構成では同じ規則が沈黙します。"""
        stacks = dict(STACKS)
        stacks['deploy/docker-compose.monitoring.yml'] = ['prom/prometheus:v2.51.0']
        rules = [('EDRDiskSpaceLow', 'node_filesystem_avail_bytes{job="node"} < 1')]
        found = exporter_problems(rules, JOBS, stacks)
        self.assertEqual(len(found), 1)
        self.assertIn('deploy/docker-compose.monitoring.yml にありません', found[0])

    def test_edr_metrics_are_left_to_the_go_contract(self):
        """`edr_*` の実在は alert_rules_contract_test.go の担当です。
        同じ事実を2箇所で判定すると、片方だけ直したときに食い違います。"""
        self.assertEqual(
            exporter_problems([('A', 'edr_ghost_total{job="edr-api"} > 0')],
                              JOBS, STACKS),
            [])


class TestTheRealWiring(unittest.TestCase):
    def test_it_finds_both_prometheus_stacks(self):
        """root の docker-compose.yml と monitoring overlay の両方が
        deploy/prometheus.yml を配ります。**パスの書き方が違う**ので
        （`./deploy/prometheus.yml` と `./prometheus.yml`）、文字列一致では
        片方を取り落とします。"""
        _, jobs, stacks = collect_exporters()
        self.assertEqual(set(stacks),
                         {'docker-compose.yml',
                          'deploy/docker-compose.monitoring.yml'})
        self.assertIn('node', jobs)
        self.assertIn('postgres', jobs)


class TestTheRealRunbook(unittest.TestCase):
    def test_it_reads_the_actual_doc(self):
        alerts, sections = collect_runbook()
        self.assertGreater(len(alerts), 25)
        self.assertIn('EDRAgentsOffline', sections)
        # 公開版にもある警報を使う（バックアップの警報は公開版に無い）。
        self.assertIn('EDRDetectionDown', sections)


class TestScrapeTargetsAreWatched(unittest.TestCase):
    """scrape している先が止まったときに気づけること。

    **実測 (2026-09-14): 8 つの job のうち 5 つしか覆われていませんでした。**
    欠けていたのは ingestion / node / prometheus です。

    見落としの形が厄介です。exporter が**最初から居ない**のは
    `exporter_problems` が拾いますが、これは**居たものが途中で居なくなる**方で、
    そのとき警報は「異常なし」ではなく評価されなくなります。
    """

    def test_a_scraped_job_without_a_down_alert_is_reported(self):
        found = scrape_target_problems(
            {'edr-api', 'node'},
            [('EDRApiDown', 'up{job="edr-api"} == 0')])
        self.assertEqual(len(found), 1, found)
        self.assertIn('node', found[0])

    def test_a_covered_job_is_not_reported(self):
        found = scrape_target_problems(
            {'edr-api'},
            [('EDRApiDown', 'up{job="edr-api"} == 0')])
        self.assertEqual(found, [])

    def test_an_alert_for_a_job_that_is_not_scraped_is_reported(self):
        """**逆向きも見ます。** 居ない job を鳴らすルールは永久に沈黙します。"""
        found = scrape_target_problems(
            set(),
            [('EDRGhostDown', 'up{job="ghost"} == 0')])
        self.assertEqual(len(found), 1, found)
        self.assertIn('ghost', found[0])

    def test_only_equals_zero_counts_as_coverage(self):
        """`up > 0` や `sum(up) == 0` は死活監視になりません。

        前者は条件が逆で、後者は**どれか 1 つでも生きていれば 0 になりません**
        —— 1 台落ちたことが消えます。覆われていると数えてはいけません。
        """
        for expr in ('up{job="node"} > 0', 'sum(up{job="node"}) == 0'):
            with self.subTest(expr=expr):
                found = scrape_target_problems({'node'}, [('X', expr)])
                self.assertEqual(len(found), 1, f'{expr} を覆いと数えました')

    def test_single_quotes_and_extra_labels_still_count(self):
        """PromQL は引用符もラベルの並びも自由です。走査がそこで外れないこと。"""
        for expr in ("up{job='node'} == 0",
                     'up{instance="x", job="node"} == 0',
                     'up{ job = "node" } == 0'):
            with self.subTest(expr=expr):
                self.assertEqual(
                    scrape_target_problems({'node'}, [('X', expr)]), [],
                    f'{expr} を覆いと認識できませんでした')
class TestSchedulerStallRules(unittest.TestCase):
    """止まったワーカーを鳴らす 2 本が、意図した形のままであること。

    **実測 (2026-09-14): 81 のワーカーのうち、止まったことを鳴らせるのは
    1 本だけでした。** 丸ごと止まると last_run と last_success が同時に
    固まるので、既存の 2 本はどちらも沈黙します。
    """

    def _rule(self, name):
        for doc in (check_prometheus_rules.load(os.path.join(check_prometheus_rules.ROOT, 'deploy', 'prometheus',
                                            'rules', 'edr-alerts.yml')),):
            for g in doc.get('groups', []):
                for r in g.get('rules', []):
                    if r.get('alert') == name:
                        return r
        self.fail(f'{name} がありません')

    def test_the_self_calibrating_rule_waits_for_enough_runs(self):
        """`runs >= 3` が要ります。

        24 時間周期のワーカーは起動時に 1 回走ってから丸一日待つので、
        2 回目までの平均周期は「起動からの数分」になります。この歯止めが
        無いと**起動直後に必ず誤爆します**。
        """
        expr = self._rule('EDRSchedulerStalled')['expr']
        self.assertIn('edr_scheduler_runs_total >= 3', expr)
        self.assertIn('process_start_time_seconds', expr)

    def test_the_daily_rule_uses_a_timestamp_not_increase(self):
        """`increase()` では測れません。

        `increase(edr_scheduler_runs_total[26h]) == 0` は、**起動直後の
        24 時間周期ワーカー 3 本に実際に誤爆しました**（1 回走ったきりで、
        窓内の増分が 0 になるため）。最終の時刻で測ります。

        ★**見る時刻を last_run から last_tick に変えました（2026-09-24）。**
        `tick.Exclusive` が窓を譲ったインスタンスでは last_run が
        「最後に勝った時刻」で凍るので、**健全なクラスタで永久に鳴り続けます**
        （api は detection より 5 秒あとに tick するので、同じ仕事で毎回
        譲る側に固定される）。last_tick は「走った or 譲った」の両方で動きます。
        この検査が見ているのは**時刻で測っていること**なので、どちらの綴りでも
        通します —— ただし `increase()` に戻ることは引き続き許しません。
        """
        expr = self._rule('EDRSchedulerSilentTooLong')['expr']
        self.assertTrue(
            'edr_scheduler_last_tick_timestamp_seconds' in expr
            or 'edr_scheduler_last_run_timestamp_seconds' in expr,
            f'最終時刻で測っていません: {expr}')
        self.assertNotIn('increase(', expr)

    def test_the_threshold_clears_the_slowest_worker_in_the_code(self):
        """閾値は、**コードにある最長の周期**を超えていること。

        当初 26 時間にして、**健全な 2 本が 94 時間鳴り続けました**
        （実測 2026-09-20、検証EC2）。`internal/scheduler/` の
        `time.NewTicker` の引数だけを数え、**呼び出し側から変数で渡される
        7 日周期（yaraSyncInterval / sigmaSyncInterval）を見ていません**
        でした。

        数字を書き写すのではなく、**その場でソースを数えます。** 周期が
        伸びたら、この検査が先に落ちます。
        """
        longest = longest_worker_interval_hours()
        self.assertGreaterEqual(longest, 24,
                                '周期の走査が壊れています（24 時間未満はありえません）')

        expr = self._rule('EDRSchedulerSilentTooLong')['expr']
        m = re.search(r'>\s*([0-9*\s]+)$', expr.strip())
        self.assertIsNotNone(m, f'閾値を読み取れません: {expr}')
        threshold = eval(m.group(1).strip(), {'__builtins__': {}})  # noqa: S307
        self.assertGreater(
            threshold / 3600, longest,
            f'閾値 {threshold/3600:.0f} 時間が、コード上の最長周期 '
            f'{longest:.0f} 時間を超えていません。**健全なワーカーが'
            '鳴り続けます**')


# ワーカーに渡る周期のうち、最長のものを時間で返す。
#
# **`time.NewTicker` の引数だけを見ては足りません。** 実測 (2026-09-20):
# 最長の 2 本は wire_noncore.go で変数に入れてから渡されており、
# scheduler package 側からは `s.interval` としか見えません。
def longest_worker_interval_hours() -> float:
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    wires = [
        'server/internal/api/wire_noncore.go',
        'server/internal/api/wire_commercial.go',
        'server/cmd/api/main.go',
        'server/cmd/detection/main.go',
    ]
    unit = {'Second': 1, 'Minute': 60, 'Hour': 3600}
    best = 0.0
    pat = re.compile(
        r'(?:\w*[Ii]nterval\w*\s*:?=\s*|scheduler\.New\w+\([^)]*?)'
        r'((?:\d+\s*\*\s*)*time\.(?:Second|Minute|Hour))')
    for rel in wires:
        path = os.path.join(here, rel)
        if not os.path.exists(path):
            continue
        with open(path, encoding='utf-8', errors='ignore') as fh:
            body = fh.read()
        for m in pat.finditer(body):
            expr = m.group(1)
            mult = 1
            for n in re.findall(r'(\d+)\s*\*', expr):
                mult *= int(n)
            best = max(best, mult * unit[re.search(r'time\.(\w+)', expr).group(1)] / 3600)
    return best

    def test_process_start_time_has_a_declared_source(self):
        """使う指標の出所が EXPORTERS にあること。

        **無いと「誰が出すか分からない」まま通ります** —— 出す側が居なければ
        ルールは永久に沈黙します。
        """
        key = next((k for k in check_prometheus_rules.EXPORTERS
                    if 'process_start_time_seconds'.startswith(k)), None)
        self.assertIsNotNone(key, 'process_ が EXPORTERS にありません')



class TestRulesAreShippedAsADirectory(unittest.TestCase):
    """ルールを 1 ファイルずつ配っていないこと。

    ★**Docker はファイルの bind mount を inode で結びつける。** ホスト側が
    置き換えられると（`git checkout` がそうする）コンテナは古い実体を掴んだ
    ままになり、**変えた側からは成功したように見える。**

    実測 (2026-11-09、検証EC2): `prometheus_alerts.yml` を 1 ファイルで
    配っていたため、コンテナは 2026-09-15 の 414 行を 55 日間掴み続け、
    #1562 が足した EDRIngestionPlaintext（critical）が **20 日間一度も
    読み込まれていなかった**。同じディレクトリの 2 本はディレクトリごと
    配られていたのでずれていない。
    """

    def _c(self, *vols):
        return {'services': {'prometheus': {'volumes': list(vols)}}}

    def test_ディレクトリで配っていれば通る(self):
        c = self._c('./deploy/prometheus/rules:/etc/prometheus/rules:ro')
        self.assertEqual(
            check_prometheus_rules.single_file_rule_mounts(c, '', 'x.yml'), [])

    def test_1ファイルずつ配っていたら落ちる(self):
        c = self._c('./deploy/prometheus/rules/edr-alerts.yml'
                    ':/etc/prometheus/rules/edr-alerts.yml:ro')
        got = check_prometheus_rules.single_file_rule_mounts(c, '', 'x.yml')
        self.assertEqual(len(got), 1, got)
        self.assertIn('1 ファイルずつ', got[0])
        self.assertIn('inode', got[0])

    def test_prometheus_yml_本体を1ファイルで配っても落ちる(self):
        # 以前は「ルールではないので」対象外にしていたが、同じ形でずれた
        # （2026-11-12 実測、検証EC2: 作業ツリーを main へ揃えた後もコンテナは
        # 古い prometheus.yml を見続け、`/-/reload` では直らなかった）。
        c = self._c('./deploy/prometheus.yml:/etc/prometheus/prometheus.yml:ro')
        got = check_prometheus_rules.single_file_rule_mounts(c, '', 'x.yml')
        self.assertEqual(len(got), 1, got)
        self.assertIn('deploy/prometheus/config/', got[0])

    def test_alertmanager_yml_を1ファイルで配っても落ちる(self):
        c = {'services': {'alertmanager': {'volumes': [
            './deploy/alertmanager.yml:/etc/alertmanager/alertmanager.yml:ro']}}}
        got = check_prometheus_rules.single_file_rule_mounts(
            c, '', 'x.yml', 'alertmanager')
        self.assertEqual(len(got), 1, got)
        self.assertIn('deploy/alertmanager/', got[0])

    def test_実物の2スタックはalertmanagerもディレクトリで配っている(self):
        for rel in check_prometheus_rules.PROMETHEUS_STACKS:
            path = os.path.join(check_prometheus_rules.ROOT, rel)
            doc = check_prometheus_rules.load(path) or {}
            self.assertIn('alertmanager', doc.get('services') or {}, rel)
            base = os.path.dirname(rel).replace(os.sep, '/')
            self.assertEqual(
                check_prometheus_rules.single_file_rule_mounts(
                    doc, base, rel, 'alertmanager'), [], rel)

    def test_設定をディレクトリで配っていれば通る(self):
        c = self._c('./deploy/prometheus/config:/etc/prometheus/config:ro')
        self.assertEqual(
            check_prometheus_rules.single_file_rule_mounts(c, '', 'x.yml'), [])

    def test_実物の2スタックは設定をディレクトリから読む(self):
        # 設定の置き場を変えたとき、`--config.file` と mount の片方だけを
        # 直すと、どのスタックも「この prometheus.yml を読む」に数えられず、
        # 配線の検査が**0 スタックを見て緑**になる。
        for rel in check_prometheus_rules.PROMETHEUS_STACKS:
            path = os.path.join(check_prometheus_rules.ROOT, rel)
            doc = check_prometheus_rules.load(path) or {}
            self.assertTrue(
                check_prometheus_rules._mounts_this_prometheus_config(path, doc),
                f'{rel} の prometheus が {check_prometheus_rules.PROM_CONTAINER} を'
                ' 設定として読んでいない')

    def test_yml以外は見ない(self):
        c = self._c('./deploy/foo.conf:/etc/prometheus/foo.conf:ro')
        self.assertEqual(
            check_prometheus_rules.single_file_rule_mounts(c, '', 'x.yml'), [])

    def test_名前付きボリュームは見ない(self):
        c = self._c('prometheus_data:/prometheus')
        self.assertEqual(
            check_prometheus_rules.single_file_rule_mounts(c, '', 'x.yml'), [])

    def test_実物の2スタックはディレクトリで配っている(self):
        # **合成の木だけで試験すると、実物が 1 ファイルずつに戻っても緑。**
        for rel in check_prometheus_rules.PROMETHEUS_STACKS:
            path = os.path.join(check_prometheus_rules.ROOT, rel)
            if not os.path.exists(path):
                continue
            doc = check_prometheus_rules.load(path) or {}
            base = os.path.dirname(rel).replace(os.sep, '/')
            self.assertEqual(
                check_prometheus_rules.single_file_rule_mounts(doc, base, rel),
                [], rel)



class TextfileMetricNames(unittest.TestCase):
    """警報が名指す kizashi_* に、**名前ごと**一致する書き手が居ること。

    EXPORTERS は接頭辞で出所を見るので、`_bytes` → `_bytez` のような
    接尾辞の綴り違いは通ってしまう。名前が存在しない指標を見る警報は
    永久に沈黙するので、ここで名前ごと突き合わせる。

    `edr_*` の側は alert_rules_contract_test.go が metrics.go と突き合わせて
    いるが、`kizashi_*` は Go が出さない（シェルが textfile に書く）ので
    あちらの走査には入らない。
    """

    WRITERS = {'scripts/x.sh': {'kizashi_drift_ok'}}

    def test_名前が一致していれば通る(self):
        self.assertEqual(
            textfile_metric_problems([('A', 'kizashi_drift_ok == 0')],
                                     self.WRITERS),
            [])

    def test_接尾辞の綴り違いを拾う(self):
        """接頭辞だけ合っていても通さない。**これがこの検査の目的**。"""
        found = textfile_metric_problems(
            [('A', 'kizashi_drift_okay == 0')], self.WRITERS)
        self.assertEqual(len(found), 1)
        self.assertIn('kizashi_drift_okay', found[0])
        self.assertIn('書いている所がありません', found[0])

    def test_kizashi_以外は見ない(self):
        """`edr_*` と node_* は別の検査（EXPORTERS / Go 側）が見る。"""
        self.assertEqual(
            textfile_metric_problems([('A', 'edr_foo > 0 and node_bar > 0')],
                                     self.WRITERS),
            [])

    def test_実物の警報は全部書き手が居る(self):
        """**0 件でも緑に見える形を塞ぐ。** 実物を通して 0 件であることと、
        実物に kizashi_* の警報が存在することの両方を見る。"""
        import yaml, glob, os
        from check_prometheus_rules import ROOT, metric_names
        rules = []
        for f in glob.glob(os.path.join(ROOT, 'deploy/prometheus/rules/*.yml')):
            doc = yaml.safe_load(open(f)) or {}
            for g in doc.get('groups', []):
                for r in g.get('rules', []):
                    e = r.get('expr')
                    if r.get('alert') and isinstance(e, str):
                        rules.append((r['alert'], e))
        vig = {m for _, e in rules for m in metric_names(e)
               if m.startswith('kizashi_')}
        self.assertGreater(len(vig), 0, 'kizashi_* の警報が 1 つも無い')
        self.assertEqual(textfile_metric_problems(rules), [])


class TextfileWriterExtraction(unittest.TestCase):
    """書き手の走査が、**値を出す行だけ**を数えること。

    ★**実測 (2026-11-24)**: 最初の実装は `# HELP` / `# TYPE` の行を数えて
    いた。これは Prometheus の注記で、`echo "# HELP kizashi_x 1 if …"` の
    形で出るので**行頭は echo** になり、「ソースの注記を飛ばす」判定では
    落ちない。値を出す `echo` を消しても緑のままで、**この検査が防ごうと
    している空振りを、この検査自身がやっていた。**
    """

    def _writers(self, body: str) -> set:
        import tempfile, os, unittest.mock as mock
        from check_prometheus_rules import _textfile_writers
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, 'scripts'), exist_ok=True)
        with open(os.path.join(d, 'scripts', 'w.sh'), 'w') as f:
            f.write(body)
        with mock.patch('check_prometheus_rules.ROOT', d):
            w = _textfile_writers()
        return set().union(*w.values()) if w else set()

    def test_値を出す行は数える(self):
        self.assertIn('kizashi_x_total',
                      self._writers('echo "kizashi_x_total $v"\n'))

    def test_ラベル付きでも数える(self):
        self.assertIn('kizashi_x_ok',
                      self._writers('add "kizashi_x_ok{check=\\"$c\\"} $v"\n'))

    def test_HELP_の行は数えない(self):
        """★ここが空振りの入口だった。"""
        got = self._writers('echo "# HELP kizashi_x_total 1 if something"\n')
        self.assertNotIn('kizashi_x_total', got)

    def test_TYPE_の行は数えない(self):
        got = self._writers('echo "# TYPE kizashi_x_total gauge"\n')
        self.assertNotIn('kizashi_x_total', got)

    def test_ソースの注記は数えない(self):
        got = self._writers('# kizashi_x_total を出す予定\n')
        self.assertNotIn('kizashi_x_total', got)

    def test_HELP_と値の両方があれば数える(self):
        """本物の書き手はこの形。HELP を落としても値の行で拾えること。"""
        got = self._writers('echo "# HELP kizashi_x_total help"\n'
                            'echo "# TYPE kizashi_x_total gauge"\n'
                            'echo "kizashi_x_total $v"\n')
        self.assertIn('kizashi_x_total', got)


class TextfileCheckIsWiredIntoMain(unittest.TestCase):
    """★**main() から実際に走ること。**

    関数を直接呼ぶ試験だけでは、`main()` の呼び出しを外しても緑のままになる
    （2026-11-24 に実測。壊し方 3 通りのうち「main から外す」だけが
    捕まらなかった）。**置いてあることと、走っていることは別。**
    これは `ci-verdict`（検査が実際に走ったか）と同じ形の穴である。
    """

    def test_mainが名前の突き合わせを走らせる(self):
        import io, contextlib, unittest.mock as mock
        real = check_prometheus_rules.collect_exporters

        def with_bogus():
            rules, *rest = real()
            # ★**接頭辞は宣言済み・名前だけ実在しない** probe にすること。
            # `kizashi_zz_…` のように接頭辞ごと未宣言だと、EXPORTERS の
            # 検査（出所が分かりません）にも引っかかるので、**新しい検査が
            # 走ったかを区別できない**。2026-11-24 にこれで 1 回空振りした
            # —— probe は「調べたい検査だけが反応する」ものでなければ、
            # 走っていなくても緑に見える。
            return ([*rules, ('ZZProbe', 'kizashi_drift_zz_does_not_exist > 0')],
                    *rest)

        buf = io.StringIO()
        with mock.patch.object(check_prometheus_rules, 'collect_exporters',
                               with_bogus):
            with contextlib.redirect_stdout(buf):
                rc = check_prometheus_rules.main()
        out = buf.getvalue()
        self.assertEqual(rc, 1, f'main が 1 を返していません:\n{out}')
        # 文言は新しい検査だけが出すものを見る（EXPORTERS の「出所が
        # 分かりません」とは別の文）。
        self.assertIn('kizashi_drift_zz_does_not_exist', out)
        self.assertIn('書いている所がありません', out,
                      'main が名前の突き合わせを走らせていません（呼び出しが'
                      f'外れている可能性）:\n{out}')

    def test_実物のmainは緑(self):
        """上の試験が「常に赤」で通っていないことの裏取り。"""
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = check_prometheus_rules.main()
        self.assertEqual(rc, 0, buf.getvalue())

if __name__ == '__main__':
    unittest.main(verbosity=2)
