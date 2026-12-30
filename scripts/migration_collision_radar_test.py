#!/usr/bin/env python3
"""scripts/migration_collision_radar.py の試験。

    python3 scripts/migration_collision_radar_test.py

git も gh も呼ばない（run を差し替える）。
"""
import io
import json
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timezone
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import migration_collision_radar as r  # noqa: E402

M = 'server/migrations'
OP = 'server/migrations/operator'


def base(*nums, op=()):
    return {M: {f'{n:03d}' for n in nums}, OP: {f'{n:03d}' for n in op}}


class FindCollisions(unittest.TestCase):
    def test_pr_takes_a_number_main_already_has(self):
        # 2026-09-29 の実例: main に 497 があるのに #1322 が 497 を足す
        got = r.find_collisions(base(495, 496, 497),
                                [r.PR(1322, added=[f'{M}/497_agent_rest_token.sql'])])
        self.assertEqual([(c.kind, c.num, c.prs) for c in got], [('main', '497', [1322])])

    def test_two_open_prs_claim_the_same_number(self):
        # main を見ても分からない方（radar が「1 手遅れ」だった形）
        got = r.find_collisions(base(495), [
            r.PR(1129, added=[f'{M}/480_a.sql']),
            r.PR(1150, added=[f'{M}/480_b.sql']),
        ])
        self.assertEqual([(c.kind, c.prs) for c in got], [('pr', [1129, 1150])])

    def test_stacked_prs_adding_the_same_file_do_not_collide(self):
        # 子の PR は親の migration を差分に含む（#1378 が #1377 の上に積まれていた）
        same = f'{M}/505_agent_rollouts.sql'
        got = r.find_collisions(base(500), [r.PR(1377, added=[same]), r.PR(1378, added=[same])])
        self.assertEqual(got, [])
        # 同じ番号でも別のファイルなら衝突
        got = r.find_collisions(base(500), [r.PR(1, added=[same]), r.PR(2, added=[f'{M}/505_other.sql'])])
        self.assertEqual([c.kind for c in got], ['pr'])

    def test_operator_is_its_own_namespace(self):
        # operator/001 は最上位の 001_init_schema.sql と別系列
        got = r.find_collisions(base(1, 2, 3), [r.PR(7, added=[f'{OP}/001_x.sql'])])
        self.assertEqual(got, [])
        got = r.find_collisions(base(1, op=(1,)), [r.PR(7, added=[f'{OP}/001_x.sql'])])
        self.assertEqual([(c.kind, c.dir) for c in got], [('main', OP)])

    def test_same_number_twice_inside_one_pr(self):
        got = r.find_collisions(base(1), [r.PR(9, added=[f'{M}/500_a.sql', f'{M}/500_b.sql'])])
        self.assertEqual([c.kind for c in got], ['self'])

    def test_no_collision(self):
        got = r.find_collisions(base(495, 496, 497), [
            r.PR(1350, added=[f'{M}/498_x.sql']),
            r.PR(1361, added=[f'{M}/499_y.sql']),
            r.PR(1, added=['server/internal/store/x.go', f'{M}/README.md']),
        ])
        self.assertEqual(got, [])

    def test_next_free_avoids_main_and_open_prs(self):
        self.assertEqual(r.next_free(base(495, 497), [r.PR(1, added=[f'{M}/499_x.sql'])]), 500)
        self.assertEqual(r.next_free(base(495, 497), []), 498)


class Stale(unittest.TestCase):
    def test_older_than_14_days_is_stale(self):
        now = datetime(2026, 9, 29, tzinfo=timezone.utc)
        self.assertTrue(r.is_stale(r.PR(1, updated_at='2026-09-14T00:00:00Z'), now))
        self.assertFalse(r.is_stale(r.PR(1, updated_at='2026-09-20T00:00:00Z'), now))


# ── main(): 読めないときに 0 件と言わない ────────────────────────────────────

# 既定の更新日時は「いま」。固定の日付（以前は 2026-09-29）を置くと、
# 14 日経った日（10/14）から PR が「古い」として除外され、衝突の試験が
# 何も比べずに 0 を返して 4 件落ちた —— 試験が時計に依存していた。
FRESH = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

MAIN_TREE = '\n'.join(f'{M}/{n:03d}_x.sql' for n in range(1, 498))


def fake_run(prs, files, fail_on=None, tree=MAIN_TREE):
    def run(cmd):
        joined = ' '.join(cmd)
        if fail_on and fail_on in joined:
            raise r.Undetermined(f'{fail_on} failed')
        if cmd[:2] == ['git', 'fetch']:
            return ''
        if cmd[:2] == ['git', 'ls-tree']:
            return tree
        if cmd[:3] == ['gh', 'repo', 'view']:
            return 'o/r\n'
        if cmd[:2] == ['gh', 'api']:
            path = cmd[-1]
            if '/files' in path:
                n = int(path.split('/pulls/')[1].split('/')[0])
                # 2 ページに分けて返す（--slurp の形）
                items = [{'filename': f, 'status': s} for f, s in files.get(n, [])]
                return json.dumps([items[:1], items[1:]])
            return json.dumps([[{'number': p.number, 'draft': p.draft,
                                 'updated_at': p.updated_at or FRESH}
                                for p in prs]])
        raise AssertionError(f'想定外の呼び出し: {cmd}')
    return run


def call_main(run, *args):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(r, 'run', run), redirect_stdout(out), redirect_stderr(err):
        code = r.main(list(args))
    return code, out.getvalue(), err.getvalue()


class Main(unittest.TestCase):
    def test_collision_exits_1(self):
        run = fake_run([r.PR(1322)], {1322: [(f'{M}/497_agent_rest_token.sql', 'added')]})
        code, out, _ = call_main(run)
        self.assertEqual(code, r.EXIT_COLLISION, out)
        self.assertIn('497', out)

    def test_clean_exits_0(self):
        run = fake_run([r.PR(1350)], {1350: [(f'{M}/498_x.sql', 'added')]})
        code, out, _ = call_main(run)
        self.assertEqual(code, r.EXIT_OK, out)

    def test_modified_migration_is_not_a_claim(self):
        # 既存の migration を書き換えただけの PR を「衝突」と言わない
        run = fake_run([r.PR(5)], {5: [(f'{M}/497_x.sql', 'modified')]})
        self.assertEqual(call_main(run)[0], r.EXIT_OK)

    def test_second_page_of_files_is_read(self):
        # radar は 1 ページ目しか読んでいなかった
        run = fake_run([r.PR(5)], {5: [('server/x.go', 'added'), (f'{M}/497_x.sql', 'added')]})
        self.assertEqual(call_main(run)[0], r.EXIT_COLLISION)

    def test_gh_failure_is_undetermined_not_zero(self):
        for step in ('pulls?state=open', '/files', 'repo view', 'ls-tree', 'fetch'):
            run = fake_run([r.PR(1)], {1: [(f'{M}/498_x.sql', 'added')]}, fail_on=step)
            code, _, err = call_main(run)
            self.assertEqual(code, r.EXIT_UNKNOWN, f'{step} が失敗したのに {code}')
            self.assertIn('0 件ではありません', err)

    def test_thin_main_tree_is_undetermined(self):
        # 走査が届かず番号がほとんど無い＝何とも衝突しない、を緑にしない
        run = fake_run([r.PR(1)], {1: [(f'{M}/002_x.sql', 'added')]}, tree=f'{M}/001_x.sql')
        self.assertEqual(call_main(run)[0], r.EXIT_UNKNOWN)

    def test_drafts_and_stale_are_excluded_by_name_unless_all(self):
        prs = [r.PR(1, draft=True), r.PR(2, updated_at='2026-01-01T00:00:00Z')]
        files = {1: [(f'{M}/497_x.sql', 'added')], 2: [(f'{M}/497_y.sql', 'added')]}
        code, out, _ = call_main(fake_run(prs, files))
        self.assertEqual(code, r.EXIT_OK)
        self.assertIn('除外: PR #1 (draft)', out)
        self.assertIn('除外: PR #2', out)
        self.assertEqual(call_main(fake_run(prs, files), '--all')[0], r.EXIT_COLLISION)

    def test_unexpected_exception_is_undetermined(self):
        # 未捕捉例外の終了コード 1 は「衝突あり」と区別がつかない
        with mock.patch.object(r, 'main', side_effect=KeyError('number')), \
                redirect_stderr(io.StringIO()):
            self.assertEqual(r.entry(), r.EXIT_UNKNOWN)

    def test_github_annotations(self):
        run = fake_run([r.PR(1322)], {1322: [(f'{M}/497_x.sql', 'added')]})
        code, out, _ = call_main(run, '--github-annotations', 'warning')
        self.assertIn('::warning::PR #1322', out)


if __name__ == '__main__':
    unittest.main()
