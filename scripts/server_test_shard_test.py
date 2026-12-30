#!/usr/bin/env python3
"""server_test_shard.py が、パッケージを漏らさず重ねずに分けることを確かめる。

    python3 scripts/server_test_shard_test.py

`go` は呼ばない（パッケージ一覧は作り物を渡す）。
"""
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import server_test_shard as st  # noqa: E402

M = st.MODULE + '/'
PKGS = sorted(M + p for p in [
    'cmd/api', 'internal/store', 'internal/store/sub', 'internal/storefront',
    'internal/api/handlers', 'internal/api/handlersx', 'internal/ml',
])


class TestSplit(unittest.TestCase):
    def setUp(self):
        self.saved = st.NAMED
        st.NAMED = {'store': ['internal/store'], 'handlers': ['internal/api/handlers']}

    def tearDown(self):
        st.NAMED = self.saved

    def test_prefix_is_a_path_boundary(self):
        # internal/storefront は internal/store の shard に入らない。
        self.assertEqual(st.packages_for('store', PKGS),
                         [M + 'internal/store', M + 'internal/store/sub'])
        self.assertEqual(st.packages_for('handlers', PKGS), [M + 'internal/api/handlers'])

    def test_rest_is_the_complement(self):
        named = st.packages_for('store', PKGS) + st.packages_for('handlers', PKGS)
        rest = st.packages_for('rest', PKGS)
        self.assertEqual(sorted(named + rest), PKGS)
        self.assertFalse(set(named) & set(rest))
        self.assertIn(M + 'internal/storefront', rest)

    def test_unknown_shard_is_refused(self):
        with self.assertRaises(SystemExit):
            st.packages_for('nope', PKGS)


class TestCheck(unittest.TestCase):
    def files(self, *groups):
        out = []
        for g in groups:
            f = tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False)
            f.write('\n'.join(g) + '\n')
            f.close()
            out.append(f.name)
        return out

    def run_check(self, *groups):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = st.check(self.files(*groups), PKGS)
        return rc, buf.getvalue()

    def test_full_cover_passes(self):
        rc, _ = self.run_check(PKGS[:3], PKGS[3:])
        self.assertEqual(rc, 0)

    def test_dropped_shard_fails(self):
        # matrix から shard を 1 つ落とした形。残りが緑でも、ここで落ちる。
        rc, out = self.run_check(PKGS[:3])
        self.assertEqual(rc, 1)
        self.assertIn('回っていない', out)

    def test_overlap_fails(self):
        rc, out = self.run_check(PKGS[:4], PKGS[3:])
        self.assertEqual(rc, 1)
        self.assertIn('2 つの shard', out)

    def test_unknown_package_fails(self):
        rc, _ = self.run_check(PKGS, [M + 'internal/gone'])
        self.assertEqual(rc, 1)


if __name__ == '__main__':
    unittest.main()
