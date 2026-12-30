#!/usr/bin/env python3
"""go_test_timing.py が要約行を取りこぼさないことを確かめる。

    python3 scripts/go_test_timing_test.py
"""
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from go_test_timing import main, parse  # noqa: E402

SAMPLE = [
    'ok  \tgithub.com/edr-platform/server/internal/store\t312.501s\tcoverage: 61.2% of statements\n',
    '2026-10-07T05:30:01.1234567Z ok  \tgithub.com/edr-platform/server/internal/api/handlers\t540.2s\tcoverage: 48.0% of statements\n',
    'FAIL\tgithub.com/edr-platform/server/internal/ml\t3.1s\n',
    'ok  \tgithub.com/edr-platform/server/internal/x\t(cached)\n',
    '?   \tgithub.com/edr-platform/server/cmd/seed\t[no test files]\n',
    '--- FAIL: TestSomething (0.00s)\n',
]


class TestParse(unittest.TestCase):
    def test_reads_ok_and_fail_with_and_without_timestamp(self):
        rows = parse(SAMPLE)
        self.assertEqual(
            [(s, p.rsplit('/', 1)[-1], t) for s, p, t in rows],
            [('ok', 'store', 312.501), ('ok', 'handlers', 540.2), ('FAIL', 'ml', 3.1)])

    def test_cached_and_no_test_files_are_not_counted(self):
        self.assertEqual(parse(SAMPLE[3:5]), [])


class TestMain(unittest.TestCase):
    def run_main(self, lines, *args):
        with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as f:
            f.writelines(lines)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([f.name, *args])
        return rc, buf.getvalue()

    def test_slowest_first(self):
        rc, out = self.run_main(SAMPLE)
        self.assertEqual(rc, 0)
        body = out.splitlines()
        self.assertIn('handlers', body[1])
        self.assertIn('store', body[2])

    def test_annotation_is_a_single_escaped_line(self):
        _, out = self.run_main(SAMPLE, '--annotate')
        notice = [l for l in out.splitlines() if l.startswith('::notice')]
        self.assertEqual(len(notice), 1)
        self.assertIn('%0A', notice[0])
        self.assertIn('540.2', notice[0])

    def test_empty_input_is_reported_not_silent(self):
        # 数えられなかったのを「遅いパッケージ 0 件」に見せない。
        rc, out = self.run_main(['no summary here\n'])
        self.assertEqual(rc, 1)
        self.assertIn('1 行もありません', out)

    def test_a_shard_without_any_test_is_not_a_failure(self):
        # 公開版の handlers は試験を同梱しないので、出力はこの 1 行だけになる。
        untested = '\tgithub.com/x/server/internal/api/handlers\t\tcoverage: 0.0% of statements\n'
        rc, out = self.run_main([untested, '?   \tgithub.com/x/y\t[no test files]\n'])
        self.assertEqual(rc, 0)
        self.assertIn('試験のあるパッケージがありません', out)
        # 途中で切れた出力まで「試験が無い」と読まない。
        rc, _ = self.run_main([untested, 'panic: boom\n'])
        self.assertEqual(rc, 1)


if __name__ == '__main__':
    unittest.main()
