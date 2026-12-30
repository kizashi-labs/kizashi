#!/usr/bin/env python3
"""gotest_skip_report.py の検査。**数えること**と**判定を変えないこと**の両方を見る。

使い方: python3 scripts/gotest_skip_report_test.py
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "gotest_skip_report.py"


def ev(**kw):
    return json.dumps(kw, ensure_ascii=False)


def run(lines, env_extra=None):
    env = dict(os.environ)
    env.pop("GITHUB_STEP_SUMMARY", None)
    if env_extra:
        env.update(env_extra)
    p = subprocess.run([sys.executable, str(SCRIPT)],
                       input="\n".join(lines) + "\n",
                       text=True, capture_output=True, env=env,
                       encoding="utf-8", errors="replace")
    # ★`encoding="utf-8"` を外さないこと。Windows の親は既定で cp932 として
    # 子の出力を読み、スクリプトは UTF-8 で書くので UnicodeDecodeError が
    # **読み取りスレッドの中**で起き、`p.stdout` が黙って None になる
    # （2026-11-10 に踏んだ。例外は stderr に出るが終了コードは 0 のまま）。
    assert p.stdout is not None, "子の出力を読めていない（encoding を確かめる）"
    return p


class Test数える(unittest.TestCase):
    def test_skipを数える(self):
        p = run([
            ev(Action="run", Package="p", Test="TestA"),
            ev(Action="skip", Package="p", Test="TestA"),
            ev(Action="run", Package="p", Test="TestB"),
            ev(Action="pass", Package="p", Test="TestB"),
            ev(Action="output", Package="p", Output="ok  \tp\t0.1s\n"),
            ev(Action="pass", Package="p"),
        ])
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("skip 1", p.stdout)
        self.assertIn("pass 1", p.stdout)
        self.assertIn("TestA", p.stdout)

    def test_全部skipでも件数が出る(self):
        # **これがこのスクリプトの存在理由。** 素の go test はこの状況で
        # `ok` しか出さず、skip と pass が区別できない。
        p = run([
            ev(Action="skip", Package="p", Test="TestA"),
            ev(Action="skip", Package="p", Test="TestB"),
            ev(Action="output", Package="p", Output="ok  \tp\t0.0s\n"),
            ev(Action="pass", Package="p"),
        ])
        self.assertEqual(p.returncode, 0)
        self.assertIn("skip 2", p.stdout)
        self.assertIn("pass 0", p.stdout)

    def test_要約行は通ったパッケージでも残る(self):
        # go_test_timing.py が `^(ok|FAIL)\s+\S+\s+\d+(\.\d+)?s` を読む。
        p = run([
            ev(Action="output", Package="p", Output="=== RUN   TestA\n"),
            ev(Action="output", Package="p", Output="--- PASS: TestA (0.00s)\n"),
            ev(Action="output", Package="p", Output="ok  \tp\t1.250s\n"),
            ev(Action="pass", Package="p", Test="TestA"),
            ev(Action="pass", Package="p"),
        ])
        self.assertIn("ok  \tp\t1.250s", p.stdout)
        self.assertNotIn("=== RUN", p.stdout)   # 冗長な行は残さない


class Test判定(unittest.TestCase):
    def test_failで1を返す(self):
        p = run([
            ev(Action="fail", Package="p", Test="TestA"),
            ev(Action="output", Package="p", Output="--- FAIL: TestA (0.01s)\n"),
            ev(Action="fail", Package="p"),
        ])
        self.assertEqual(p.returncode, 1)

    def test_落ちたパッケージの出力は全部残す(self):
        p = run([
            ev(Action="output", Package="p", Output="=== RUN   TestA\n"),
            ev(Action="output", Package="p", Output="    foo_test.go:9: 期待と違う\n"),
            ev(Action="output", Package="p", Output="--- FAIL: TestA (0.01s)\n"),
            ev(Action="fail", Package="p", Test="TestA"),
            ev(Action="fail", Package="p"),
        ])
        self.assertIn("foo_test.go:9", p.stdout)   # 原因が消えない
        self.assertIn("=== RUN", p.stdout)

    def test_全部通れば0(self):
        p = run([
            ev(Action="pass", Package="p", Test="TestA"),
            ev(Action="pass", Package="p"),
        ])
        self.assertEqual(p.returncode, 0)


class Test壊れた入力(unittest.TestCase):
    def test_JSONでない行は捨てずに出す(self):
        # ビルド失敗は素のテキストで混ざる。**捨てると落ちた理由が消える。**
        p = run([
            "# github.com/x/y",
            "./a.go:3:2: undefined: Foo",
            ev(Action="fail", Package="x/y"),
        ])
        self.assertEqual(p.returncode, 1)
        self.assertIn("undefined: Foo", p.stdout)
        self.assertIn("読めなかった行 2", p.stdout)

    def test_パッケージイベントが来なくても出力を捨てない(self):
        p = run([
            ev(Action="output", Package="p", Output="途中で打ち切られた\n"),
        ])
        self.assertIn("途中で打ち切られた", p.stdout)


class Test要約ファイル(unittest.TestCase):
    def test_GITHUB_STEP_SUMMARYに書く(self):
        with tempfile.TemporaryDirectory() as d:
            f = os.path.join(d, "summary.md")
            p = run([
                ev(Action="skip", Package="p", Test="TestA"),
                ev(Action="pass", Package="p"),
            ], env_extra={"GITHUB_STEP_SUMMARY": f})
            self.assertEqual(p.returncode, 0)
            body = open(f, encoding="utf-8").read()
            self.assertIn("skip 1", body)
            self.assertIn("`p`", body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
