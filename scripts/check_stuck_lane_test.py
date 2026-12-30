#!/usr/bin/env python3
"""check_stuck_lane.py の単体試験。

**この検査そのものが壊れていることが、いちばん高くつく** —— 以後どの実行も
「問題なし」と報告し、それは正しく見える。終了コードの約束（0/1/2）を留める。
"""
import json
import os
import subprocess
import sys
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_stuck_lane as m  # noqa: E402

NOW = datetime(2026, 10, 28, 12, 0, 0, tzinfo=timezone.utc)
SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "check_stuck_lane.py")


def at(base, minutes_ago, **extra):
    t = base - timedelta(minutes=minutes_ago)
    d = {"createdAt": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "name": "CI", "headBranch": "main"}
    d.update(extra)
    return d


def run(minutes_ago, **extra):
    """`check()` を直に呼ぶ試験用。固定した NOW を基準にする。"""
    return at(NOW, minutes_ago, **extra)


def run_now(minutes_ago, **extra):
    """★子プロセスを起こす試験用。**実時刻**を基準にする。

    `main()` は `datetime.now()` を見るので、固定した NOW 基準の入力を渡すと
    **実時刻が NOW から離れるほど齢が伸び、ある時点から毎回落ちる**。

    実測 2026-10-29: `test_閾値は環境変数で変えられる`（上限 1000 分に対し
    `run(600)`）が落ちた。`run(600)` の時刻は 2026-10-28T02:00Z で、実時刻が
    そこから 1000 分を過ぎた **2026-10-28T18:40Z 以降、毎回赤**になっていた
    （17:35Z には緑だった）。日付が変わるまで誰も気づかない形の試験だった。
    """
    return at(datetime.now(timezone.utc), minutes_ago, **extra)


class TestThreshold(unittest.TestCase):
    def test_空なら通る(self):
        self.assertEqual(m.check([], 90, NOW)[0], 0)

    def test_閾値より新しければ通る(self):
        self.assertEqual(m.check([run(89)], 90, NOW)[0], 0)

    def test_閾値を超えたら落ちる(self):
        code, lines = m.check([run(91)], 90, NOW)
        self.assertEqual(code, 1)
        self.assertTrue(any("::error" in l for l in lines))

    def test_今回の事故の規模なら落ちる(self):
        """実測 9 時間。閾値を変えてもここは落ちること。"""
        self.assertEqual(m.check([run(540)], 90, NOW)[0], 1)

    def test_最長で判定する(self):
        """新しい run が大量にあっても、古い 1 本を見落とさないこと。"""
        runs = [run(5) for _ in range(50)] + [run(600)]
        self.assertEqual(m.check(runs, 90, NOW)[0], 1)


class TestUnverifiable(unittest.TestCase):
    """**0 件と「確かめられなかった」を混ぜないこと。**"""

    def test_形が違えば2(self):
        self.assertEqual(m.check({"total_count": 0}, 90, NOW)[0], 2)
        self.assertEqual(m.check(None, 90, NOW)[0], 2)

    def test_createdAtが無ければ2(self):
        self.assertEqual(m.check([{"name": "CI"}], 90, NOW)[0], 2)

    def test_壊れたJSONは2(self):
        p = subprocess.run([sys.executable, SCRIPT], input="{ not json",
                           capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(p.returncode, 2)

    def test_空の入力は2(self):
        """**空の応答は答えではない。** 取得が失敗したときに緑を返さないこと。"""
        p = subprocess.run([sys.executable, SCRIPT], input="",
                           capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(p.returncode, 2)


class TestEndToEnd(unittest.TestCase):
    def test_標準入力から読んで落ちる(self):
        payload = json.dumps([run_now(600)])
        p = subprocess.run([sys.executable, SCRIPT], input=payload,
                           capture_output=True, text=True, encoding="utf-8",
                           env={**os.environ, "STUCK_LANE_LIMIT_MIN": "90"})
        self.assertEqual(p.returncode, 1)
        self.assertIn("レーンが詰まっています", p.stdout)

    def test_閾値は環境変数で変えられる(self):
        payload = json.dumps([run_now(600)])
        p = subprocess.run([sys.executable, SCRIPT], input=payload,
                           capture_output=True, text=True, encoding="utf-8",
                           env={**os.environ, "STUCK_LANE_LIMIT_MIN": "1000"})
        self.assertEqual(p.returncode, 0)


class TestDiagnose(unittest.TestCase):
    """**止まった**のか**追いついていない**のかを名指しする。

    行列の齢だけでは区別できない。手当てが違う（立て直す／移す）ので、
    文面で分ける。判定（赤か緑か）は変えない。
    """

    def test_実行中が0本なら止まっていると言う(self):
        # 実測 2026-10-28 の事故: 滞留 103 本・実行中 0 本で 9 時間
        code, lines = m.check([run(540)], 90, NOW, in_progress=0)
        self.assertEqual(code, 1)
        blob = "\n".join(lines)
        self.assertIn("レーンが止まっています", blob)
        self.assertIn("実行中が 0 本", blob)

    def test_実行中があれば追いついていないと言う(self):
        # 実測 2026-10-28 立て直した直後: 実行中 3 本でも最古の滞留は 24 時間超。
        # **ランナーは生きている。** 止まっていると言ってはいけない。
        code, lines = m.check([run(1500)], 90, NOW, in_progress=3)
        self.assertEqual(code, 1)
        blob = "\n".join(lines)
        self.assertIn("追いついていません", blob)
        self.assertNotIn("レーンが止まっています", blob)

    def test_実行中があれば孤児の手当てと番号を出す(self):
        """実測 2026-12-07〜13: jobs の無い run 1 本で毎時赤のまま 5.8 日。"""
        code, lines = m.check([run(8387, databaseId=47900646759, name="Sync Guard")],
                              90, NOW, in_progress=4)
        self.assertEqual(code, 1, "孤児でも判定は出ていないので赤のまま")
        text = "\n".join(lines)
        self.assertIn("run 47900646759", text)
        self.assertIn("gh run cancel 47900646759", text)

    def test_止まっているときは孤児の手当てを出さない(self):
        """実行中 0 本ならランナーの方を直す。取り消しを勧めると行列を捨てさせる。"""
        _, lines = m.check([run(600, databaseId=1)], 90, NOW, in_progress=0)
        self.assertNotIn("gh run cancel", "\n".join(lines))

    def test_分からなければ断定しない(self):
        # 既定（実行中の本数を渡さない）。#1673 の元の文面のまま。
        code, lines = m.check([run(540)], 90, NOW)
        self.assertEqual(code, 1)
        blob = "\n".join(lines)
        self.assertIn("レーンが詰まっています", blob)
        self.assertNotIn("実行中が 0 本", blob)

    def test_実行中の本数は赤でも緑でも見出しに出る(self):
        self.assertIn("実行中 2 本", m.check([run(10)], 90, NOW, in_progress=2)[1][0])

    def test_閾値内なら実行中が0本でも緑(self):
        # **ジョブの切れ目で鳴らさない。** 1 本終わって次を取るまでは秒単位。
        self.assertEqual(m.check([run(5)], 90, NOW, in_progress=0)[0], 0)


class TestInProgressCount(unittest.TestCase):
    def test_数字は読む(self):
        self.assertEqual(m.in_progress_count({"STUCK_LANE_IN_PROGRESS": "3"}), 3)
        self.assertEqual(m.in_progress_count({"STUCK_LANE_IN_PROGRESS": "0"}), 0)

    def test_読めない値を0にしない(self):
        # **0 は「止まっている」という断定。** 取得に失敗した空文字を 0 と
        # 読むと、動いているランナーを「止まっている」と報告する。
        for v in ("", "   ", "なし", "3 本"):
            self.assertIsNone(m.in_progress_count({"STUCK_LANE_IN_PROGRESS": v}), v)
        self.assertIsNone(m.in_progress_count({}))

    def test_環境変数から効く(self):
        payload = json.dumps([run_now(600)])
        p = subprocess.run([sys.executable, SCRIPT], input=payload,
                           capture_output=True, text=True, encoding="utf-8",
                           env={**os.environ, "STUCK_LANE_LIMIT_MIN": "90",
                                "STUCK_LANE_IN_PROGRESS": "0"})
        self.assertEqual(p.returncode, 1)
        self.assertIn("レーンが止まっています", p.stdout)


class TestIgnore(unittest.TestCase):
    """消せない孤児を名指しで外す（実測 2026-12-14: run 47900646759）。"""

    def test_名指しした孤児だけなら緑で警告を出す(self):
        code, lines = m.check([run(8000, databaseId=47900646759)], 90, NOW, 5,
                              frozenset({47900646759}))
        self.assertEqual(code, 0)
        self.assertTrue(any("::warning" in l and "47900646759" in l for l in lines))

    def test_孤児を外しても本物の詰まりは落ちる(self):
        code, lines = m.check([run(8000, databaseId=47900646759), run(200, databaseId=1)],
                              90, NOW, 0, frozenset({47900646759}))
        self.assertEqual(code, 1)
        self.assertTrue(any("run 1," in l for l in lines))

    def test_名指ししていない孤児は外さない(self):
        code, _ = m.check([run(8000, databaseId=47900646759)], 90, NOW, 5, frozenset())
        self.assertEqual(code, 1)

    def test_居なくなった名指しは知らせる(self):
        code, lines = m.check([], 90, NOW, 5, frozenset({47900646759}))
        self.assertEqual(code, 0)
        self.assertTrue(any("::notice" in l and "47900646759" in l for l in lines))

    def test_環境変数から読む(self):
        self.assertEqual(m.ignored_runs({"STUCK_LANE_IGNORE_RUNS": "1, 2 x"}), frozenset({1, 2}))
        self.assertEqual(m.ignored_runs({}), frozenset())

    def test_子プロセスでも効く(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
            json.dump([run_now(8000, databaseId=47900646759)], f)
        env = dict(os.environ, STUCK_LANE_IGNORE_RUNS="47900646759", STUCK_LANE_IN_PROGRESS="3")
        r = subprocess.run([sys.executable, SCRIPT, f.name], env=env, capture_output=True)
        os.unlink(f.name)
        self.assertEqual(r.returncode, 0, r.stdout.decode("utf-8", "replace"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
