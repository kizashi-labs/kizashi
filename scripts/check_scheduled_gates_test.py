#!/usr/bin/env python3
"""check_scheduled_gates.py の単体試験。

**この検査そのものが壊れていることが、いちばん高くつく** —— 以後どの実行も
「問題なし」と報告し、それは正しく見える。終了コードの約束（0/1/2）と、
「見つからないことを緑と読まない」性質を留める。
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_scheduled_gates as m  # noqa: E402

NOW = datetime(2026, 11, 9, 12, 0, 0, tzinfo=timezone.utc)
SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "check_scheduled_gates.py")


def run_at(hours_ago, conclusion="success", base=NOW):
    t = base - timedelta(hours=hours_ago)
    return {"createdAt": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "conclusion": conclusion}


def fake_root(workflows):
    """`.github/workflows/` を持つ一時ディレクトリを作る。

    {ファイル名: 中身} を渡す。走査が実ファイルを読むので、試験も実ファイルで
    与える（走査の対象の決め方そのものを留めたいので、関数を差し替えない）。
    """
    d = tempfile.mkdtemp()
    wd = os.path.join(d, m.WORKFLOW_DIR)
    os.makedirs(wd)
    for name, body in workflows.items():
        with open(os.path.join(wd, name), "w", encoding="utf-8") as fh:
            fh.write(body)
    return d


DAILY = "on:\n  schedule:\n    - cron: '30 18 * * *'\n"
WEEKLY = "on:\n  schedule:\n    - cron: '0 6 * * 1'\n"
HOURLY = "on:\n  schedule:\n    - cron: '7 * * * *'\n"
NO_CRON = "on:\n  pull_request:\n"


class Testcron解釈(unittest.TestCase):
    def test_毎時(self):
        self.assertEqual(m.cron_interval_hours("7 * * * *"), 1.0)

    def test_日次(self):
        self.assertEqual(m.cron_interval_hours("30 18 * * *"), 24.0)

    def test_週次(self):
        self.assertEqual(m.cron_interval_hours("0 6 * * 1"), 168.0)

    def test_曜日を複数挙げれば週に複数回(self):
        self.assertEqual(m.cron_interval_hours("0 6 * * 1,4"), 84.0)

    def test_時を複数挙げれば日に複数回(self):
        self.assertEqual(m.cron_interval_hours("0 6,18 * * *"), 12.0)

    def test_刻み(self):
        self.assertEqual(m.cron_interval_hours("0 */6 * * *"), 6.0)
        self.assertEqual(m.cron_interval_hours("*/30 * * * *"), 0.5)

    def test_読めない式はNone(self):
        # **推測で間隔を決めない。** 間隔が違えば上限も違うので、分からない
        # ものを「毎時」と決めつけると、週次のものを毎時の上限で測る。
        for e in ("", "0 6 * *", "0 6 * * 1 2", "とても毎日"):
            self.assertIsNone(m.cron_interval_hours(e), e)


class Test走査で対象を決める(unittest.TestCase):
    def test_scheduleを持つものだけ拾う(self):
        root = fake_root({"a.yml": DAILY, "b.yml": NO_CRON, "c.yml": WEEKLY})
        got = m.scheduled_workflows(root)
        self.assertEqual(sorted(got), ["a.yml", "c.yml"])
        self.assertEqual(got["a.yml"], 24.0)
        self.assertEqual(got["c.yml"], 168.0)

    def test_一覧を手で持たない(self):
        # 新しく足した定期実行が、何も書き足さずに見張られること。
        # **手で並べる方式はこれを落とす** —— 足した人が一覧を忘れる。
        root = fake_root({"brand-new.yml": DAILY})
        self.assertIn("brand-new.yml", m.scheduled_workflows(root))

    def test_複数のcronは短い方を取る(self):
        root = fake_root({"a.yml": "on:\n  schedule:\n"
                                   "    - cron: '0 6 * * 1'\n"
                                   "    - cron: '30 18 * * *'\n"})
        self.assertEqual(m.scheduled_workflows(root)["a.yml"], 24.0)

    def test_走査先が無ければ空(self):
        self.assertEqual(m.scheduled_workflows(tempfile.mkdtemp()), {})


class Test1本の判定(unittest.TestCase):
    def test_直近に緑があれば緑(self):
        code, _ = m.check_one("a.yml", 24.0, [run_at(5)], NOW)
        self.assertEqual(code, 0)

    def test_上限を越えた緑は赤(self):
        # 日次の上限は 24*2+6 = 54h。
        code, lines = m.check_one("a.yml", 24.0, [run_at(60)], NOW)
        self.assertEqual(code, 1)
        self.assertIn("緑になっていません", "\n".join(lines))

    def test_1回の取りこぼしは許す(self):
        code, _ = m.check_one("a.yml", 24.0, [run_at(30)], NOW)
        self.assertEqual(code, 0)

    def test_赤が続いても最後の緑で測る(self):
        # **結末の種類で判断しない。** 直近が赤でも、上限内に緑があれば緑。
        runs = [run_at(2, "failure"), run_at(26, "failure"), run_at(50)]
        code, _ = m.check_one("a.yml", 24.0, runs, NOW)
        self.assertEqual(code, 0)

    def test_cancelledだけでも赤になる(self):
        # ★**`cancelled` は失敗通知が飛ばない。** 上限に当たった
        # gitleaks-full の 4 晩がこれで、画面上は「誰かが止めた」ように見えた。
        runs = [run_at(2, "cancelled"), run_at(26, "cancelled"),
                run_at(50, "cancelled")]
        code, lines = m.check_one("a.yml", 24.0, runs, NOW)
        self.assertEqual(code, 1)
        self.assertIn("緑がありません", "\n".join(lines))
        self.assertIn("cancelled", "\n".join(lines))

    def test_run無しは赤(self):
        # **見つからないことを緑と読まない。** 無効化か改名で、どちらも
        # 「確かめられていない」。
        code, lines = m.check_one("a.yml", 24.0, [], NOW)
        self.assertEqual(code, 1)
        self.assertIn("一度も走っていません", "\n".join(lines))

    def test_取得できなければ2(self):
        # 0 件と読み違えない。取得の失敗で緑を返すと検査が居なくなる。
        code, lines = m.check_one("a.yml", 24.0, None, NOW)
        self.assertEqual(code, 2)
        self.assertIn("確かめられていません", "\n".join(lines))

    def test_週次は週次の上限で測る(self):
        # 週次の上限は 168*2+6 = 342h。日次の上限（54h）で測ると、
        # 正常な週次が毎日赤になる。
        code, _ = m.check_one("a.yml", 168.0, [run_at(200)], NOW)
        self.assertEqual(code, 0)
        code, _ = m.check_one("a.yml", 168.0, [run_at(400)], NOW)
        self.assertEqual(code, 1)

    def test_createdAtの無い緑は数えない(self):
        code, _ = m.check_one("a.yml", 24.0, [{"conclusion": "success"}], NOW)
        self.assertEqual(code, 1)


class Test全体(unittest.TestCase):
    def test_全部緑なら0(self):
        root = fake_root({"a.yml": DAILY, "b.yml": WEEKLY})
        code, _ = m.check({"a.yml": [run_at(5)], "b.yml": [run_at(100)]},
                          root, NOW)
        self.assertEqual(code, 0)

    def test_1本でも赤なら1(self):
        root = fake_root({"a.yml": DAILY, "b.yml": WEEKLY})
        code, lines = m.check({"a.yml": [run_at(5)], "b.yml": [run_at(400)]},
                              root, NOW)
        self.assertEqual(code, 1)
        self.assertIn("b.yml", "\n".join(lines))

    def test_一覧に無いワークフローは赤(self):
        # ★走査が見つけた定期実行に対応する一覧が渡されなければ、
        # **黙って飛ばさない**。
        root = fake_root({"a.yml": DAILY})
        code, lines = m.check({}, root, NOW)
        self.assertEqual(code, 2)
        self.assertIn("確かめられていません", "\n".join(lines))

    def test_走査が何も見つけなければ2(self):
        # **0 本を「全部緑」と読まない。** 走査が効いていない状態である。
        root = fake_root({"a.yml": NO_CRON})
        code, lines = m.check({}, root, NOW)
        self.assertEqual(code, 2)
        self.assertIn("走査が効いていません", "\n".join(lines))

    def test_形が違えば2(self):
        root = fake_root({"a.yml": DAILY})
        for bad in ([], "文字列", 3, None):
            code, _ = m.check(bad, root, NOW)
            self.assertEqual(code, 2, repr(bad))

    def test_赤のときは予算ブロックの可能性を添える(self):
        # 予算ブロック中は全部が同時に古くなる。読む人が最初に見る先を示す。
        root = fake_root({"a.yml": DAILY})
        _, lines = m.check({"a.yml": [run_at(400)]}, root, NOW)
        self.assertIn("予算ブロック", "\n".join(lines))


class Test子プロセス(unittest.TestCase):
    """★**実時刻**を基準にした入力を渡す。

    `main()` は `datetime.now()` を見るので、固定した NOW 基準の入力だと
    実時刻が離れるほど齢が伸び、ある日から毎回落ちる
    （check_stuck_lane_test.py が 2026-10-29 に実際に踏んだ）。
    """

    def _run(self, payload, root):
        return subprocess.run(
            [sys.executable, SCRIPT], input=json.dumps(payload),
            capture_output=True, text=True, encoding="utf-8",
            env={**os.environ, "GATE_WATCH_ROOT": root})

    def test_緑は0で終わる(self):
        root = fake_root({"a.yml": DAILY})
        now = datetime.now(timezone.utc)
        p = self._run({"a.yml": [run_at(5, base=now)]}, root)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_古い緑は1で終わる(self):
        root = fake_root({"a.yml": DAILY})
        now = datetime.now(timezone.utc)
        p = self._run({"a.yml": [run_at(400, base=now)]}, root)
        self.assertEqual(p.returncode, 1, p.stdout + p.stderr)

    def test_JSONでなければ2で終わる(self):
        root = fake_root({"a.yml": DAILY})
        p = subprocess.run([sys.executable, SCRIPT], input="これは JSON ではない",
                           capture_output=True, text=True, encoding="utf-8",
                           env={**os.environ, "GATE_WATCH_ROOT": root})
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)

    def test_空の入力も2で終わる(self):
        root = fake_root({"a.yml": DAILY})
        p = subprocess.run([sys.executable, SCRIPT], input="",
                           capture_output=True, text=True, encoding="utf-8",
                           env={**os.environ, "GATE_WATCH_ROOT": root})
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)


class Test一覧の読み込み(unittest.TestCase):
    def test_無いファイルを空の配列にしない(self):
        # ★**取得できなかった（2）と、一度も走っていない（1）は別物。**
        # 空配列を置くと、取得の失敗を「一度も走っていません」と誤報する。
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "a.yml.json"), "w", encoding="utf-8") as fh:
            json.dump([run_at(5)], fh)
        got = m.load_runs_dir(d, ["a.yml", "b.yml"])
        self.assertIn("a.yml", got)
        self.assertNotIn("b.yml", got)

    def test_壊れたJSONも鍵を置かない(self):
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "a.yml.json"), "w", encoding="utf-8") as fh:
            fh.write("これは JSON ではない")
        self.assertEqual(m.load_runs_dir(d, ["a.yml"]), {})

    def test_runs_dirで判定まで通る(self):
        root = fake_root({"a.yml": DAILY})
        d = tempfile.mkdtemp()
        now = datetime.now(timezone.utc)
        with open(os.path.join(d, "a.yml.json"), "w", encoding="utf-8") as fh:
            json.dump([run_at(5, base=now)], fh)
        p = subprocess.run([sys.executable, SCRIPT, "--runs-dir", d],
                           capture_output=True, text=True, encoding="utf-8",
                           env={**os.environ, "GATE_WATCH_ROOT": root})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_runs_dirが空なら2(self):
        root = fake_root({"a.yml": DAILY})
        p = subprocess.run([sys.executable, SCRIPT, "--runs-dir",
                            tempfile.mkdtemp()],
                           capture_output=True, text=True, encoding="utf-8",
                           env={**os.environ, "GATE_WATCH_ROOT": root})
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)


class Test対象の一覧出力(unittest.TestCase):
    def test_listは名前だけを並べる(self):
        root = fake_root({"a.yml": DAILY, "b.yml": NO_CRON, "c.yml": WEEKLY})
        p = subprocess.run([sys.executable, SCRIPT, "--list"],
                           capture_output=True, text=True, encoding="utf-8",
                           env={**os.environ, "GATE_WATCH_ROOT": root})
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(p.stdout.split(), ["a.yml", "c.yml"])


class Test実リポジトリ(unittest.TestCase):
    def test_自分自身は見張らない(self):
        # 最初の実行では自分の緑がまだ無いので、除かないと必ず赤になる。
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.assertNotIn("scheduled-gates.yml", m.scheduled_workflows(root))
        self.assertIn("scheduled-gates.yml", m.SKIP)

    def test_実物のワークフローを読める(self):
        # 走査が実際の `.github/workflows/` で効くこと。**一時ディレクトリ
        # だけで試験すると、実物の書式に合っていなくても緑になる。**
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        got = m.scheduled_workflows(root)
        self.assertGreaterEqual(len(got), 5, f"拾えたのは {sorted(got)}")
        self.assertIn("gitleaks-full.yml", got)
        self.assertEqual(got["gitleaks-full.yml"], 24.0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
