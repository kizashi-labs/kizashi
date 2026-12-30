#!/usr/bin/env python3
"""scripts/ci_verdict_message.py の試験。

    python3 scripts/ci_verdict_message_test.py

ネットワークも API も呼ばない（ジョブ一覧は実測の形を写した JSON を渡す）。
"""
import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ci_verdict_message as m  # noqa: E402


def job(name, conclusion, runner_id=None, steps=None):
    """実測の形。割り当たらなかったジョブは runner_id 0 で steps を持たない。"""
    j = {"name": name, "conclusion": conclusion}
    if runner_id is not None:
        j["runner_id"] = runner_id
    if steps is not None:
        j["steps"] = steps
    return j


STEP = [{"name": "Set up job", "conclusion": "success"}]


class ClassifyTest(unittest.TestCase):
    def test_a_job_that_never_reached_a_runner_is_found(self):
        # 2026-10-27 実測: runner_id 0・runner_name ""・steps 欠落・2 秒。
        text = json.dumps({"jobs": [
            job("Changed areas", "failure", runner_id=0),
            job("Windows platform tests", "failure", runner_id=0),
        ]})
        verdict, stuck = m.classify(text)
        self.assertEqual(verdict, m.UNASSIGNED)
        self.assertEqual(stuck, ["Changed areas", "Windows platform tests"])

    def test_a_real_failure_is_not_called_unassigned(self):
        # 2026-10-06 実測の側: ランナーに乗って落ちた。再実行が正しい助言。
        text = json.dumps({"jobs": [
            job("Changed areas", "failure", runner_id=23, steps=STEP),
        ]})
        self.assertEqual(m.classify(text)[0], m.ASSIGNED)

    def test_queued_and_skipped_jobs_are_not_evidence(self):
        # どちらもランナーを持たないが、故障の証拠ではない。
        text = json.dumps({"jobs": [
            job("Mutation Harness", None, runner_id=0),
            job("Agent Tests (Go)", "skipped", runner_id=0),
            job("Changed areas", "failure", runner_id=23, steps=STEP),
        ]})
        verdict, stuck = m.classify(text)
        self.assertEqual(verdict, m.ASSIGNED)
        self.assertEqual(stuck, [])

    def test_a_job_with_steps_but_no_runner_id_is_not_unassigned(self):
        # 片方だけでは判定しない。
        text = json.dumps({"jobs": [job("X", "failure", runner_id=0, steps=STEP)]})
        self.assertEqual(m.classify(text)[0], m.ASSIGNED)

    # ---- 読めないときに「割り当ては正常だった」と言わない ----

    def test_unreadable_input_is_unknown_not_assigned(self):
        for bad in (None, "", "{", "null", "[]", json.dumps({"jobs": []}),
                    json.dumps({"jobs": "nope"}), json.dumps({"total_count": 3})):
            with self.subTest(bad=bad):
                self.assertEqual(m.classify(bad)[0], m.UNKNOWN)


class MessageTest(unittest.TestCase):
    def test_the_unassigned_message_forbids_re_running(self):
        msg = m.message("failure", m.UNASSIGNED, ["Changed areas"])
        self.assertIn("再実行しないこと", msg)
        self.assertIn(m.DOC, msg)
        # **「再実行してください」と言ってはいけない場面。**
        self.assertNotIn("再実行してください", msg)

    def test_the_real_failure_message_still_asks_for_a_re_run(self):
        msg = m.message("cancelled", m.ASSIGNED, [])
        self.assertIn("再実行してください", msg)

    def test_the_unknown_message_commits_to_neither(self):
        msg = m.message("failure", m.UNKNOWN, [])
        self.assertIn("判定できません", msg)
        self.assertIn("runner_id", msg)
        self.assertNotIn("再実行しないこと", msg)
        # 「再実行してください」で終わらない（それが元の欠陥）。
        self.assertFalse(msg.rstrip().endswith("再実行してください"))

    def test_every_message_names_the_result_it_saw(self):
        for verdict in (m.UNASSIGNED, m.ASSIGNED, m.UNKNOWN):
            with self.subTest(verdict=verdict):
                self.assertIn("cancelled", m.message("cancelled", verdict, ["a"]))


class MainTest(unittest.TestCase):
    def run_main(self, argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = m.main(argv)
        return code, buf.getvalue()

    def test_success_passes_without_an_error_annotation(self):
        code, out = self.run_main(["--changes-result", "success"])
        self.assertEqual(code, 0)
        self.assertNotIn("::error::", out)

    def test_a_missing_jobs_file_is_unknown_and_still_fails(self):
        # curl が落ちても、ゲートは黙らず・勝手に片方へ倒さない。
        code, out = self.run_main(
            ["--changes-result", "failure", "--jobs", "/nonexistent/jobs.json"])
        self.assertEqual(code, 1)
        self.assertIn("unknown", out)
        self.assertIn("::error::", out)

    def test_the_annotation_is_a_single_line(self):
        # 改行を含むと GitHub の注釈が途中で切れる。
        _, out = self.run_main(["--changes-result", "failure"])
        err = [ln for ln in out.splitlines() if ln.startswith("::error::")]
        self.assertEqual(len(err), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
