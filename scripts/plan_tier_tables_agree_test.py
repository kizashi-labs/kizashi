#!/usr/bin/env python3
"""plan_tier_tables_agree.py の判定そのものを留める。

**この種の検査は、壊れたときこそ緑になる。** 表を読む側が空を掘れば
「食い違いなし」と言い、課金に直結するずれを通す。なので**壊れたときに
落ちること**をここで確かめる。

    python3 scripts/plan_tier_tables_agree_test.py
"""

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import plan_tier_tables_agree as mod  # noqa: E402

MGR = mod.MANAGER.read_text(encoding="utf-8")
GATE = mod.GATE.read_text(encoding="utf-8")
TSX = mod.PLANGATE.read_text(encoding="utf-8")


def run(mgr=None, gate=None, tsx=None):
    sets, required, labels, problems = mod.parse_tables(
        MGR if mgr is None else mgr,
        GATE if gate is None else gate,
        TSX if tsx is None else tsx)
    if problems:
        return problems
    return mod.check(sets, required, labels)


class PlanTierTest(unittest.TestCase):
    def test_main_is_consistent(self):
        """本当の 3 枚は一致している。ここが赤いなら実際にずれている。"""
        self.assertEqual(run(), [])

    def test_catches_a_new_feature_missing_from_required_plan(self):
        """**実測 (2026-10-08) で既存テストが見逃した形。**

        Professional 以上に機能を追加し、requiredPlanFor には追加しない。
        その機能は既定値の Enterprise に落ち、Professional の顧客に
        「Enterprise が必要」と案内する。
        """
        mgr = MGR.replace(
            mod.DQ + "soar" + mod.DQ,
            mod.DQ + "soar" + mod.DQ + mod.NL + "	FeatureProbe = " +
            mod.DQ + "probe" + mod.DQ, 1)
        for plan in ("PlanProfessional", "PlanEnterprise"):
            i = mgr.index(plan + ": {")
            j = mgr.index("	}," , i)
            mgr = mgr[:j] + "		FeatureProbe," + mod.NL + mgr[j:]
        problems = run(mgr=mgr)
        self.assertTrue(any("probe" in p for p in problems), problems)

    def test_catches_a_wrong_label_on_the_screen(self):
        """画面の案内だけがされた形。買っても解放されないプランを案内する。"""
        tsx = TSX.replace(mod.SQ + "Professional" + mod.SQ,
                          mod.SQ + "Starter" + mod.SQ, 1)
        problems = run(tsx=tsx)
        self.assertTrue(problems, "案内のずれを見逃しました")

    def test_catches_an_empty_scan(self):
        """**走査が空を掘んだときに緑にならないこと。**

        表の名前が変わっただけで「一致」と言う検査は、何も守っていない。
        """
        broken = MGR.replace("planFeatures = map[string][]string{",
                             "planFeaturesRenamed = map[string][]string{", 1)
        self.assertTrue(run(mgr=broken), "planFeatures を読めなくても緑になりました")
        broken2 = TSX.replace("const featurePlanLabel: Record<string, string> = {",
                              "const renamed: Record<string, string> = {", 1)
        self.assertTrue(run(tsx=broken2), "featurePlanLabel を読めなくても緑になりました")


if __name__ == "__main__":
    unittest.main(verbosity=2)
