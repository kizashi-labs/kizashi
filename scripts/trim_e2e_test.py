#!/usr/bin/env python3
"""公開版の E2E を刈る道具（scripts/public-snapshot/trim-e2e.py）の検査。

**外しすぎも、外し足りないのも、生成は成功に見える。** 外し足りないと公開
リポジトリの夜間の検査が毎晩赤になり（2026-12-27 に 69 件）、外しすぎると
試験が減ったまま緑になる。

使い方: python3 scripts/trim_e2e_test.py
"""
import importlib.util
import re
import sys
import tempfile
import unittest
from pathlib import Path

# 手元（Windows の cp932）でも読める形で出す。ratchet_mirror_test.py と同じ。
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "scripts/public-snapshot/trim-e2e.py"

if not TOOL.parent.exists():
    # 公開版は生成器を同梱しない。
    print("scripts/public-snapshot/ が無い木なので、検査するものがありません")
    sys.exit(0)

spec = importlib.util.spec_from_file_location("trim_e2e", TOOL)
T = importlib.util.module_from_spec(spec)
spec.loader.exec_module(T)


def routes(*pages: str):
    with tempfile.TemporaryDirectory() as d:
        app = Path(d)
        for p in pages:
            (app / p).mkdir(parents=True, exist_ok=True)
            (app / p / "page.tsx").write_text("", encoding="utf-8")
        return T.load_routes(app)


def run(src: str, *pages: str):
    out, kept, dropped = T.trim(src.strip("\n").split("\n"), routes(*pages))
    return "\n".join(out), kept, dropped


class Trim(unittest.TestCase):
    def test_無い画面を開く試験だけを注記ごと外す(self):
        out, kept, dropped = run("""
test.describe('x', () => {
  test('在る', async ({ page }) => {
    await page.goto('/alerts?severity=high')
  })

  // 無い画面の説明
  test('無い', async ({ page }) => {
    await page.goto('/mitre')
  })
})
""", "alerts")
        self.assertEqual((kept, dropped), (1, 1))
        self.assertIn("在る", out)
        self.assertNotIn("無い", out)
        self.assertTrue(out.endswith("  })\n})"), out)

    def test_beforeEachが無い画面なら中の試験を全部外す(self):
        out, kept, dropped = run("""
test.describe('x', () => {
  test.beforeEach(async ({ page }) => {
    await page.goto('/ueba')
  })
  test('a', async ({ page }) => {
    await page.reload()
  })
  test('b', async ({ page }) => {
    await page.reload()
  })
})
""", "alerts")
        self.assertEqual((out, kept, dropped), ("", 0, 2))

    def test_無い画面へ移ることを確かめる試験も外す(self):
        _, kept, dropped = run("""
test('移る', async ({ page }) => {
  await page.goto('/dashboard')
  await expect(page).toHaveURL(/\\/mitre/, { timeout: 5000 })
})
""", "dashboard")
        self.assertEqual((kept, dropped), (0, 1))

    def test_動的な区切りと括弧の区切りを読む(self):
        src = """
test('a', async ({ page }) => {
  await page.goto(`/alerts/${id}`)
  await page.goto('/login')
})
"""
        self.assertEqual(run(src, "alerts/[id]", "(auth)/login")[1:], (1, 0))
        # 前方一致で「在る」と読まない。
        self.assertEqual(run(src, "alerts", "(auth)/login")[1:], (0, 1))

    def test_本流のE2Eを全部読める_在る画面の試験は外さない(self):
        app = ROOT / "frontend/app"
        # next.config.js の転送は page.tsx を持たないが、本流では開ける。
        moved = re.findall(r"source: '(/[\w/-]+)'",
                             (ROOT / "frontend/next.config.js").read_text(encoding="utf-8"))
        r = T.load_routes(app) + [re.compile(f"^{re.escape(m)}$") for m in moved]
        total = 0
        for f in sorted((ROOT / "frontend/e2e").glob("**/*.spec.ts")):
            lines = f.read_text(encoding="utf-8").splitlines()
            out, kept, dropped = T.trim(lines, r)
            self.assertEqual(dropped, 0, f"{f.name}: 本流に無い画面を開いています")
            if kept:
                self.assertEqual(out, lines, f.name)
            total += kept
        self.assertGreater(total, 200, "走査が空回りしています")


if __name__ == "__main__":
    unittest.main()
