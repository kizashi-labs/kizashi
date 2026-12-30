#!/usr/bin/env python3
"""ci-local.sh が ci.yml の全ステップを引き受けているか検査する。

**なぜ要るか。** GitHub Actions が止まっている間 (2026-09-16〜、復旧は翌月予定)、
ゲートを回す唯一の手段が `scripts/ci-local.sh` になる。そこで怖いのは
「スクリプトが古くなって、CI にはあるのにローカルでは回らない検査が黙って増える」
ことである。**回っていない検査は、緑に見える。** この repo が何度も踏んでいる形で、
CI が無い期間はそれを止めるものが他に無い。

そこで**候補は ci.yml から導出**し、ci-local.sh 側の宣言と突き合わせる。
ci.yml にステップを足したら、ci-local.sh に

    RUNS   "job:ステップ名"      … ローカルで回している
    SKIPS  "job:ステップ名"  "理由"  … ローカルでは回せない (理由必須)

のどちらかを書くまでこの検査が落ちる。**黙って漏れない。**

使い方: python3 scripts/ci_local_covers_ci.py
"""
import re
import sys
from pathlib import Path

# **手元（Windows の cp932）でも読める形で出す。** 既定のままだと日本語の
# 書き出しで UnicodeEncodeError になり、**検査の中身ではなく環境のせいで落ちる**
# （通ったのに非ゼロで終わるので「手元で回したら赤だった」と読めてしまう）。
#
# ★**共通モジュールに出せない。** CI は `python3 -I` で流すので、兄弟モジュールの
#   import が通らない（`-I` は `-P` を含む。実測 2026-11-16: ModuleNotFoundError）。
#   この 6 行の重複はそのための形である。まとめないこと。
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

ROOT = Path(__file__).resolve().parent.parent
CI = ROOT / ".github/workflows/ci.yml"
LOCAL = ROOT / "scripts/ci-local.sh"

# ci.yml 側で、そもそもゲートではないステップ。**接頭辞ではなく完全一致**で持つ
# (接頭辞にすると "Upload coverage to Codecov" を消すつもりの規則が
# "Upload agent binaries" まで消す、といった取りこぼしが起きる)。
NOT_A_GATE = {
    "Set up Go", "Set up Python", "Install dependencies",
    "Install Python SDK dev dependencies", "Install TypeScript SDK dependencies",
    "Install govulncheck", "Install yara CLI", "Install PyYAML",
    "Download Go modules", "Install frontend dependencies",
    "Upload coverage report", "Upload coverage to Codecov",
    "Upload build", "Upload agent binaries", "Download all agent artifacts",
    "Generate HTML coverage report", "Generate per-package coverage table",
    "Generate coverage badge JSON", "Post coverage comment on PR",
    "Commit binaries to repository",
    # Server Tests (Go) を shard に分けたときの付帯ステップ（2026-10-07）。
    # キャッシュの出し入れ・所要時間の注釈・成果物の受け渡しで、合否は持たない。
    "Restore Go build cache", "Save Go build cache",
    # 上のキャッシュの鍵に使う週番号を出すだけ（2026-10-14、#1509）。
    "Cache week",
    "Restore ESLint cache", "Save ESLint cache",
    "Per-package test durations", "Upload coverage profile (shard)",
    "Download coverage profiles",
}


def ci_steps():
    """ci.yml から (job, step 名) を拾う。"""
    job = None
    out = []
    for line in CI.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^  ([a-z0-9-]+):\s*$", line)
        if m:
            job = m.group(1)
            continue
        m = re.match(r"^\s*- name: (.+?)\s*$", line)
        if m and job:
            name = m.group(1)
            if name not in NOT_A_GATE:
                out.append(f"{job}:{name}")
    return out


def declared():
    """ci-local.sh の RUNS / SKIPS 宣言を拾う。"""
    runs, skips = set(), set()
    for line in LOCAL.read_text(encoding="utf-8").splitlines():
        m = re.match(r'^\s*RUNS\s+"([^"]+)"', line)
        if m:
            runs.add(m.group(1))
        m = re.match(r'^\s*SKIPS\s+"([^"]+)"\s+"([^"]*)"', line)
        if m:
            if not m.group(2).strip():
                print(f"SKIPS には理由が要ります: {m.group(1)}", file=sys.stderr)
                sys.exit(1)
            skips.add(m.group(1))
    return runs, skips


def main():
    if not LOCAL.exists():
        print(f"{LOCAL} がありません", file=sys.stderr)
        return 1
    steps = ci_steps()
    if len(steps) < 20:
        # 走査が壊れて 0 件になると「全部一致した」と同じ顔になる。
        print(f"ci.yml から {len(steps)} 件しか拾えていません。"
              f"走査が壊れています（ci.yml の書式が変わった？）", file=sys.stderr)
        return 1

    runs, skips = declared()
    covered = runs | skips
    missing = [s for s in steps if s not in covered]
    stale = sorted(covered - set(steps))

    ok = True
    if missing:
        ok = False
        print("ci.yml にあるのに ci-local.sh が引き受けていないステップ:", file=sys.stderr)
        for s in missing:
            print(f"  - {s}", file=sys.stderr)
        print('\nscripts/ci-local.sh に RUNS "..." か SKIPS "..." "理由" を足してください。',
              file=sys.stderr)
    if stale:
        ok = False
        print("\nci-local.sh が挙げているのに ci.yml に無いステップ（改名・削除？）:",
              file=sys.stderr)
        for s in stale:
            print(f"  - {s}", file=sys.stderr)

    if ok:
        print(f"ci-local.sh は ci.yml の {len(steps)} ステップを全て引き受けています "
              f"(実行 {len(runs)} / ローカル不可 {len(skips)})")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
