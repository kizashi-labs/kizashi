#!/usr/bin/env python3
"""`ci-verdict` が **ci.yml の全ジョブ**を見ていることを留める。

    python3 scripts/ci_verdict_covers_jobs.py

## なぜ要るか

`ci.yml` の `changes` はパスを見て下流に何を走らせるか決めるジョブで、
11 本が `needs: changes` で繋がっています。**`changes` が落ちると、その
11 本は「失敗」ではなく「スキップ」になります** —— 経路フィルタで正しく
省かれたときと、外形がまったく同じです。

実測 (2026-10-06): 予算ブロック明けでランナーが混み、`changes` が
`timeout-minutes: 5` に当たりました（11:35:55 開始 -> 11:41:00、5 分 5 秒）。
GitHub は timeout 超過を `cancelled` として記録するので、**赤ではなく
取り消しとして現れ、`Server Tests` 以下は全部スキップ**になりました。
main の先端は、誰も気づかないまま CI の判定を持っていませんでした。

`ci-verdict` がその差を外に出します。ただし `needs:` は**手で並べた
一覧**なので、**ジョブが増えたら黙って抜けます** —— 受け皿から漏れた
ジョブは、また「スキップ」として見えなくなります。ここで留めます。
"""

import pathlib
import sys

import yaml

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

VERDICT = "ci-verdict"
CI = pathlib.Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml"


def main() -> int:
    doc = yaml.safe_load(CI.read_text(encoding="utf-8"))
    jobs = doc.get("jobs") or {}

    if VERDICT not in jobs:
        print("%s が ci.yml にありません。**受け皿が無いと、changes が落ちた run は"
              " まるごとスキップとして通ります**" % VERDICT)
        return 1

    verdict = jobs[VERDICT]

    # `if: always()` が無いと、上流が落ちた瞬間にこのジョブ自身がスキップされ、
    # **いちばん要るときに何も言いません。**
    cond = str(verdict.get("if") or "")
    if "always()" not in cond:
        print("%s に `if: always()` がありません（いまは %r）。"
              "**上流が落ちると受け皿ごとスキップされます**" % (VERDICT, cond))
        return 1

    needs = verdict.get("needs") or []
    if isinstance(needs, str):
        needs = [needs]

    expected = {name for name in jobs if name != VERDICT}
    missing = sorted(expected - set(needs))
    unknown = sorted(set(needs) - expected)

    if missing:
        print("%s の needs に入っていないジョブがあります: %s" % (VERDICT, " ".join(missing)))
        print("**漏れたジョブが取り消されても、一覧では経路フィルタのスキップと"
              "区別がつきません。**needs に足してください")
        return 1

    if unknown:
        print("%s の needs に、ci.yml に無いジョブが並んでいます: %s"
              % (VERDICT, " ".join(unknown)))
        print("名前が変わったか消えたかです。**GitHub は未知の needs で"
              "ワークフローごと読めなくなります**")
        return 1

    print("%s は %d 本すべてを見ています" % (VERDICT, len(expected)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
