#!/usr/bin/env python3
"""公開版の上限表が、本流の上限と食い違っていないこと。

`scripts/public-snapshot/adjust-ratchets.py` は、公開版の木で上限を
引き上げるために **本流の値の写し** を持っている:

    ("UNROUTED_READ_CEILING", 84, 88)
       名前                    本流  公開版

第 2 要素は「本流はこの値のはず」という控えで、生成時に実際の値と
突き合わせる。食い違うと `adjust-ratchets.py` は落ちる。

── なぜ本流側に検査が要るか ──────────────────────────────────────

**落ちるのは公開版を生成したときで、本流の CI はそこを通らない。**
本流の上限を動かした PR は緑のまま通り、公開版を作ろうとした人だけが
気づく。

`adjust-ratchets.py` 自身の註に、同じことが 2 回起きたと書いてある:

    2026-09-08  NAV_PENDING が 59 のまま取り残されていた（本流は #1055 で 55）
    2026-09-11  #1097 / #1099 / #1108 の 3 本ぶんが丸ごと取り残されていた
                「註にそう書いてあっても防げていません」

註では防げなかったので、検査にする。この検査は Mutation Harness
（`scripts-test`）から走り、**そのジョブは `if:` を持たないので
どの差分でも走る** —— フロントに触らない PR でも、上限を動かせば落ちる。

── もう 1 つ、静かに素通りする道がある ────────────────────────────

`adjust-ratchets.py` の突き合わせはこう書かれている:

    if cur == now: continue      # ← 本流が偶然 公開版の値と一致すると飛ばす
    if cur != was: エラー

本流が 84 → 88 に**上がった**場合、`now`（88）と一致するので
`continue` に落ち、控えが古いまま何も言われない。ここはその場合も落とす
（控えと本流が違えば、一致した先が何であっても指摘する）。

使い方: python3 scripts/ratchet_mirror_test.py
"""

import importlib.util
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
ADJUST = ROOT / "scripts" / "public-snapshot" / "adjust-ratchets.py"

# **走査が空振りしていないことの床。** 表が空でも「食い違いなし」で
# 緑になるのがいちばん高くつく。
MIN_ENTRIES = 3
MIN_FILES = 2


def load_table():
    """ハイフン入りのファイル名なので、パス指定で読み込む。"""
    spec = importlib.util.spec_from_file_location("adjust_ratchets", ADJUST)
    if spec is None or spec.loader is None:
        print(f"!! {ADJUST} を読み込めません", file=sys.stderr)
        sys.exit(1)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.OSS_ROUTE_CEILINGS


def current_value(path: Path, name: str):
    """本流の実際の値。字下げごと拾う（describe の中にある宣言がある）。"""
    if not path.exists():
        return None, f"{path} がありません"
    src = path.read_text(encoding="utf-8")
    m = re.search(r"^[ \t]*const %s = (\d+)$" % re.escape(name), src, re.M)
    if not m:
        return None, f"{path.name} に {name} の宣言が見つかりません"
    return int(m.group(1)), None


def main() -> int:
    table = load_table()

    entries = 0
    problems = []
    for rel, rows in table.items():
        path = ROOT / rel
        for name, was, oss in rows:
            entries += 1
            cur, err = current_value(path, name)
            if err:
                problems.append(f"  {rel}: {err}")
                continue
            if cur != was:
                problems.append(
                    f"  {rel} の {name}: 本流は {cur}、"
                    f"adjust-ratchets.py の控えは {was}\n"
                    f"      → 公開版の実数を測り直して "
                    f"(\"{name}\", {cur}, <公開版の実数>) に直してください"
                )

    # **0 件を検査して緑を返さない。**
    if entries < MIN_ENTRIES or len(table) < MIN_FILES:
        print(f"!! 走査が届いていません: {entries} 項目 / {len(table)} ファイル"
              f"（床 {MIN_ENTRIES} / {MIN_FILES}）", file=sys.stderr)
        return 1

    if problems:
        print("!! 公開版の上限表が本流と食い違っています。", file=sys.stderr)
        print("!! **本流の CI はここを読まないので、公開版を生成する人だけが"
              "気づきます。**", file=sys.stderr)
        for p in problems:
            print(p, file=sys.stderr)
        return 1

    print(f"公開版の上限表: {entries} 項目すべて本流と一致")
    return 0


if __name__ == "__main__":
    sys.exit(main())
