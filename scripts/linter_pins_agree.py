#!/usr/bin/env python3
"""リンタの固定版が**全部の置き場所で一致している**ことを留める。

    python3 scripts/linter_pins_agree.py

## なぜ要るか

`staticcheck` の固定は **3 か所**にあります（CLAUDE.md がそう書いています）:

    .github/workflows/ci.yml           Server Lint (Go) の go install
    .github/workflows/ci.yml           agent 側の go install
    .github/workflows/ci-selfhosted.yml  want=

**ずれると、自前ランナーと GitHub ランナーで指摘が変わります。** 片方で緑・
もう片方で赤になり、しかも「どちらが正しいか」が分かりません。版が違えば
staticcheck の指摘は実際に違うので、これは好みの問題ではなく判定の問題です。

実測 (2026-11-06、#1693): Go を 1.26.10 -> 1.27.3 に上げたとき、`v0.7.0` は
Go 1.27 のコードを**解析できず**、指摘ではなく内部エラーを並べました
（`export data version 5 is greater than maximum supported version 2`）。
3 か所を手で `v0.8.2` に揃えましたが、**次に上げる人が 1 か所を忘れても
誰も気づきません。**

## 置き場所の検出と、版の読み取りを分ける

★**ここが要点。** 最初は「版を抜き出せた箇所」だけを数えていた。すると
**1 か所の書き方が変わったとき、その 1 件が黙って落ちて、残りで『一致』に
なる。** #1791 のレビュー指摘 P2 で、実際に再現した:

    want=v0.8.2  ->  want="v0.9.0"     （自前ランナーだけ引用符付き・版も違う）
    => staticcheck: v0.8.2（2 か所で一致）  終了コード 0

**このゲートが防ぐはずの食い違いを、そのまま通していた。**

そこで、まず**置き場所**（その道具を入れている段）を見つけ、**それぞれから
版が読めること**を別に確かめます。読めない置き場所があれば、ほかが揃って
いても赤です。

## 何を見るか

1 つの道具につき、置き場所が 2 か所以上あれば一致を見ます。**1 か所しか
無い道具は、ずれようがないので一致は見ません**（`golangci-lint` の
`version:` は現状 1 か所）。置き場所が増えたら自動的に対象になります。

**0 か所なら赤。** 書き方が変わって見つけられなくなったとき、「一致して
いる」ではなく「見ていない」が正しい答えです。
"""

from __future__ import annotations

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
WORKFLOWS = ROOT / ".github" / "workflows"

# 版の形。`v0.8.2` / `v2.15.0`。引用符や前後の語は問わない。
VERSION = re.compile(r"v\d+(?:\.\d+)+")


class Site:
    """その道具を固定している 1 か所。"""

    def __init__(self, where: str, text: str) -> None:
        self.where = where  # ファイル名:行
        self.text = text.strip()  # 置き場所の本文（版が読めないとき出す）
        m = VERSION.search(text)
        self.version = m.group(0) if m else None


def staticcheck_sites(name: str, lines: list[str]) -> list[Site]:
    """`go install …/cmd/staticcheck@…` と、staticcheck の段の `want=…`。

    `want=` はそれ自体に道具の名前が無いので、**同じ段に staticcheck が
    現れること**で見分ける（前後 10 行を見る）。道具名ごと書き換えられたら
    置き場所が 0 件になり、それは別途赤になる。
    """
    out: list[Site] = []
    for i, line in enumerate(lines):
        if "cmd/staticcheck@" in line:
            # `staticcheck@$want` / `@${{ … }}` は**同じ固定を参照している
            # だけ**で、別の置き場所ではない。版はその変数の側にある。
            after = line.split("cmd/staticcheck@", 1)[1]
            if after.lstrip().startswith(("$", '"$', "'$")):
                continue
            out.append(Site(f"{name}:{i + 1}", line))
            continue
        if re.search(r"\bwant\s*=", line):
            window = "\n".join(lines[max(0, i - 10) : i + 11])
            if "staticcheck" in window:
                out.append(Site(f"{name}:{i + 1}", line))
    return out


def golangci_sites(name: str, lines: list[str]) -> list[Site]:
    """`golangci-lint-action@…` を使う段の `version:` 行。"""
    out: list[Site] = []
    for i, line in enumerate(lines):
        if "golangci/golangci-lint-action@" not in line:
            continue
        for j in range(i, min(len(lines), i + 6)):
            if re.search(r"^\s*version\s*:", lines[j]):
                out.append(Site(f"{name}:{j + 1}", lines[j]))
                break
        else:
            # 段は在るのに `version:` が無い = 固定していない。
            out.append(Site(f"{name}:{i + 1}", line + "  （version: が無い）"))
    return out


FINDERS = {
    "staticcheck": staticcheck_sites,
    "golangci-lint": golangci_sites,
}


def collect() -> dict[str, list[Site]]:
    found: dict[str, list[Site]] = {k: [] for k in FINDERS}
    for path in sorted(WORKFLOWS.glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        # 注記の中の例を数えない。行頭が `#` の行は**空行に置き換える**。
        # 消すと行数が縮み、報告が別の行を指す（最初は消していて、
        # `ci.yml:329` を `148` と報告した）。
        lines = [
            "" if line.lstrip().startswith("#") else line
            for line in text.split("\n")
        ]
        for tool, finder in FINDERS.items():
            found[tool].extend(finder(path.name, lines))
    return found


def main() -> int:
    found = collect()
    problems: list[str] = []

    for tool, sites in sorted(found.items()):
        if not sites:
            problems.append(
                f"{tool}: 置き場所を 1 か所も見つけられませんでした。\n"
                f"  書き方が変わったなら FINDERS も直してください。\n"
                f"  **「一致している」ではなく「見ていない」が正しい答えです。**"
            )
            continue

        # ★ 版が読めない置き場所は、ほかが揃っていても赤。
        unreadable = [s for s in sites if s.version is None]
        if unreadable:
            detail = "\n    ".join(f"{s.where}: {s.text}" for s in unreadable)
            problems.append(
                f"{tool}: 版を読めない置き場所が {len(unreadable)} か所あります。\n"
                f"    {detail}\n"
                f"  **読めない 1 か所を黙って落とすと、残りだけで「一致」に"
                f"なります。** それはこの検査が防ぐはずの食い違いです。"
            )
            continue

        versions = sorted({s.version for s in sites})
        where = "\n    ".join(f"{s.where}: {s.version}" for s in sites)
        if len(sites) == 1:
            print(f"{tool}: {versions[0]}（1 か所。一致は見ません）")
            print(f"    {sites[0].where}")
        elif len(versions) > 1:
            problems.append(
                f"{tool}: 版が {len(versions)} 種類あります（{', '.join(versions)}）。\n"
                f"    {where}\n"
                f"  **ずれると自前ランナーと GitHub ランナーで指摘が変わります。**\n"
                f"  片方で緑・もう片方で赤になり、どちらが正しいか分かりません。"
            )
        else:
            print(f"{tool}: {versions[0]}（{len(sites)} か所で一致）")
            for s in sites:
                print(f"    {s.where}")

    if problems:
        print()
        for p in problems:
            print(f"NG: {p}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
