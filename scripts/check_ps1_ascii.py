#!/usr/bin/env python3
"""`ssm-run-ps.sh` に渡す `.ps1` が ASCII だけで書かれていることを確かめる。

## なぜ要るか

`deploy/scripts/ssm-run-ps.sh` は送る前に**ファイル全体**を検査して終了コード 2 で
落ちる。AWS CLI が要求の paramfile を cp932 として復号するので、非 ASCII が
1 バイトでも入ると端末まで行って `text contents could not be decoded` になるからだ。

★**落ちるのは「注記も含めて」である。** CLAUDE.md がこの制約を書いているのに、
2026-12-08 に `deploy/scripts/enable-psmodule-logging.ps1` が日本語の文書名を
3 か所の注記に書いて踏んだ。**出力の文字列は全部 ASCII にしていたのに、参照した
文書の名前だけが日本語だった** —— しかもその呼び出し方は、そのスクリプト自身の
`.EXAMPLE` と文書に**手順として**書いてあった。つまり**手順として書いたものが
実行できない**状態だった。

## 対象は「実際に渡しているもの」だけ

★**最初は `deploy/` 配下の `.ps1` を全部見ようとして間違えた。** その版は 7 本を
赤にしたが、**どれも意図して非 ASCII だった**:

	deploy/install/install.ps1            UTF-8 BOM ＋日本語。端末へ落として直接動かす。
	                                      BOM は Go 側の TestTheWindowsInstallerKeepsItsBom が
	                                      見張っており、ASCII 化は**壊す変更**になる
	deploy/install/tests/Verify-…ps1      「UTF-8 BOM 付きで保存すること」と自分で書いている
	deploy/validation/atomic-runner*.ps1  コンソールへ貼る用

**制約は「`.ps1` だから」ではなく「`ssm-run-ps.sh` に渡すから」生じる。** だから
対象を手で並べるのではなく、**リポジトリの中の呼び出しから導く** —— `ssm-run-ps.sh`
と同じ行に現れる `.ps1` のパスを集め、実在するものを検査する。呼び出しを書けば
対象に入るので、一覧が古くなることがない。

実在しないパス（`local-script.ps1` のような使い方の例示）は数に入れず、**何本を
飛ばしたかを出す** —— 「0 本検査して ok」を通さないため。

## もう 1 つの規則と衝突しない

`server/internal/store/powershell_bom_test.go` の
`TestPowerShellScriptsWithNonASCIIHaveBOM` が逆向きの規則を持っている:

	あちら  非 ASCII の .ps1 は UTF-8 BOM が必須
	        （Windows PowerShell 5.1 は BOM が無いと ANSI として読み、
	        実行の前にパースエラーで落ちる。2026-08-05 に実測）
	こちら  ssm-run-ps.sh に渡す .ps1 は ASCII だけ
	        （AWS CLI が paramfile を cp932 として復号する）

**ASCII のファイルは BOM を要らないので、両方を同時に満たせない .ps1 は無い。**
2026-12-08 に私（この検査を書いた側）はこれを取り違えて `deploy/` 配下を全部
ASCII にしようとし、**あちらが意図して非 ASCII ＋ BOM にしているファイルを
7 本赤にした**。直す前に両方を読むこと。
"""

import pathlib
import re
import sys

# **手元（Windows の cp932）でも読める形で出す。** 既定のままだと日本語の
# 書き出しで UnicodeEncodeError になり、**検査の中身ではなく環境のせいで落ちる**。
# `internal/envcheck` の TestScriptsWithPrintReconfigureStdout がこれを見張っている。
#
# ★**共通モジュールに出せない。** CI は `python3 -I` で流すので、兄弟モジュールの
#   import が通らない（`-I` は `-P` を含む）。この 6 行の重複はそのための形である。
#
# ★**この検査自身がこれを忘れて落ちた（2026-12-08）。** cp932 の復号を見張る
#   道具が、cp932 の符号化で落ちていた。
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

ROOT = pathlib.Path(__file__).resolve().parent.parent

# 呼び出しを探す範囲。`.git` と依存物は見ない。
SEARCH_SUFFIXES = {".md", ".sh", ".ps1", ".yml", ".yaml", ".go", ".py"}
SKIP_DIRS = {".git", "node_modules", "vendor", ".claude", "gen"}

# 同じ行に `ssm-run-ps.sh` があるとき、その行から拾う `.ps1` のパス。
PS1_IN_LINE = re.compile(r"[A-Za-z0-9_./\\-]+\.ps1")

# 通す ASCII: 空白〜チルダ（0x20-0x7E）＋ タブ ＋ LF ＋ CR。
ALLOWED = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}


def invocation_targets():
    """`ssm-run-ps.sh` と同じ行に現れる .ps1 のパスを集めて返す。"""
    found = set()
    for p in ROOT.rglob("*"):
        if not p.is_file() or p.suffix not in SEARCH_SUFFIXES:
            continue
        if any(part in SKIP_DIRS for part in p.relative_to(ROOT).parts):
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if "ssm-run-ps.sh" not in text:
            continue
        for line in text.splitlines():
            if "ssm-run-ps.sh" not in line:
                continue
            for m in PS1_IN_LINE.findall(line):
                found.add(m.replace("\\", "/").lstrip("./"))
    return found


def offending(path: pathlib.Path):
    """(行番号, 1 行, その行の最初の違反バイト) を返す。"""
    out = []
    for lineno, line in enumerate(path.read_bytes().split(b"\n"), start=1):
        bad = [b for b in line if b not in ALLOWED]
        if bad:
            # 行の表示は失敗しうるので置換して出す（検査自身が落ちないように）。
            out.append((lineno, line.decode("utf-8", errors="replace").rstrip(), bad[0]))
    return out


def main() -> int:
    targets = invocation_targets()
    if not targets:
        print("NG  ssm-run-ps.sh を使っている行が 1 つも見つかりません。"
              "検査の探し方が壊れているか、呼び出しが消えました "
              "（0 件は「通った」ではありません）", file=sys.stderr)
        return 1

    checked, skipped, bad = [], [], 0
    for rel in sorted(targets):
        f = ROOT / rel
        if not f.is_file():
            skipped.append(rel)
            continue
        checked.append(rel)
        hits = offending(f)
        if not hits:
            print(f"ok  {rel}")
            continue
        bad += 1
        print(f"NG  {rel}: 非 ASCII が {len(hits)} 行にあります。"
              f"**ssm-run-ps.sh は送る前にファイル全体を検査して落ちます**"
              f"（AWS CLI が paramfile を cp932 として復号するため）。"
              f"注記も ASCII にしてください", file=sys.stderr)
        for lineno, shown, b in hits[:10]:
            print(f"    {rel}:{lineno} (0x{b:02x}) {shown}", file=sys.stderr)
        if len(hits) > 10:
            print(f"    … 他 {len(hits) - 10} 行", file=sys.stderr)

    if skipped:
        # 例示のパス（local-script.ps1 など）。**黙って飛ばさない。**
        print(f"（実在しないパスを {len(skipped)} 本飛ばしました: "
              f"{', '.join(skipped)}）")

    if not checked:
        print("NG  呼び出しは見つかりましたが、実在する .ps1 が 1 本もありません",
              file=sys.stderr)
        return 1
    if bad:
        return 1
    print(f"ok — ssm-run-ps.sh に渡す .ps1 {len(checked)} 本はすべて ASCII です")
    return 0


if __name__ == "__main__":
    sys.exit(main())
