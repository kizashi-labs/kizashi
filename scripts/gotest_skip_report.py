#!/usr/bin/env python3
"""`go test -json` を読み、**SKIP の件数を見えるようにする**。

## なぜ要るか

`go test` は `-v` が無いと、全テストが skip したパッケージでも `ok` と出す。
**skip と pass がログ上で区別できない。** この repo は「DB が無いと skip して
ok を返す検査群」を 4 家族ぶん把握しているのに（記憶の索引）、**CI で実際に
何本が黙っているかを数えたことが一度も無い。**

2026-11-10 の走査では `t.Skip` の呼び出しが **348 箇所**（server 274 / agent 103）
あった。ただしガードの分類は走査窓 4 行での推定で、確定していない。
**実行結果で数えるのがこのスクリプトの役目**で、静的な推定を置き換える。

## 何をするか

- `-json` を標準入力で受け、**人が読める出力を標準出力に戻す**
  （落ちたパッケージは全部、通ったパッケージは `ok`/`?` の要約行だけ。
  素の `go test` と同じ密度に保ち、`go_test_timing.py` の正規表現も通る）
- test 単位の pass / fail / skip を数え、**skip したテスト名をパッケージごとに出す**
- `$GITHUB_STEP_SUMMARY` があれば要約を書く
- **1 本でも fail があれば終了コード 1**。判定を変えない

## 判定は変えない

件数を出すだけで、閾値は持たない。**まず数を見えるようにし、増えないことを
ゲートにするかは数が出てから決める**（カバレッジ門と同じ順番。閾値を先に
決めると、既存の skip が何本あるか分からないまま線を引くことになる）。
"""
import collections
import json
import os
import sys


def main() -> int:
    # ★**stdin も UTF-8 に固定すること。** 既定は環境の文字集合で、Windows
    # （cp932）では `go test -json` の UTF-8 を復号できず、代理符号が混ざる。
    # それを UTF-8 で書き戻せず「surrogates not allowed」で落ちる。
    # **CI の Linux では起きないので、手元でしか見つからない。**（2026-11-10 実測）
    try:
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", newline="\n")
        except (AttributeError, ValueError):
            pass

    out = collections.defaultdict(list)   # package -> 出力行
    tests = collections.Counter()          # action -> 件数
    skipped = collections.defaultdict(list)  # package -> skip したテスト名
    failed_pkgs = []
    bad_json = 0

    for raw in sys.stdin:
        raw = raw.rstrip("\n")
        if not raw:
            continue
        try:
            ev = json.loads(raw)
        except json.JSONDecodeError:
            # `go test -json` は、ビルド失敗などを素のテキストで混ぜることがある。
            # **捨てずにそのまま出す。** 捨てると落ちた理由がログから消える。
            bad_json += 1
            print(raw)
            continue

        action = ev.get("Action", "")
        pkg = ev.get("Package", "")
        test = ev.get("Test", "")

        if action == "output":
            out[pkg].append(ev.get("Output", ""))
            continue

        if test:
            tests[action] += 1
            if action == "skip":
                skipped[pkg].append(test)
            continue

        # ここから下はパッケージ単位のイベント
        if action == "fail":
            failed_pkgs.append(pkg)
            sys.stdout.write("".join(out.pop(pkg, [])))
        elif action in ("pass", "skip"):
            # 通ったパッケージは要約行だけ残す（ログを素の go test と同じ密度に）
            keep = [l for l in out.pop(pkg, [])
                    if l.startswith(("ok ", "ok\t", "?   ", "?\t", "FAIL", "--- FAIL"))]
            sys.stdout.write("".join(keep))

    # 対応するパッケージイベントが来なかった分（打ち切り等）は捨てない
    for pkg in list(out):
        sys.stdout.write("".join(out.pop(pkg)))

    n_skip = tests["skip"]
    n_pass = tests["pass"]
    n_fail = tests["fail"]
    total = n_skip + n_pass + n_fail

    lines = [
        "",
        f"テスト {total} 本: pass {n_pass} / fail {n_fail} / **skip {n_skip}**",
    ]
    if total:
        lines.append(f"skip の割合 {n_skip * 100.0 / total:.1f}%")
    if bad_json:
        lines.append(f"JSON として読めなかった行 {bad_json}（そのまま出力した）")
    if skipped:
        lines.append("")
        lines.append("skip したテスト（パッケージごと）:")
        for pkg in sorted(skipped):
            names = sorted(skipped[pkg])
            lines.append(f"  {len(names):3d}  {pkg}")
            for n in names[:5]:
                lines.append(f"         {n}")
            if len(names) > 5:
                lines.append(f"         … ほか {len(names) - 5} 本")
    print("\n".join(lines))

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        try:
            with open(summary, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(f"\n### skip の内訳\n\n")
                fh.write(f"pass {n_pass} / fail {n_fail} / **skip {n_skip}**"
                         f"（合計 {total}）\n\n")
                for pkg in sorted(skipped):
                    fh.write(f"- `{pkg}` … {len(skipped[pkg])} 本\n")
        except OSError as exc:
            print(f"::warning::要約を書けませんでした: {exc}")

    # **判定は go test のまま。** fail が 1 本でもあれば 1 を返す。
    return 1 if (n_fail or failed_pkgs) else 0


if __name__ == "__main__":
    sys.exit(main())
