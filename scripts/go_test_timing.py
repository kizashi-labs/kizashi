#!/usr/bin/env python3
"""`go test` の出力から、パッケージごとの所要時間を多い順に出す。

    go test ./... 2>&1 | tee gotest.txt
    python3 scripts/go_test_timing.py gotest.txt [--top 15] [--annotate]

## なぜ要るか

Server Tests (Go) は main で 19〜29 分かかり、30 分の上限で取り消された
（2026-10-07）。**どのパッケージが重いのかは、ジョブのログにしか無い。**
ところがログは 1 万行を超え、API（MCP の get_job_logs）は末尾 5000 行しか
返さず、その末尾はカバレッジ表で埋まっている。手元の環境からは全文の
ダウンロード（blob）にも届かなかった。**測れないものは削れない。**

`--annotate` は上位を 1 つの `::notice` にまとめて出す。注釈は
check-runs の API（`gh api repos/O/R/check-runs/<job id>/annotations`）で
JSON として読めるので、ログ全文に届かなくても次の人が数字を拾える。
`$GITHUB_STEP_SUMMARY` があれば表をそこにも書く。

`go test` の出力そのものは変えない（`-json` にしない）。読むのは
`ok`/`FAIL` の要約行だけで、テストの判定には一切関わらない —— この
スクリプトが落ちても、間違えても、合否は `go test` の終了コードが決める。
"""
from __future__ import annotations

import argparse
import os
import re
import sys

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

# ok  	github.com/x/y	12.345s	coverage: 40.1% of statements
# FAIL	github.com/x/y	600.123s
# 	github.com/x/y		coverage: 0.0% of statements   ← 試験が 1 本も無い（-coverprofile 付き）
# ?   	github.com/x/y	[no test files]                ← 同上（-coverprofile なし）
# ok  	github.com/x/y	(cached)   ← 所要時間が無いので数えない
LINE = re.compile(r'^(ok|FAIL)\s+(\S+)\s+(\d+(?:\.\d+)?)s\b')
NO_TESTS = re.compile(r'^(?:\s+\S+/\S+\s+coverage: 0\.0% of statements|\?\s+\S+\s+\[no test files\])\s*$')


def only_untested(lines) -> bool:
    """出力が「試験の無いパッケージ」の行だけなら True（空の出力は False）。"""
    body = [re.sub(r'^\d{4}-\d\d-\d\dT[\d:.]+Z\s', '', l.rstrip('\n')) for l in lines]
    body = [l for l in body if l.strip()]
    return bool(body) and all(NO_TESTS.match(l) for l in body)


def parse(lines) -> list[tuple[str, str, float]]:
    """Return (status, package, seconds) for each package summary line."""
    out = []
    for line in lines:
        # Actions のログから写したものは先頭に時刻が付くので、それを外す。
        line = re.sub(r'^\d{4}-\d\d-\d\dT[\d:.]+Z\s', '', line.rstrip('\n'))
        m = LINE.match(line)
        if m:
            out.append((m.group(1), m.group(2), float(m.group(3))))
    return out


def table(rows, top: int) -> list[str]:
    rows = sorted(rows, key=lambda r: -r[2])
    total = sum(r[2] for r in rows)
    out = ['%8s  %-4s  %s' % ('seconds', '', 'package')]
    for st, pkg, sec in rows[:top]:
        out.append('%8.1f  %-4s  %s' % (sec, st, pkg))
    out.append('%8.1f  sum of %d packages (packages run in parallel, so this exceeds wall time)'
               % (total, len(rows)))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('file')
    ap.add_argument('--top', type=int, default=15)
    ap.add_argument('--annotate', action='store_true',
                    help='emit one ::notice with the table (readable via the check-runs API)')
    ap.add_argument('--title', default='go test: slowest packages')
    a = ap.parse_args(argv)

    with open(a.file, encoding='utf-8', errors='replace') as f:
        lines = f.readlines()
    rows = parse(lines)
    if not rows and only_untested(lines):
        print('試験のあるパッケージがありません（測る所要時間なし）: %s' % a.file)
        return 0
    if not rows:
        # 数えられなかったことを、0 件と区別して言う。
        print('パッケージの要約行（ok/FAIL と秒数）が 1 行もありません: %s' % a.file)
        return 1

    lines = table(rows, a.top)
    print('\n'.join(lines))

    if a.annotate:
        # ワークフローコマンドは % と改行をエスケープする。
        body = '\n'.join(lines).replace('%', '%25').replace('\r', '%0D').replace('\n', '%0A')
        print('::notice title=%s::%s' % (a.title, body))

    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a', encoding='utf-8') as f:
            f.write('### %s\n\n```\n%s\n```\n' % (a.title, '\n'.join(lines)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
