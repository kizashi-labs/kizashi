#!/usr/bin/env python3
"""skip_ci_guard.py が、止めるべきものを止め、通すべきものを通すこと。

    python3 scripts/skip_ci_guard_test.py

**確かめる道具が壊れていることが、いちばん高くつく。** 照合が空振りすると、
以後どの PR も「指示はありません」と報告し、それは正しく見える。
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import skip_ci_guard as g  # noqa: E402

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

failures: list[str] = []


def expect(cond: bool, what: str) -> None:
    if not cond:
        failures.append(what)


def commit(sha: str, msg: str) -> dict:
    return {'sha': sha, 'commit': {'message': msg}}


# 実際に起きた形（#1694、2026-11-01）: 本文の中で経緯として引用していた。
REAL_1694 = (
    'docs(debt): P2-8 の arm64 別件を更新\n\n'
    'ただし release.yml そのものは修正後も一度も走っていない。v1.4.27 のタグは\n'
    '[skip ci] のコミットを指していてワークフローが起動せず、配備は docker.yml の手動起動で\n'
    '済ませたため。\n')

# --- 止めるもの
expect(g.markers_in(REAL_1694) == ['[skip ci]'], '本文の中の引用を拾えていない（#1694 の形）')
expect(g.markers_in('ci: update agent binaries [skip ci]') == ['[skip ci]'], '件名末尾を拾えていない')
for m in g.SKIP_MARKERS:
    expect(g.markers_in(f'fix: x {m}') == [m], f'{m} を拾えていない')
    expect(g.markers_in(f'fix: x {m.upper()}') == [m], f'{m.upper()}（大文字）を拾えていない')
expect(g.markers_in('fix: x\n\nskip-checks: true\n') == ['skip-checks: true'], 'トレーラーを拾えていない')
expect(g.markers_in('fix: x\n\nSkip-Checks:true') == ['skip-checks: true'], 'トレーラー（詰め書き）を拾えていない')

p = g.check('docs: 説明', [commit('a' * 40, 'ok'), commit('b' * 40, REAL_1694)])
expect(len(p) == 1 and 'bbbbbbbbbbbb' in p[0], f'問題のコミットを名指ししていない: {p}')
p = g.check('fix: [ci skip] をタイトルに', [commit('a' * 40, 'ok')])
expect(len(p) == 1 and 'タイトル' in p[0], f'タイトルを見ていない: {p}')

# --- 通すもの（過検出しない）
for ok in (
    'fix(release): linux/arm64 の eBPF バインディングを作り直す',
    'docs: CI を省略する指示をメッセージに書かない',
    'skip ci の話（角括弧なし）',
    'fix: [skip] と [ci] は別々なら止まらない',
    'chore: skip-checks: false',
    'note: skip-checks: true は行の途中なので効かない',
):
    expect(g.markers_in(ok) == [], f'過検出: {ok!r} → {g.markers_in(ok)}')
expect(g.check('ok', [commit('a' * 40, 'ok')]) == [], '問題の無い PR を落としている')

# --- 出力が行頭 `::` にならないこと（読んだ文字列をコマンドにしない）
line = g.indent('::set-output name=x::y\n::error::z')
expect(line.startswith('    ') and '\n' not in line, f'字下げ・改行の除去が効いていない: {line!r}')

# --- 読めないイベントは落とす（0 を返すと毎回緑になる）
os.environ['GITHUB_EVENT_PATH'] = '/nonexistent/event.json'
expect(g.main() == 1, '読めないイベントで 0 を返している')
with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as f:
    json.dump({'push': {}}, f)
os.environ['GITHUB_EVENT_PATH'] = f.name
expect(g.main() == 1, 'PR でないイベントで 0 を返している')
os.unlink(f.name)

# --- 取得したコミットが 0 件なら落とす（見ていない検査を緑にしない）
with tempfile.NamedTemporaryFile('w', suffix='.json', delete=False) as f:
    json.dump({'pull_request': {'number': 1, 'title': 'ok'}}, f)
os.environ.update({'GITHUB_EVENT_PATH': f.name, 'GITHUB_REPOSITORY': 'o/r', 'GH_TOKEN': 'x'})
real_fetch = g.fetch_commits
g.fetch_commits = lambda *a, **k: []
expect(g.main() == 1, 'コミット 0 件で 0 を返している')
g.fetch_commits = lambda *a, **k: [commit('c' * 40, REAL_1694)]
expect(g.main() == 1, '指示入りのコミットで 0 を返している')
g.fetch_commits = lambda *a, **k: [commit('d' * 40, 'fix: 普通の修正')]
expect(g.main() == 0, '問題の無いコミットで落としている')
g.fetch_commits = real_fetch
os.unlink(f.name)

if failures:
    print('skip_ci_guard の自己検査が落ちました:')
    for x in failures:
        print('    ' + x)
    sys.exit(1)
print('skip_ci_guard の自己検査: すべて通りました')
