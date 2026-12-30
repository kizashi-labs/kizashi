#!/usr/bin/env python3
"""PR のコミットメッセージに、CI を止める指示が紛れ込んでいないか見る。

    python3 scripts/skip_ci_guard.py          # GitHub Actions の中で（PR のイベントを読む）

## なぜ要るか

GitHub は、コミットメッセージの**どこか**に `[skip ci]` などの指示があると、
`push` と `pull_request` のワークフローを 1 つも起動しない。件名でも本文でも、
引用のつもりで書いた 1 か所でも同じ。

**実測 (2026-11-01)**: #1694 は v1.4.27 の経緯（タグが CI ボットの自動コミットを
指していてワークフローが起動しなかった）を説明する本文に、その指示の文字列を
そのまま引用した。結果、PR では Docs Gate を含む `pull_request` の検査が
1 本も起動せず、squash したコミットも同じ本文を持っていたので main への push でも
何も走らなかった。走ったのは `pull_request_target` の Sync Guard だけで、
PR は「緑」に見えた。

**検査が止まったことは、止まった検査からは報告されない。** なのでこの検査は
`pull_request_target` で走る（止められる側の `pull_request` には置かない）。

## 何を見るか

- PR のすべてのコミットのメッセージ。squash の既定のメッセージは
  これらをつないだものなので、ここに無ければ main にも入らない
- PR のタイトル。squash・merge どちらのコミットの件名にもなる

PR の本文は見ない。このリポジトリの squash は本文を使わない
（`squash_merge_commit_message = COMMIT_MESSAGES`）。マージする人が
手でメッセージを書き換えた場合は、この検査の外になる。

## 安全のために

`pull_request_target` は base 側の権限で走る。この検査は PR の木を一切取らず、
API から**メッセージの文字列だけ**を受け取って照合する。読んだ文字列は
コードとしても、ワークフローのコマンドとしても扱わない（出力は必ず字下げし、
行頭の `::` にならないようにする）。
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.request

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

# GitHub が push / pull_request を飛ばす指示（大文字小文字は区別しない扱いにする）。
# https://docs.github.com/actions/managing-workflow-runs/skipping-workflow-runs
SKIP_MARKERS = (
    '[skip ci]',
    '[ci skip]',
    '[no ci]',
    '[skip actions]',
    '[actions skip]',
)
# コミットメッセージ末尾のトレーラー（チェックを飛ばす）。
SKIP_TRAILER = re.compile(r'^\s*skip-checks\s*:\s*true\s*$', re.IGNORECASE | re.MULTILINE)

# pulls/{n}/commits は 250 件までしか返さない（GitHub の上限）。
MAX_PAGES = 3


def markers_in(text: str) -> list[str]:
    """text に含まれる、CI を止める指示を返す（重複なし・出現順）。"""
    lower = text.lower()
    found = [m for m in SKIP_MARKERS if m in lower]
    if SKIP_TRAILER.search(text):
        found.append('skip-checks: true')
    return found


def check(title: str, commits: list[dict]) -> list[str]:
    """問題のある箇所を、そのまま表示できる文にして返す。"""
    problems: list[str] = []
    hit = markers_in(title or '')
    if hit:
        problems.append(f'PR のタイトル: {", ".join(hit)}')
    for c in commits:
        sha = str(c.get('sha', ''))[:12]
        msg = str((c.get('commit') or {}).get('message', ''))
        hit = markers_in(msg)
        if hit:
            subject = msg.splitlines()[0] if msg else ''
            problems.append(f'コミット {sha}（{subject[:60]!r}）: {", ".join(hit)}')
    return problems


def fetch_commits(repo: str, number: int, token: str, api: str) -> list[dict]:
    commits: list[dict] = []
    for page in range(1, MAX_PAGES + 1):
        req = urllib.request.Request(
            f'{api}/repos/{repo}/pulls/{number}/commits?per_page=100&page={page}',
            headers={
                'Authorization': f'Bearer {token}',
                'Accept': 'application/vnd.github+json',
            })
        with urllib.request.urlopen(req, timeout=30) as resp:  # nosec B310 -- 宛先は GITHUB_API_URL 固定
            batch = json.load(resp)
        if not isinstance(batch, list):
            raise RuntimeError(f'commits の応答が配列ではありません: {type(batch).__name__}')
        commits.extend(batch)
        if len(batch) < 100:
            break
    return commits


def indent(line: str) -> str:
    # 行頭を必ず空白にして、読んだ文字列がワークフローのコマンド（`::…`）に化けないようにする。
    return '    ' + line.replace('\r', ' ').replace('\n', ' ')


def main() -> int:
    event_path = os.environ.get('GITHUB_EVENT_PATH', '')
    try:
        with open(event_path, encoding='utf-8') as f:
            event = json.load(f)
    except (OSError, ValueError) as e:
        # **ここで 0 を返すと、毎回緑になる。** 読めなければ落とす。
        print(f'イベントを読めません（GITHUB_EVENT_PATH={event_path!r}）: {e}')
        return 1
    pr = event.get('pull_request') or {}
    number = pr.get('number')
    if not isinstance(number, int):
        print('pull_request のイベントではありません。PR に対してだけ走らせてください')
        return 1

    commits = fetch_commits(
        os.environ['GITHUB_REPOSITORY'], number,
        os.environ['GH_TOKEN'], os.environ.get('GITHUB_API_URL', 'https://api.github.com'))
    if not commits:
        print('コミットが 1 件も取れません。**見ていない検査を緑にしない**ので落とします')
        return 1

    problems = check(str(pr.get('title') or ''), commits)
    if not problems:
        print(f'{len(commits)} 件のコミットとタイトルに、CI を止める指示はありません')
        return 0

    print('CI を止める指示が入っています。GitHub はこれがあると push / pull_request の')
    print('ワークフローを 1 つも起動しません（引用のつもりでも、本文の中でも同じ）:')
    for p in problems:
        print(indent(p))
    print('直し方: メッセージから角括弧ごと消すか、言い換える（例:「CI 省略の指示」）。')
    print('自分の枝なら `git commit --amend` や `git rebase -i` で書き直して push し直す。')
    return 1


if __name__ == '__main__':
    sys.exit(main())
