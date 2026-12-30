#!/usr/bin/env python3
"""migration 番号の衝突を、main と開いている PR 全部で突き合わせる。

    python3 scripts/migration_collision_radar.py            # マージの直前に手元で
    python3 scripts/migration_collision_radar.py --all      # draft と古い PR も含める
    python3 scripts/migration_collision_radar.py --no-fetch # origin/main を取り直さない

要るもの: git と gh（`gh auth status` が通ること）。AWS も CI も要らない。

**終了コード**

    0  衝突なし（対象の PR を全部読めた）
    1  衝突あり
    2  判定できない（gh が読めない、git が読めない、ページを取り切れない）

**2 を「衝突 0 件」と読まないこと。** 読めなかったときに 0 件と言う道具は、
いちばん必要なとき（gh の認証が切れている、API の上限に当たった）に緑を出す。

── なぜ要るか ──

2026-09-29 に、開いている PR 2 本（#1322 と #1350）が main の 495・496 と番号で
衝突していた。ファイル名が違うので git の競合検査には映らない。見張りの CI
（Merge Gate の `Open PR collision radar`）は予算ブロックで一度も走っておらず、
別のセッションが手で走査して見つけた。**CI が走らないと、この検査は存在しない
のと同じだった。** 手元で回せる形にしたのがこれ。

── CI と判定を揃えている ──

.github/workflows/merge-gate.yml の radar はこのスクリプトを呼ぶ。以前は YAML の
中に bash で同じ判定が書いてあった。**判定が 2 か所にあると、片方だけ直される**
（この repo の検査で何度も起きた）。

その移設で直したもの:

- radar は `pulls?per_page=100` と `pulls/N/files?per_page=100` を 1 ページしか
  読んでいなかった。PR が 101 本ある日、101 本目は見ていないのに「衝突なし」を
  出す。ここは `gh api --paginate` で全部読む。
- radar の PR 実行は、checkout したマージ結果（PR 自身のファイルを含む）を
  「main」として比べていた。PR が足した番号が「main に既にある」と出る。
  ここは `--base` で比べる相手を明示する。
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone

MIGRATIONS = 'server/migrations'
# 番号はディレクトリごとの名前空間。server/migrations/*.sql は起動時に流す本流、
# server/migrations/operator/*.sql は運用者が手で流す別系列で採番も別
# （internal/store の番号一意性テストも最上位しか見ない）。
NUM = re.compile(r'^(\d+)_.*\.sql$')

# 長く動いていない PR は既定で対象から外す（radar と同じ 14 日）。
# 外した PR は必ず名指しで出す —— 静かな除外は検査の一番弱い所を隠す。
STALE_DAYS = 14

EXIT_OK, EXIT_COLLISION, EXIT_UNKNOWN = 0, 1, 2


class Undetermined(Exception):
    """読めなかった。衝突 0 件ではない。"""


@dataclass
class PR:
    number: int
    draft: bool = False
    updated_at: str = ''
    title: str = ''
    # PR が追加・改名した migration のパス
    added: list[str] = field(default_factory=list)


@dataclass
class Collision:
    dir: str
    num: str
    # 'main' か 'pr'（PR 同士）か 'self'（同じ PR の中で 2 本）
    kind: str
    prs: list[int]
    files: list[str]

    def message(self) -> str:
        who = ' と '.join(f'#{n}' for n in self.prs)
        if self.kind == 'main':
            return (f'PR {who} が追加する {self.files[0]} の番号 {self.num} は、'
                    f'すでに main の {self.dir} にあります。マージすると main が赤くなります。')
        if self.kind == 'self':
            return (f'PR {who} の中で番号 {self.num} ({self.dir}) が 2 本以上あります: '
                    + ', '.join(self.files))
        return (f'番号 {self.num} ({self.dir}) を PR {who} が両方主張しています。'
                '先にマージした側は通り、**もう一方が main を赤くします**。'
                'どちらかが取り直してください。')


def split(path: str) -> tuple[str, str] | None:
    """'server/migrations/495_x.sql' -> ('server/migrations', '495')。対象外は None。"""
    d, _, base = path.rpartition('/')
    if not d.startswith(MIGRATIONS):
        return None
    m = NUM.match(base)
    return (d, m.group(1)) if m else None


def find_collisions(base_nums: dict[str, set[str]], prs: list[PR]) -> list[Collision]:
    """判定の本体。I/O はしない（CI と手元で同じものを呼ぶ）。

    base_nums は ディレクトリ -> 比べる相手（main）にある番号。
    """
    out: list[Collision] = []
    claimed: dict[tuple[str, str], list[tuple[int, str]]] = {}
    for pr in prs:
        seen_in_pr: dict[tuple[str, str], list[str]] = {}
        for f in pr.added:
            key = split(f)
            if key is None:
                continue
            seen_in_pr.setdefault(key, []).append(f)
        for (d, num), files in sorted(seen_in_pr.items()):
            if num in base_nums.get(d, set()):
                out.append(Collision(d, num, 'main', [pr.number], files[:1]))
            if len(files) > 1:
                out.append(Collision(d, num, 'self', [pr.number], sorted(files)))
            claimed.setdefault((d, num), []).append((pr.number, files[0]))
    for (d, num), holders in sorted(claimed.items()):
        # **同じパスを足しているなら衝突ではない。** 積み重ねた PR（子の base が
        # 親の枝）は、main との差分に親の migration をそのまま含む。親が先に
        # 入れば子の差分から消えるので、main は赤くならない。これを衝突と呼ぶと、
        # 積み重ねがある日は必ず偽の赤が出る（2026-09-30、#1377 と #1378 の 505）。
        if len({f for _, f in holders}) > 1:
            out.append(Collision(d, num, 'pr', [n for n, _ in holders], [f for _, f in holders]))
    return out


def is_stale(pr: PR, now: datetime, days: int = STALE_DAYS) -> bool:
    if not pr.updated_at:
        return False
    t = datetime.fromisoformat(pr.updated_at.replace('Z', '+00:00'))
    return (now - t).days > days


def next_free(base_nums: dict[str, set[str]], prs: list[PR], d: str = MIGRATIONS) -> int:
    """main と開いている PR の全部を避けた、次の番号。"""
    used = {int(n) for n in base_nums.get(d, set())}
    for pr in prs:
        for f in pr.added:
            key = split(f)
            if key and key[0] == d:
                used.add(int(key[1]))
    return max(used, default=0) + 1


# ── I/O ──────────────────────────────────────────────────────────────────────

def run(cmd: list[str]) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8')
    except FileNotFoundError as e:
        raise Undetermined(f'{cmd[0]} がありません: {e}') from e
    if p.returncode != 0:
        raise Undetermined(f'`{" ".join(cmd)}` が失敗しました (exit {p.returncode}): '
                           f'{p.stderr.strip()[:500]}')
    return p.stdout


def base_numbers(ref: str) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for path in run(['git', 'ls-tree', '-r', '--name-only', ref, '--', MIGRATIONS]).splitlines():
        key = split(path)
        if key:
            out.setdefault(key[0], set()).add(key[1])
    if len(out.get(MIGRATIONS, ())) < 300:
        # 走査が壊れているのに「衝突なし」を返さないため（main には 480 本以上ある）。
        raise Undetermined(f'{ref} の {MIGRATIONS} に番号が {len(out.get(MIGRATIONS, ()))} 個'
                           'しか見つかりません。ref が違うか、走査が届いていません')
    return out


def gh_pages(path: str) -> list[dict]:
    """`gh api --paginate --slurp` で全ページを 1 つの配列にする。"""
    raw = run(['gh', 'api', '--paginate', '--slurp', path])
    try:
        pages = json.loads(raw)
    except json.JSONDecodeError as e:
        raise Undetermined(f'gh api {path} の応答が JSON ではありません: {e}') from e
    if not isinstance(pages, list) or not all(isinstance(p, list) for p in pages):
        raise Undetermined(f'gh api {path} の応答の形が想定と違います')
    return [x for page in pages for x in page]


def open_prs(repo: str) -> list[PR]:
    prs = []
    for p in gh_pages(f'repos/{repo}/pulls?state=open&per_page=100'):
        prs.append(PR(number=p['number'], draft=bool(p.get('draft')),
                      updated_at=p.get('updated_at', ''), title=p.get('title', '')))
    return prs


def pr_added_files(repo: str, number: int) -> list[str]:
    # 修正だけのファイルは数えない。既存の migration を書き換える PR（してはいけ
    # ないが）を「main と衝突」と言うと、別の問題を衝突として出してしまう。
    return [f['filename'] for f in gh_pages(f'repos/{repo}/pulls/{number}/files?per_page=100')
            if f.get('status') in ('added', 'renamed')
            and f['filename'].startswith(MIGRATIONS + '/')
            and f['filename'].endswith('.sql')]


def current_repo() -> str:
    out = run(['gh', 'repo', 'view', '--json', 'nameWithOwner', '-q', '.nameWithOwner']).strip()
    if not out:
        raise Undetermined('gh repo view がリポジトリ名を返しませんでした')
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--base', default='origin/main',
                    help='比べる相手（既定 origin/main）。CI の main push では HEAD')
    ap.add_argument('--no-fetch', action='store_true',
                    help='origin/main を取り直さない（既定では git fetch origin main する）')
    ap.add_argument('--repo', default='', help='owner/name（既定は gh repo view）')
    ap.add_argument('--all', action='store_true', help='draft と古い PR も対象にする')
    ap.add_argument('--github-annotations', choices=('error', 'warning'), default=None,
                    help='GitHub Actions の注釈として出す（CI 用）')
    args = ap.parse_args(argv)

    try:
        if not args.no_fetch and args.base.startswith('origin/'):
            # 古い origin/main と比べると、main に入ったばかりの番号を見落とす。
            run(['git', 'fetch', '-q', 'origin', args.base.split('/', 1)[1]])
        base = base_numbers(args.base)
        repo = args.repo or current_repo()
        prs = open_prs(repo)
        now = datetime.now(timezone.utc)
        targets = []
        for pr in prs:
            if not args.all and pr.draft:
                print(f'除外: PR #{pr.number} (draft)')
            elif not args.all and is_stale(pr, now):
                print(f'除外: PR #{pr.number} ({STALE_DAYS} 日を超えて更新なし)')
            else:
                targets.append(pr)
        for pr in targets:
            pr.added = pr_added_files(repo, pr.number)
    except Undetermined as e:
        print(f'判定できません: {e}', file=sys.stderr)
        print('**衝突 0 件ではありません。** gh auth status と git fetch を確かめてください。',
              file=sys.stderr)
        return EXIT_UNKNOWN

    with_mig = [p for p in targets if p.added]
    print(f'比べる相手: {args.base}（{MIGRATIONS} の最大番号 '
          f'{max(int(n) for n in base[MIGRATIONS])}）')
    print(f'対象の PR: {len(targets)} 本（うち migration を足すもの {len(with_mig)} 本）')
    for p in with_mig:
        print(f'  #{p.number}: ' + ', '.join(f.rsplit('/', 1)[1] for f in p.added))

    found = find_collisions(base, targets)
    print(f'次に使える番号（main と開いている PR を全部避けて）: {next_free(base, targets)}')
    if not found:
        print('衝突はありません。')
        return EXIT_OK
    for c in found:
        if args.github_annotations:
            print(f'::{args.github_annotations}::{c.message()}')
        else:
            print(f'衝突: {c.message()}')
    print(f'衝突 {len(found)} 件。main は壊れていません —— マージすると壊れます。')
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    if summary:
        with open(summary, 'a', encoding='utf-8') as f:
            f.write('## ⚠ 開いている PR に migration 番号の衝突があります\n\n')
            for c in found:
                f.write(f'- {c.message()}\n')
            f.write('\n冪等でない migration をリネームしない原則は docs/debt/P2.md の P2-6 を参照。\n')
    return EXIT_COLLISION


def entry() -> int:
    # Windows のコンソールは cp932 で、— などが書けずに落ちる。
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding='utf-8')
        except (AttributeError, ValueError):
            pass
    try:
        return main()
    except SystemExit:
        raise
    except BaseException as e:  # noqa: BLE001
        # **想定外の失敗を 1（衝突あり）や 0 で終わらせない。** Python の
        # 未捕捉例外の終了コードは 1 で、衝突ありと区別がつかなかった。
        print(f'判定できません（想定外の失敗）: {type(e).__name__}: {e}', file=sys.stderr)
        return EXIT_UNKNOWN


if __name__ == '__main__':
    sys.exit(entry())
