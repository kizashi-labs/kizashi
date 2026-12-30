#!/usr/bin/env python3
"""Server Tests (Go) をいくつかのジョブに分けるとき、どのパッケージをどこで回すか。

    python3 scripts/server_test_shard.py <shard>        # その shard のパッケージを 1 行 1 つ
    python3 scripts/server_test_shard.py --check A B …  # 各 shard の一覧ファイルが ./... を覆うか

## なぜ分けるか

main の Server Tests (Go) は 19〜29 分かかり、2026-10-07 に 30 分の上限で
取り消された（全ステップ成功のあと）。中身の大半は `go test -race ./...` で、
その大半は少数のパッケージが占める（測り方は scripts/go_test_timing.py）。
重いパッケージを別のランナーに逃がせば、壁時計はいちばん重い shard で決まる。

## 漏れを作らないための形

**名指しの shard と、それ以外ぜんぶ（rest）** の 2 種類しか無い。rest は
「どの名指しにも入らないもの」として**引き算で**決まるので、パッケージが
増えても必ずどこかに入る。新しいパッケージを書き足す一覧は無い。

それでも、ワークフロー側の matrix から shard を 1 つ落とせば、その分は
どこでも走らない。**走らなかったテストは、緑に見える。** なので
カバレッジを合算するジョブで `--check` を回し、各 shard が実際に回した
一覧の和が `go list ./...` と一致し、重なりも無いことを確かめる。
"""
from __future__ import annotations

import subprocess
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

SERVER = Path(__file__).resolve().parent.parent / 'server'
MODULE = 'github.com/edr-platform/server'

# 名指しの shard。値は**パッケージの接頭辞**（そのパッケージと配下すべて）。
# 並べ方と分け方の根拠は ci.yml の server-test の注記に実測で書く。
NAMED: dict[str, list[str]] = {
    # 実 DB 越しの往復が多い 2 つ。
    #
    # 実測 (2026-10-07, 手元 4 コア・postgres16・ビルドキャッシュ温、
    # `go test -race -count=1 ./...` のパッケージごとの Elapsed):
    #   internal/store          187 秒
    #   internal/api/handlers   128 秒
    #   internal/metrics        120 秒   ← 以下は rest
    #   internal/detection/rules 67 秒
    #   internal/notification    47 秒 / internal/tick 47 秒 / envcheck 42 秒
    #   104 パッケージの合計     899 秒（壁時計 6 分 2 秒）
    # rest は合計が大きいが、4 コアで並べて回るので壁時計は store と同程度。
    # CI での実測は各 shard の「Per-package test durations」の注釈に出る
    # （check-runs の API で読める）。偏ったらここを動かす。
    'store': ['internal/store'],
    'handlers': ['internal/api/handlers'],
}
REST = 'rest'


def all_packages() -> list[str]:
    out = subprocess.run(['go', 'list', './...'], cwd=SERVER, check=True,
                         capture_output=True, text=True).stdout
    return sorted(p for p in out.split() if p)


def matches(pkg: str, prefixes: list[str]) -> bool:
    for pre in prefixes:
        full = MODULE + '/' + pre
        if pkg == full or pkg.startswith(full + '/'):
            return True
    return False


def packages_for(shard: str, pkgs: list[str]) -> list[str]:
    if shard == REST:
        return [p for p in pkgs if not any(matches(p, v) for v in NAMED.values())]
    if shard not in NAMED:
        raise SystemExit('知らない shard です: %s（あるのは %s と %s）'
                         % (shard, ' '.join(NAMED), REST))
    return [p for p in pkgs if matches(p, NAMED[shard])]


def check(files: list[str], pkgs: list[str]) -> int:
    seen: dict[str, str] = {}
    dup = []
    for f in files:
        for line in Path(f).read_text(encoding='utf-8').split():
            if line in seen:
                dup.append('%s（%s と %s）' % (line, seen[line], f))
            seen[line] = f
    missing = sorted(set(pkgs) - set(seen))
    extra = sorted(set(seen) - set(pkgs))
    rc = 0
    if missing:
        print('どの shard でも回っていないパッケージがあります（%d 件）:' % len(missing))
        print('\n'.join('  ' + p for p in missing))
        print('**走らなかったテストは緑に見えます。** matrix から shard が落ちていないか確かめてください')
        rc = 1
    if dup:
        print('2 つの shard で回ったパッケージがあります:')
        print('\n'.join('  ' + d for d in dup))
        rc = 1
    if extra:
        print('go list ./... に無いパッケージを回した shard があります:')
        print('\n'.join('  ' + p for p in extra))
        rc = 1
    if rc == 0:
        print('%d 個の shard が %d パッケージを重なりなく覆っています' % (len(files), len(pkgs)))
    return rc


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 2
    if argv[0] == '--check':
        return check(argv[1:], all_packages())
    if argv[0] == '--names':
        print(' '.join([*NAMED, REST]))
        return 0
    pkgs = packages_for(argv[0], all_packages())
    if not pkgs:
        print('shard %s に入るパッケージが 0 件です' % argv[0], file=sys.stderr)
        return 1
    print('\n'.join(pkgs))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
