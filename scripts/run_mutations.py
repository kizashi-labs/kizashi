#!/usr/bin/env python3
"""Run the mutation specs under scripts/mutations/.

    python3 scripts/run_mutations.py                 # 全部
    python3 scripts/run_mutations.py server_answer   # 1つ
    python3 scripts/run_mutations.py --check         # 当たるかだけ見る（検査は走らせない）
    python3 scripts/run_mutations.py --isolated      # 使い捨ての worktree で走らせる

## --isolated

ハーネスは測っているあいだ、**わざと壊した状態を作業ツリーに置きます。**
1件あたり数分かかるので、その最中に木を見た人・道具は、壊れたコードが
コミットされていない変更として見えます。実際に「未コミットの変更がある」
という指摘を受けて、走行中の変異をコミットしかけました。**それを
コミットしていたら、押し込まれるのは検査の穴そのものです。**

`--isolated` は使い捨ての git worktree を作り、**その中の仕様書を実行
します**。仕様書は自分の場所からリポジトリの位置を決めるので、コピーを
走らせれば対象もコピー側になります。元の木は最初から最後まで無傷です。

作業ツリーに未コミットの変更があるときは、それも worktree に写します。
写さないと HEAD を測ることになり、**手元で直したはずのものを「まだ壊れて
いる」と報告するか、その逆をします。** どちらも、この一連の作業が
扱っている取り違えです。

`--check` は、各仕様書の pattern がまだ木に当たることだけを確かめます。
テストを1つも走らせないので数秒で終わり、CI に置けます。当たらなくなった
仕様書は、走らせても全 SKIP で緑を返すだけの文書になります —
**「壊せない検査」と「壊してみていない検査」は同じ形をしています。**

**順番に走らせます。並列にはできません。** 各ハーネスは復元手順を
リポジトリ直下の同じ `.mutate-journal.json` に書くので、2本同時に走ると
片方の journal がもう片方を上書きし、殺されたときに戻せなくなります。
journal は「壊す前に、戻し方をディスクに置く」ためのものなので、
そこが競合すると、あるために作った保証がそのまま無くなります。

どれか1本でも失敗したら、最後にまとめて落とします。最初の失敗で止めると、
残りが「走らせていない」のか「通った」のか分からなくなります。
"""
from __future__ import annotations

import atexit
import importlib.util
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile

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

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SPECS = os.path.join(HERE, 'mutations')

# worktree に持って行かないもの。node_modules だけは symlink で渡します
# （700MB あり、コピーすると1回の実行より時間がかかります）。
LINKED = ['frontend/node_modules', 'node_modules']


def git(*args, cwd=ROOT) -> str:
    return subprocess.run(['git', *args], cwd=cwd, capture_output=True,
                          text=True, encoding='utf-8', errors='replace',
                          check=True).stdout


def make_worktree() -> str:
    """A throwaway checkout that carries the working tree's uncommitted state."""
    path = tempfile.mkdtemp(prefix='mutate-worktree-')
    os.rmdir(path)  # git worktree add wants to create it
    git('worktree', 'add', '--detach', path, 'HEAD')

    dirty = [f for f in git('diff', 'HEAD', '--name-only').split('\n') if f]
    untracked = [f for f in git('ls-files', '--others', '--exclude-standard').split('\n') if f]
    for rel in dirty + untracked:
        src, dst = os.path.join(ROOT, rel), os.path.join(path, rel)
        if not os.path.exists(src):
            # HEAD にあって手元で消したもの。worktree 側も消します。
            if os.path.exists(dst):
                os.remove(dst)
            continue
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src, dst)
    if dirty or untracked:
        print(f'  未コミットの変更 {len(dirty) + len(untracked)} 件を写しました')

    for rel in LINKED:
        src = os.path.join(ROOT, rel)
        if os.path.isdir(src):
            dst = os.path.join(path, rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            if not os.path.exists(dst):
                os.symlink(src, dst)
    return path


def drop_worktree(path: str) -> None:
    subprocess.run(['git', 'worktree', 'remove', '--force', path],
                   cwd=ROOT, capture_output=True)
    shutil.rmtree(path, ignore_errors=True)


def cleanup_on_exit(path: str) -> None:
    """Remove the worktree even when this process is killed.

    `finally` は SIGTERM では走りません。実際に timeout(1) が 90分で
    落としたとき、worktree が /tmp に残りました — ハーネス自身が journal で
    直したのと同じ穴を、その外側で作っていたわけです。**片方を直しても、
    もう片方は直りません。**
    """
    atexit.register(drop_worktree, path)

    def on_signal(signum, _frame):
        drop_worktree(path)
        signal.signal(signum, signal.SIG_DFL)
        os.kill(os.getpid(), signum)

    # SIGHUP は Windows に無い。属性ごと存在しないので、try の中に入れても
    # 遅い——`signal.SIGHUP` を**評価した時点**で AttributeError になり、
    # ValueError/OSError を捕まえる except は通らない。
    #
    # これで `--isolated` は Windows で必ず落ちていた。使い捨ての worktree を
    # 作ったあと、後始末を仕掛ける段で例外になるので、**worktree だけが残る**。
    # しかも落ちる場所が「変異を1件も走らせる前」なので、この安全な走らせ方は
    # Windows では一度も使えていない。
    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        s = getattr(signal, name, None)
        if s is None:
            continue
        try:
            signal.signal(s, on_signal)
        except (ValueError, OSError):
            pass


def specs() -> list[str]:
    return sorted(
        f[:-3] for f in os.listdir(SPECS)
        if f.endswith('.py') and not f.startswith('_')
    )


def load(name):
    """Import a spec module without running it."""
    spec = importlib.util.spec_from_file_location(
        f'_mutspec_{name}', os.path.join(SPECS, name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# この配置が同梱しないファイルの一覧。オープンソース版のように、有償機能の
# ソースを落として配る木で使う。**「対象が消えた」と「対象が動いた」を分ける
# ためだけのもの**で、pattern が当たらないこと自体は今までどおり失敗にする。
#
# 一覧が古くなると、消したつもりのゲートが黙って戻る。載っているのに木に
# **在る**ときは失敗させて、その場で気づけるようにしてある。
NOT_SHIPPED_FILE = os.path.join(SPECS, 'NOT_SHIPPED.txt')


# 一覧には 2 種類が載る。
#
#   <パス>              そのファイルを同梱していない
#   case:<仕様書>|<説明>  ファイルは同梱しているが、**その pattern が指していた
#                       中身をこの配置では落としている**
#
# 後者が要るのは、公開版の生成が台帳（`パス:関数名` の一覧）から項目を刈る
# ため。ファイルは在るのに pattern だけ当たらなくなり、「対象が動いた」と
# 区別が付かない。どちらも、**載っているのに当たる場合は失敗させる**。
def not_shipped() -> tuple[set[str], set[str]]:
    try:
        with open(NOT_SHIPPED_FILE, encoding='utf-8') as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        return set(), set()
    paths, cases = set(), set()
    for ln in lines:
        ln = ln.strip()
        if not ln or ln.startswith('#'):
            continue
        if ln.startswith('case:'):
            cases.add(ln[len('case:'):])
        else:
            paths.add(ln)
    return paths, cases


# ── `-run` に並ぶテスト名が、木にあること ────────────────────────────────────
# **`go test -run` は当たらない名前を黙って無視する。** 名前が変わった仕様書は
# 「0 件走って緑」を返し、書いた検査が 1 本も動いていないことが外から見えない。
# 公開版 #92 がこれを見つけた（8 本が消えていた）。
#
# 落としてよいのは `NOT_SHIPPED.txt` の `run:` に載っているものだけ。
# **載っていないのに木に無い名前は、名前が変わったか消えたかで、人が読むもの。**
def _tree_test_names(root: str) -> set[str]:
    names = set()
    # **server だけでなく木ぜんぶを見る。** 仕様書は agent 側の検査も
    # 名指ししている。server に絞ると、そちらが全部「木にありません」になる。
    for base, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs
                   if d not in ('vendor', '.git', 'node_modules', '.next')]
        for fn in files:
            if not fn.endswith('_test.go'):
                continue
            try:
                with open(os.path.join(base, fn), encoding='utf-8') as f:
                    src = f.read()
            except (OSError, UnicodeDecodeError):
                continue
            names.update(re.findall(r'^func (Test[A-Za-z0-9_]*)\(', src, re.M))
    return names


def _matches_any(pattern: str, names: set[str]) -> bool:
    """`go test -run` と同じ当たり方。正規表現・アンカー無し。"""
    try:
        rx = re.compile(pattern)
    except re.error:
        return True  # 判定できないものを違反にしない
    return any(rx.search(n) for n in names)

def _harnesses(mod) -> list:
    from mutate import Harness
    return [v for v in vars(mod).values() if isinstance(v, Harness)]


def check(want: list[str]) -> int:
    """Do the specs still describe the tree they were written against?"""
    absent, absent_cases = not_shipped()
    stale = 0

    # 一覧そのものの点検を先に済ませる。「同梱しない」と書いてあるものが木に
    # あるなら、一覧の方が古い。これを見逃すと、そのファイルを対象にした
    # pattern が黙って見逃され続ける。
    resurrected = sorted(rel for rel in absent
                         if os.path.exists(os.path.join(ROOT, rel)))
    if resurrected:
        print('  NG  NOT_SHIPPED.txt '
              f'({len(resurrected)} 件が「同梱しない」と書かれたまま木にあります)')
        for rel in resurrected:
            print(f'        {rel}')
        stale += len(resurrected)

    from mutate import not_shipped_runs

    tree_tests = _tree_test_names(ROOT)
    absent_runs = not_shipped_runs()

    for name in want:
        mod = load(name)
        cases = mod.CASES
        misses = []
        skipped = 0
        # `-run` の名前も点検する。**当たらない名前は黙って無視されるので、
        # pattern が当たるかだけを見ていると、走っていないことが見えない。**
        for h in _harnesses(mod):
            for t in getattr(h, 'requested_runs', []):
                # **`-run` の値は正規表現で、しかもアンカーされない。**
                # `TestATick` は `TestATickThatFails…` に当たる。完全一致で
                # 見ると、当たっている名前まで「木にありません」になる ——
                # 実際に 37 件そう出した。
                if t in absent_runs or _matches_any(t, tree_tests):
                    continue
                misses.append(f'-run の {t} が木にありません'
                              f'（名前が変わったか消えました。**当たらない名前は'
                              f'黙って無視されます**）')
        for rel, old, _new, label in cases:
            path = os.path.join(ROOT, rel)
            key = f'{name}|{label}'
            try:
                with open(path, encoding='utf-8') as f:
                    src = f.read()
            except FileNotFoundError:
                if rel in absent or key in absent_cases:
                    # この配置が同梱していない。仕様書が古いのではない。
                    skipped += 1
                    continue
                misses.append(f'{label} — {rel} がありません')
                continue
            if old in src:
                if key in absent_cases:
                    # 「この配置では落としている」と書いてあるのに在る。
                    # 一覧の方が古い。**見逃すとこの pattern が黙って
                    # 素通りし続ける。**
                    misses.append(f'{label} — NOT_SHIPPED.txt に '
                                  f'case: で載っていますが、当たります')
                continue
            if key in absent_cases:
                skipped += 1
                continue
            misses.append(f'{label} — {rel} に当たりません')
        note = f' / この配置では対象外 {skipped} 件' if skipped else ''
        print(f'  {"ok  " if not misses else "NG  "}{name} '
              f'({len(cases)} 件中 {len(misses)} 件が当たりません{note})')
        for m in misses:
            # 仕様名を各行にも出す。同じゲートファイルを複数の仕様が錨に
            # していると、理由文だけではどの仕様を直せばよいか区別できない
            # （実際に 4 仕様が同じ定数を錨にしていて、1 本だけ直して緑と
            # 読み違えた事例がある）。
            print(f'        [{name}.py] {m}')
        stale += len(misses)
    if stale:
        print(f'\n{stale} 件の pattern が当たりません。対象が動いています。'
              '放っておくと、走らせるたびに全 SKIP で緑を返します')
        return 1
    print('\nすべての pattern が当たります')
    return 0


# 受け取る旗。**これ以外は拒否する。**
KNOWN_FLAGS = ('--check', '--isolated', '--help', '-h')

USAGE = """使い方: python3 scripts/run_mutations.py [旗] [仕様書名 ...]

  旗なし          **全仕様の変異を本当に走らせる**（作業ツリーを書き換えます）
  --check         仕様書が今の木を指しているかだけ見る。木は触らない
  --isolated      使い捨ての worktree で走らせる（元の作業ツリーに触らない）
  --help / -h     これ

仕様書名を省くと全部が対象になります。`--check` を付けない呼び出しは、
**Go のテストを変異の数だけ回し、そのあいだ作業ツリーの中身を書き換えます。**
手元で様子だけ見たいときは `--check`、実際に回すなら `--isolated` を。

★`python3 -I` では動きません（`mutate` を import するため。`-I` は `-P` を
含むので兄弟モジュールが見えません）。`python3 scripts/run_mutations.py` と
呼んでください。
"""


def main(argv: list[str]) -> int:
    args = argv[1:]

    # ★**知らない旗で全変異を走らせない（2026-11-16）。**
    #
    # 以前は `want` を「`-` で始まらない引数」で作っていたので、**旗を
    # 打ち間違えると黙って全仕様が対象になり、本実行が始まった。**
    # `--help` でもそうなる。実測: `scripts/*.py` を `--help` 付きで
    # 総当たりした別の作業で `run_mutations.py --help` が全変異を走らせ、
    # 中断した変異が作業ツリーに残り、そのあと `--check` が赤を返した
    # （原因を「main が壊れている」と読み違えかけた）。
    #
    # この道具は**作業ツリーを書き換える**。打ち間違いの既定が「全部実行」
    # であってはならない。
    if '--help' in args or '-h' in args:
        print(USAGE, end='')
        return 0
    bad = [a for a in args if a.startswith('-') and a not in KNOWN_FLAGS]
    if bad:
        print(f'知らない旗です: {", ".join(bad)}')
        print('**何も走らせていません。**（この道具は作業ツリーを書き換えます）')
        print()
        print(USAGE, end='')
        return 2

    only_check = '--check' in args
    isolated = '--isolated' in args
    want = [a for a in args if not a.startswith('-')] or specs()
    unknown = [w for w in want if w not in specs()]
    if unknown:
        print(f'そんな仕様書はありません: {", ".join(unknown)}')
        print(f'あるのは: {", ".join(specs())}')
        return 2

    if only_check:
        return check(want)

    specs_dir, worktree = SPECS, None
    if isolated:
        worktree = make_worktree()
        cleanup_on_exit(worktree)
        specs_dir = os.path.join(worktree, 'scripts', 'mutations')
        print(f'使い捨ての worktree: {worktree}')
        print('元の作業ツリーには触れません\n')

    results: list[tuple[str, int]] = []
    try:
        for name in want:
            print(f'\n{"=" * 70}\n{name}\n{"=" * 70}')
            r = subprocess.run([sys.executable, os.path.join(specs_dir, name + '.py')])
            results.append((name, r.returncode))
    finally:
        if worktree:
            drop_worktree(worktree)

    # **「確かめられなかった」を「問題あり」と混ぜません。**
    #
    # 仕様書が途中で終わると、以前はどちらも `NG` と出ました。実際
    # (2026-09-05、Windows/CP932) 説明文の1文字で出力が落ち、14 件中 3 件
    # しか走っていないのに `NG` としか出ず、**「1 件生き残った」と読み
    # かけました**。終了コード 2 は確かめられなかったことを意味します。
    print(f'\n{"=" * 70}')
    label = {0: 'ok  ', 2: '??  '}
    for name, code in results:
        print(f'  {label.get(code, "NG  ")}{name}'
              + ('   （確かめられませんでした）' if code == 2 else ''))
    failed = [n for n, c in results if c not in (0, 2)]
    unverified = [n for n, c in results if c == 2]
    if unverified:
        print(f'\n{len(unverified)} 本を確かめられませんでした: {", ".join(unverified)}')
        print('  **生き残りゼロではありません。** 走り切っていない仕様書があります')
    if failed:
        print(f'\n{len(failed)} 本が失敗しました: {", ".join(failed)}')
    if failed or unverified:
        # 確かめられなかっただけなら 2、問題があったなら 1。
        return 1 if failed else 2
    print(f'\n{len(results)} 本すべて通りました')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
