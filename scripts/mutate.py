#!/usr/bin/env python3
"""Mutation harness that survives being killed.

このキャンペーンで検査を書くたびに、その検査自身を変異させて「落ちること」
を確かめてきました。手順は毎回同じです — 元の内容を控える、1箇所だけ壊す、
検査を走らせる、戻す。

戻すのを try/finally に置いていました。**SIGKILL では finally は走りません。**
実際に2回、削られた行がソースに残ったまま次の作業に進み、次のベースラインが
赤くなって初めて気づきました。気づけたのは運で、赤くならない壊し方だったら
気づきません。**検査を壊したまま気づかない状態が、いちばん高くつきます** —
以後どの実行も「違反0件」と報告し、それは正しく見えます。

ここでの答えは journal です。壊す前に「何をどう戻すか」をディスクに書いて
fsync します。次回の起動時にそれが残っていれば、何よりも先に戻します。
プロセスが消えても、ファイルは残ります。

守れない窓は、journal を書いてから最初のバイトを書き換えるまでの一瞬だけ
です。捕まえられるシグナル (SIGINT / SIGTERM) と正常終了は、そのうえで
今まで通り処理します。

使い方:

    from mutate import Harness

    h = Harness(root='/path/to/repo', cmd=['go', 'test', './...'], cwd='server')
    h.run([
        ('internal/foo.go', 'old text', 'new text', 'what this breaks'),
    ])
"""
from __future__ import annotations

import atexit
import json
import os
import signal
import subprocess
import sys
import tempfile

JOURNAL = '.mutate-journal.json'

# **出力で落ちないこと。**
#
# 変異の説明文（label）はそのまま print します。コンソールの文字コードが
# それを表せないと `print` が UnicodeEncodeError を投げ、**run() が途中で
# 終わります**。実際に起きました (2026-09-05、Windows/CP932): 説明文に
# em-dash が入っていて、14 件中 3 件を実行した時点で異常終了しました。
#
# 壊れ方が悪い:
#
#	仕様書は終了コード 1 で終わる  →  run_mutations.py は `NG` と表示
#	→ **「変異が生き残った」と見分けが付かない**
#
# CI は Linux/UTF-8 なので出ません。**手元でだけ、静かに検査が途中で
# 終わります。** ここでこの窓を閉じます —— 表せない文字はエスケープして
# でも出す。表示が少し崩れるのは、検査が途中で止まるより遥かに軽い。
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(errors='backslashreplace')
    except (AttributeError, OSError, ValueError):
        # 差し替え済みのストリーム（テストや pipe）では持たないことがある。
        # **その場合も落とさない** —— 下の _say が受け止めます。
        pass


def _say(msg: str = '') -> None:
    """print の代わり。**どんな文字でも、決して例外を投げません。**"""
    try:
        print(msg)
    except UnicodeEncodeError:
        enc = getattr(sys.stdout, 'encoding', None) or 'ascii'
        print(msg.encode(enc, 'backslashreplace').decode(enc, 'replace'))
    except Exception:  # noqa: BLE001 — 出力の失敗で検査を止めない
        pass

# ビルドが壊れただけの変異。検査が落ちたのではないので、kill には数えません。
BUILD_MARKERS = (
    'syntax error', 'declared and not used', 'undefined:', '[build failed]',
    'not enough return values', 'too many return values', 'assignment mismatch',
    'cannot use', 'imported and not used', 'missing return',
    'Transform failed', 'Failed to load', 'SyntaxError',
)


# 改行の綴り。リテラルをそのまま書くと、この file を扱う道具
# （heredoc など）が潰すことがあるので名前を付けておきます。
LF = chr(10)
CRLF = chr(13) + chr(10)


def _read(path: str) -> str:
    """Read a file **without translating its line endings.**

    以前はテキストモードの既定で読んでいました。読みで CRLF が LF に
    潰れ、書きで LF が os.linesep に開くので、**Windows では LF の
    ファイルを触るたびに CRLF へ書き換わっていました。**

    実測 (2026-09-06): `suppression_flags` を1回走らせただけで
    `suppression_loader.go` が 4705 → 4810 バイトになり、`git status` に
    残りました。このリポジトリは `.gitattributes` が正規化するので
    `git diff` は空のままで、**「戻した」という報告も嘘ではなく、
    ただ改行だけが違う**という見えにくい形でした。

    木を元どおりに戻すのがこの道具の存在理由なので、直します。
    """
    with open(path, encoding='utf-8', newline='') as f:
        return f.read()


def _write(path: str, text: str) -> None:
    """Write a file verbatim. `newline=''` で LF を開かせません。"""
    with open(path, 'w', encoding='utf-8', newline='') as f:
        f.write(text)


def _match_newlines(text: str, src: str) -> str:
    """Give `text` the line endings that `src` uses.

    仕様書の pattern は LF で書かれています。**バイト忠実に読むように
    したので、CRLF のファイルには当たらなくなります** —— 当たらない変異は
    「壊せなかった」ではなく「試していない」ですが、出力は同じ形をします。
    照合の直前だけ揃えます。
    """
    if CRLF in src:
        return text.replace(LF, CRLF)
    return text


def _drop_pyc(path: str) -> None:
    """Delete the compiled copy of a restored .py file.

    ソースを戻しても、**変異から作られた .pyc が残ります。** Python は
    mtime と size で古さを判定しますが、mtime の分解能は1秒で、
    ハーネスは1秒のあいだに「壊す → 走らせる → 戻す」を終えることが
    あります。そうなると次の実行は、戻したはずのソースではなく、
    壊れたままの .pyc を読みます。

    実際に起きました。19件すべて kill と出た直後の baseline が赤く、
    ソースを diff しても何も無く、__pycache__ を消したら通りました。
    **戻したのはソースだけで、動くものは戻っていませんでした。**
    """
    if not path.endswith('.py'):
        return
    d, name = os.path.split(path)
    cache = os.path.join(d, '__pycache__')
    if not os.path.isdir(cache):
        return
    stem = name[:-3]
    for f in os.listdir(cache):
        if f.startswith(stem + '.') and f.endswith('.pyc'):
            try:
                os.unlink(os.path.join(cache, f))
            except OSError:
                pass


# ── `-run` の名前を、この木に合わせる ────────────────────────────────────────
NOT_SHIPPED_TXT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               'mutations', 'NOT_SHIPPED.txt')


def not_shipped_runs() -> set[str]:
    """`NOT_SHIPPED.txt` の `run:` 行。この配置に同梱していないテスト名。"""
    try:
        with open(NOT_SHIPPED_TXT, encoding='utf-8') as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        return set()
    return {ln.strip()[len('run:'):] for ln in lines
            if ln.strip().startswith('run:')}


def _run_names(cmd: list[str]) -> list[str]:
    """`-run` に並んでいるテスト名。無ければ空。"""
    if '-run' not in cmd:
        return []
    i = cmd.index('-run') + 1
    return cmd[i].split('|') if i < len(cmd) else []


def _drop_absent_runs(cmd: list[str], root: str) -> tuple[list[str], list[str]]:
    """`-run` の値から、同梱していないテスト名を落とす。

    落とすのは `NOT_SHIPPED.txt` の `run:` に載っているものだけ。**推測しない。**
    """
    absent = not_shipped_runs()
    if not absent or '-run' not in cmd:
        return cmd, []
    out = list(cmd)
    i = out.index('-run') + 1
    if i >= len(out):
        return cmd, []
    names = out[i].split('|')
    keep = [n for n in names if n not in absent]
    dropped = [n for n in names if n in absent]
    if not dropped:
        return cmd, []
    # **全部落ちたら、それは「走らせない」と同じ。** 呼び出し側が気づけるよう
    # `-run` ごと外さず、当たらない名前を 1 つ残す —— go test が 0 件で緑を
    # 返し、SURVIVED として出る。黙って通るより落ちるほうがよい。
    out[i] = '|'.join(keep) if keep else names[0]
    return out, dropped


class Harness:
    def __init__(self, root: str, cmd: list[str], cwd: str = '.',
                 build_markers: tuple[str, ...] = BUILD_MARKERS,
                 strict: bool = True):
        self.root = os.path.abspath(root)
        # この配置に無いテスト名を `-run` から落とす。**落とさないと、
        # `go test -run` は当たらない名前を黙って無視するので、書いた検査が
        # 1 本も走っていなくても緑になる。** 公開版 #92 がこれを見つけた。
        #
        # 落としてよい名前は `NOT_SHIPPED.txt` の `run:` 行に書いてあるものだけ。
        # **一覧に無いのに木にも無い名前は、名前が変わったか消えたかで、
        # 落とすのではなく人が読むべきもの** —— そちらは run_mutations.py の
        # `--check` が挙げる。ここは黙って落とさず、落とした名前を必ず出す。
        self.requested_runs = _run_names(cmd)
        self.cmd, self.dropped_runs = _drop_absent_runs(cmd, self.root)
        # この配置に無いファイル（NOT_SHIPPED）。飛ばした理由を出すため。
        self._absent: set[str] = set()
        self.cwd = os.path.join(self.root, cwd)
        self.build_markers = build_markers
        # strict: 生き残った変異と、当たらなくなった変異を失敗として扱います。
        #
        # 当たらない変異 (SKIP) を「問題なし」にしておくと、対象が動いた
        # 仕様書は静かに全 SKIP になり、走らせるたびに緑を返します。
        # 「この検査は壊せない」と「この検査を壊してみていない」が同じ形に
        # なるのは、このキャンペーンが扱っている失敗そのものです。
        self.strict = strict
        self.journal_path = os.path.join(self.root, JOURNAL)
        self._pending: dict[str, str] = {}
        self._installed = False

    # ── journal ──────────────────────────────────────────────────────────────

    def _write_journal(self, entries: dict[str, str]) -> None:
        """Write the restore instructions and make sure they are on disk.

        一時ファイルに書いて fsync し、os.replace で差し替えます。途中で
        落ちても、journal は「前の完全な内容」か「新しい完全な内容」の
        どちらかで、半端な状態になりません。
        """
        d = os.path.dirname(self.journal_path)
        fd, tmp = tempfile.mkstemp(dir=d, prefix='.mutate-', suffix='.tmp')
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as f:
                json.dump(entries, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.journal_path)
            # ディレクトリの fsync は「replace が確かに残ったこと」を保証する
            # ための仕上げ。**POSIX 限定**で、Windows の os.open は
            # ディレクトリを開けず PermissionError になる。
            #
            # ここで落ちると、journal は書けているのに例外だけが上がり、
            # ハーネスは1件も測らずに終わる。Windows ではこの1行のために
            # **仕様書が1本も走らなかった**（SIGHUP を直した先で、次に
            # ぶつかったのがここ）。
            #
            # 落とすほどのものではない。os.replace 自体は同一ディレクトリ内で
            # アトミックなので、電源断でだけ意味を持つ最後の一押しにすぎない。
            # 出来ない環境では省く。
            try:
                dirfd = os.open(d, os.O_RDONLY)
            except OSError:
                dirfd = None
            if dirfd is not None:
                try:
                    os.fsync(dirfd)
                finally:
                    os.close(dirfd)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    def _clear_journal(self) -> None:
        self._pending = {}
        if os.path.exists(self.journal_path):
            os.unlink(self.journal_path)

    def recover(self) -> list[str]:
        """Undo anything a previous run left behind. Returns what it restored."""
        if not os.path.exists(self.journal_path):
            return []
        with open(self.journal_path, encoding='utf-8') as f:
            entries = json.load(f)
        restored = []
        for rel, original in entries.items():
            path = os.path.join(self.root, rel)
            try:
                current = _read(path)
            except FileNotFoundError:
                current = None
            if current != original:
                _write(path, original)
                _drop_pyc(path)
                restored.append(rel)
        self._clear_journal()
        return restored

    # ── one mutation ─────────────────────────────────────────────────────────

    def _apply(self, rel: str, old: str, new: str) -> bool:
        path = os.path.join(self.root, rel)
        # **同梱されないファイルは、落ちるのではなく飛ばします。**
        # 生成器はこのリポジトリに配らないファイルを決めており
        # (scripts/mutations/NOT_SHIPPED.txt)、`--check` は前からそれを
        # 許していました。**実行側だけが FileNotFoundError で止まって
        # いました** —— 同じものを、片方は許し片方は落とす形でした。
        # 飛ばしたことは呼び出し側が「なぜ」まで出します。
        if not os.path.exists(path):
            self._absent.add(rel)
            return False
        src = _read(path)
        old, new = _match_newlines(old, src), _match_newlines(new, src)
        if old not in src:
            return False
        # journal が先。壊すのは、戻し方がディスクに乗ってからです。
        self._pending = {rel: src}
        self._write_journal(self._pending)
        _write(path, src.replace(old, new, 1))
        return True

    def _restore(self) -> None:
        for rel, original in self._pending.items():
            path = os.path.join(self.root, rel)
            _write(path, original)
            _drop_pyc(path)
        self._clear_journal()

    # ── signals ──────────────────────────────────────────────────────────────

    def _install_handlers(self) -> None:
        if self._installed:
            return
        self._installed = True
        atexit.register(self._restore)

        def on_signal(signum, _frame):
            self._restore()
            # 既定の動作で終わります。ここで sys.exit すると、呼び出し側の
            # シェルには「正常終了」に見えます。
            signal.signal(signum, signal.SIG_DFL)
            os.kill(os.getpid(), signum)

        # SIGHUP は Windows に無い。**属性ごと存在しない**ので、try の中に
        # 入れても遅い——タプルを組み立てた時点で AttributeError になり、
        # ValueError/OSError を捕まえる except は通らない。
        #
        # これで**どの仕様書も Windows では1件も走っていなかった**。落ちるのが
        # 「変異を当てる前」なので、走らせた人には NG とだけ見え、どの変異が
        # 生き残ったのかは出ない。**変異が検知されなかったのか、検査そのものが
        # 動かなかったのかが、出力から区別できない状態**だった。
        for name in ("SIGINT", "SIGTERM", "SIGHUP"):
            s = getattr(signal, name, None)
            if s is None:
                continue
            try:
                signal.signal(s, on_signal)
            except (ValueError, OSError):
                pass

    # ── running ──────────────────────────────────────────────────────────────

    def _run_tests(self) -> tuple[bool, str]:
        r = subprocess.run(self.cmd, cwd=self.cwd, capture_output=True)
        out = (r.stdout + r.stderr).decode('utf-8', 'replace')
        return r.returncode == 0, out

    def _census_skips(self) -> list[tuple[str, str]]:
        """飛んだ検査の名前と理由。**判定の前に一度だけ数えます。**

        `go test` は `-v` を付けないと skip を1行も出しません。緑としか
        出ないので、**走らなかったことが呼び出し側から見えません。**
        ここで一度だけ `-v` を付けて走らせ、名前を控えます。

        Go 以外の cmd（vitest / python）には `-v` を足しません。足せない
        ものは数えないだけで、**数えられなかったことを「0 本」とは
        言いません**（戻り値が空なら、下の判定も何も主張しません）。
        """
        cmd = list(self.cmd)
        if not (cmd and os.path.basename(cmd[0]).startswith('go')
                and 'test' in cmd):
            return []
        if '-v' not in cmd:
            cmd.append('-v')
        try:
            r = subprocess.run(cmd, cwd=self.cwd, capture_output=True)
        except OSError:
            return []
        out = (r.stdout + r.stderr).decode('utf-8', 'replace')
        skipped: list[tuple[str, str]] = []
        lines = out.split('\n')
        for i, line in enumerate(lines):
            if not line.startswith('--- SKIP:'):
                continue
            name = line[len('--- SKIP:'):].strip().split(' ')[0]
            why = ''
            for nxt in lines[i + 1:i + 3]:
                s = nxt.strip()
                if s and not s.startswith('---') and not s.startswith('==='):
                    why = s.split(': ', 1)[-1][:70]
                    break
            skipped.append((name, why))
        return skipped

    def run(self, cases: list[tuple[str, str, str, str]]) -> int:
        """変異を1件ずつ試す。**例外で抜けても 2 を返します。**

        0  確かめた（生き残りゼロ）
        1  確かめて、問題があった（生き残り / 復元後が赤い / pattern 不在）
        2  **確かめられなかった**（途中で終わった）

        2 を 1 と分けないと、「確かめられなかった」が「問題あり」と同じ行に
        なります。それがこのキャンペーンが扱っている失敗そのものです。
        """
        try:
            return self._run(cases)
        except Exception as e:  # noqa: BLE001
            # journal と signal ハンドラが木を戻します。ここでは
            # **何が起きたかを、生き残りと混ざらない形で言うだけ**。
            _say(f'CANNOT-VERIFY: ハーネスが途中で終わりました: {e!r}')
            _say('  **「変異が生き残った」ではありません。**'
                 ' 木は journal で戻ります（`mutate.py --recover`）')
            return 2

    def _run(self, cases: list[tuple[str, str, str, str]]) -> int:
        recovered = self.recover()
        if recovered:
            _say('前回の実行が戻し切れていませんでした。先に復元しました:')
            for r in recovered:
                _say(f'    {r}')
            _say()
        self._install_handlers()

        ok, out = self._run_tests()
        if not ok:
            _say('baseline is already red; aborting')
            _say(out[-3000:])
            return 1
        _say('baseline green\n')

        # **飛んだテストは、緑と同じ顔をしています。**
        #
        # 検査が `t.Skip` で飛ぶと `go test` は緑を返します。ハーネスは
        # 緑を「変異が生き残った」と読むので、**走ってもいない検査について
        # 「このゲートは捕まえられない」と報告します。**
        #
        # 実際に起きた (2026-09-05): `suppression_flags` の 5 件が全部
        # SURVIVED と出た。中身は `TEST_DATABASE_URL` 未設定で 3 本が
        # skip されていただけで、**CI（DB あり）ではゲートは働いている。**
        # 「壊せない検査」と「走っていない検査」が、また同じ形で出ていた。
        self._skipped = self._census_skips()
        if self._skipped:
            _say(f'飛んだ検査が {len(self._skipped)} 本あります:')
            for name, why in self._skipped[:8]:
                _say(f'    SKIP {name}  {why}')
            _say('  **この状態の「SURVIVED」は判定ではありません。**'
                 ' 走っていない検査は、何も捕まえられません\n')

        killed = survived = notakill = skipped = notshipped = 0
        processed = 0
        for rel, old, new, label in cases:
            processed += 1
            if not self._apply(rel, old, new):
                if rel in self._absent:
                    # **この配置に無いだけです。仕様書は壊れていません。**
                    notshipped += 1
                    _say(f'  SKIP (この配置に同梱されていません)  {label}')
                else:
                    skipped += 1
                    _say(f'  SKIP (pattern absent)  {label}')
                continue
            try:
                green, out = self._run_tests()
                build = any(m in out for m in self.build_markers)
                if not green and build:
                    notakill += 1
                    _say(f'  NOT-A-KILL (build)     {label}')
                elif green:
                    survived += 1
                    _say(f'  SURVIVED               {label}')
                else:
                    killed += 1
                    _say(f'  killed                 {label}')
            finally:
                self._restore()

        # **走らせた件数を出します。** 途中で終わったとき、数字だけを見て
        # 「全部確かめた」と読めてしまうのがいちばん高くつきます。
        _say(f'\nkilled={killed} survived={survived} '
              f'not-a-kill={notakill} skipped={skipped} '
              f'not-shipped={notshipped} '
              f'（{processed}/{len(cases)} 件を実行）')
        ok, _ = self._run_tests()
        _say('restored green' if ok else 'RESTORE FAILED')

        # **確かめられなかったのは、失敗とは別です。**
        #
        # 途中で終わると、以前は「1 本が失敗しました」としか出ず、
        # **「変異が生き残った」と見分けが付きませんでした**。数が合わない
        # ときは 2 を返します（0=確かめた / 1=問題あり / 2=確かめられなかった）。
        if processed != len(cases):
            _say(f'CANNOT-VERIFY: {len(cases)} 件のうち {processed} 件しか'
                 '走っていません。**「生き残りゼロ」ではありません**')
            return 2

        # **飛んだ検査があるなら、生き残りは判定ではありません。**
        #
        # 走っていない検査は何も捕まえられないので、「SURVIVED」は
        # 「このゲートは効かない」ではなく「確かめていない」を意味します。
        #
        # 実測 (2026-09-06): `suppression_flags` は DB 無しで 5 件すべて
        # SURVIVED と出ますが、**migration 適用済みの DB を与えると 5/5
        # killed になります。** ゲートには欠陥がありませんでした。
        #
        # **CI がこれを拾うことはありません。** `ci.yml` の Mutation Harness
        # は `run_mutations.py --check` しか走らせない（当たるかだけ見る）
        # ので、変異を実際に走らせるのは手元だけです —— つまり、ここで
        # 「確かめた」と誤読すると、**それを正す機会はどこにもありません。**
        if survived and getattr(self, '_skipped', None):
            _say(f'CANNOT-VERIFY: {len(self._skipped)} 本の検査が飛んでいる'
                 f'状態で {survived} 件が生き残りました。**ゲートが効かない'
                 'のではなく、確かめていません**')
            _say('  飛んだ検査の多く (47 本中 31 本の仕様書) は DB を要ります。'
                 '`TEST_DATABASE_URL` を渡して測り直してください —— 手順は'
                 ' scripts/mutations/README.md')
            return 2

        # 生き残りは失敗です。以前はここで 0 を返していたので、変異が
        # 素通りしても呼び出し側は成功として扱えました。仕様書を CI に
        # 載せるなら、そこが逆だと意味がありません。
        bad = []
        if not ok:
            bad.append('復元後のベースラインが赤いままです')
        if survived:
            bad.append(f'{survived} 件の変異が生き残りました')
        # **同梱されていないぶんは失敗にしません。** 仕様書が壊れて
        # いるのではなく、この配置にそのファイルが配られていないだけです
        # （scripts/mutations/NOT_SHIPPED.txt）。`--check` は前からこの 2 つを
        # 区別していて、実行側だけが一緒くたにしていました。
        #
        # **数は出します。** 黙って飛ばすと、配られなくなったゲートが
        # 「通った」と見分けが付かなくなります。
        if self.strict and skipped:
            bad.append(f'{skipped} 件の変異が当たりませんでした'
                       '（対象が動いています。仕様書を直してください）')
        if bad:
            _say('NG: ' + ' / '.join(bad))
            return 1
        return 0


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[1] == '--recover':
        root = argv[2] if len(argv) > 2 else '.'
        h = Harness(root=root, cmd=['true'])
        restored = h.recover()
        if restored:
            _say('復元しました:')
            for r in restored:
                _say(f'    {r}')
        else:
            _say('残っている変異はありません')
        return 0
    _say(__doc__)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
