#!/usr/bin/env python3
"""文書どうしのリンクが実在するか。

**辿れない参照は、読む人にとって「無い」のと同じ。** 運用ランブックや台帳は
人が実際に辿る面なので、名前が変わった先を指したままだと手が止まる。

## なぜ要るか（2026-11-12 実測）

`docs/` の 250 本が `docs/**.md` を指す参照を数えたら、**47 種・159 箇所が
実在しないパス**だった。ほとんどは「英語名で書かれているが実体は日本語名」
という改名の取り残しで、たとえば:

	docs/ops/tag-release-procedure.md  →  docs/ops/タグリリース手順.md
	docs/billing/cancellation-grace-period.md  →  docs/billing/解約猶予期間.md

★**改名の履歴からは直せなかった。** このクローンは浅く（main のローカル履歴
1,267 commit）、`docs/` の rename 記録は 0 件だった。`--unshallow` は全セッションが
共有するクローンを太らせるので打たない（CLAUDE.md）。**名前の対応は人が見て
決めるしかない** —— だからこそ、増やさないための検査が要る。

## 何を見ないか

**コードへの参照は見ない。** 文書がコードのパスを名指ししていて実在しなくても、
欠陥とは限らない。実測で見つかった 37 種のうち、台帳が
`server/internal/yara` などを挙げているものは、同じ台帳に「削除」と書いてある
**消した記録**だった。設計文書が「これから作る」ファイルを書くのも正当である。

見るのは `docs/**.md` を指す参照だけ。ここは「いま辿れるか」が答えになる。

終了コード: 0 = 全部辿れる / 1 = 辿れない参照がある / 2 = 走査が壊れている
"""
import os
import re
import sys
import urllib.parse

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

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIR = {'.git', 'node_modules', '.claude', '.next', 'vendor', 'dist'}

# 走査が壊れていないことの負の対照。0 件は「問題なし」ではなく「読めていない」。
MD_FLOOR = 150    # 実測 2026-11-12: 250 本
REF_FLOOR = 300   # 実測 2026-11-12: 文書どうしの参照 500 件超

# `backtick` の中のパスと、markdown リンクの行き先の両方を見る。
_TICK = re.compile(r'`([^`\n]+)`')
_LINK = re.compile(r'\]\(([^)\s]+)\)')
# 末尾の句読点・括弧
_TAIL = re.compile(r'[、。）)\]】:：]+$')


def md_files() -> list[str]:
    """`docs/` の markdown と、ルートの CLAUDE.md / README.md。"""
    out = []
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIR]
        for f in files:
            if not f.endswith('.md'):
                continue
            rel = os.path.relpath(os.path.join(base, f), ROOT).replace(os.sep, '/')
            if rel.startswith('docs/') or rel in ('CLAUDE.md', 'README.md'):
                out.append(rel)
    return sorted(out)


def _looks_unresolvable(path: str) -> bool:
    """パスではない表記を落とす。

    `docs/debt/P0..P5.md` は「P0 から P5」の意味で、ファイル名ではない。
    `...` の省略や glob も同じ。**落とすものは必ず形で判別できること**
    （中身を見て判断すると、次に増えたときに同じ判断ができない）。
    """
    return ('..' in path or '...' in path
            or any(c in path for c in '*?{}$<>'))


def targets(text: str, src: str) -> list[str]:
    """この文書が指している `docs/**.md` の一覧（重複あり）。

    ★**リンクと backtick で解き方が違う。**

        markdown リンク  行き先は常に**その文書からの相対**。
                         `./x.md` も `x.md` も同じ意味（`./` は飾り）。
        backtick         repo のルートからのパスとして書く慣習。
                         裸の `x.md` はどこを指すか決まらないので見ない。

    ★**`./` の無い相対リンクを捨てると、検査が穴になる。** 実測
    (2026-11-12, Codex の指摘): `[`docs/サーバーインストール手順.md`](server-installation.md)`
    のように**表示だけ直してリンクの行き先が古いまま**の 2 件を、
    この検査が「0 件」と報告していた。表示が正しいぶん、人の目でも
    見つけにくい形である。
    """
    out = []
    for kind, m in ([('tick', x) for x in _TICK.finditer(text)]
                    + [('link', x) for x in _LINK.finditer(text)]):
        raw = _TAIL.sub('', m.group(1).strip())
        if ' ' in raw:
            continue
        # ★`%20` は空白。復号しないと、正しいリンクを「実在しない」と読む
        #   （実測で 1 件踏んだ: `Windowsドライバ本番署名%20調達ランブック.md`）。
        cand = urllib.parse.unquote(raw.split('#')[0])
        if not cand.endswith('.md'):
            continue
        if cand.startswith(('http://', 'https://', 'mailto:')):
            continue
        if cand.startswith('/'):
            continue  # サイト絶対パス。repo の構造とは別物
        if kind == 'link':
            # 行き先は常に src からの相対（`./` の有無は意味を変えない）
            base = os.path.dirname(src)
            cand = os.path.normpath(os.path.join(base, cand)).replace(os.sep, '/')
        elif not cand.startswith('docs/'):
            if cand.startswith(('./', '../')):
                base = os.path.dirname(src)
                cand = os.path.normpath(os.path.join(base, cand)).replace(os.sep, '/')
            else:
                continue  # 裸の backtick は repo 相対とも読めず、判定しない
        if not cand.startswith('docs/'):
            continue
        if _looks_unresolvable(cand):
            continue
        out.append(cand)
    return out


def problems() -> tuple[list[str], int, int]:
    files = md_files()
    have = set()
    for base, dirs, fs in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIR]
        for f in fs:
            rel = os.path.relpath(os.path.join(base, f), ROOT).replace(os.sep, '/')
            have.add(rel)

    refs = 0
    broken: dict[str, list[str]] = {}
    for rel in files:
        with open(os.path.join(ROOT, rel), encoding='utf-8', errors='replace') as fh:
            text = fh.read()
        for cand in targets(text, rel):
            refs += 1
            if cand not in have:
                broken.setdefault(cand, []).append(rel)

    out = []
    for cand in sorted(broken, key=lambda c: (-len(broken[c]), c)):
        srcs = sorted(set(broken[cand]))
        where = srcs[0] + ('' if len(srcs) == 1 else f' ほか {len(srcs) - 1} 本')
        out.append(
            f'{cand} は実在しません（{len(broken[cand])} 箇所から参照、{where}）。'
            '**読む人はここで止まります。** 名前が変わったなら参照を直し、'
            '消したなら参照を外してください')
    return out, len(files), refs


def selftest() -> list[str]:
    """判定が生きていることを、合成した入力で確かめる。"""
    bad = []
    if targets('`docs/a.md`', 'docs/x.md') != ['docs/a.md']:
        bad.append('backtick のパスを拾えていません')
    if targets('[題](b.md)', 'docs/x.md') != ['docs/b.md']:
        bad.append('markdown リンクの行き先を拾えていません')
    # ★リンクに repo 相対を書くと、GitHub では別の場所を指す。
    #   `docs/x.md` の中の `(docs/b.md)` は `docs/docs/b.md` の意味。
    if targets('[題](docs/b.md)', 'docs/x.md') != ['docs/docs/b.md']:
        bad.append('リンクを repo 相対として解いています（GitHub の解釈と違う）')
    if targets('[題](../ops/c.md)', 'docs/design/x.md') != ['docs/ops/c.md']:
        bad.append('相対リンクを解けていません')
    if targets('`docs/debt/P0..P5.md`', 'docs/x.md'):
        bad.append('`..` を含む表記をパスとして拾っています')
    if targets('`docs/*.md`', 'docs/x.md'):
        bad.append('glob をパスとして拾っています')
    if targets('[外](https://example.com/a.md)', 'docs/x.md'):
        bad.append('外部 URL を拾っています')
    if targets('`server/internal/yara`', 'docs/x.md'):
        bad.append('コードへの参照を拾っています（見ない約束）')
    if targets('`docs/a.md#見出し`', 'docs/x.md') != ['docs/a.md']:
        bad.append('アンカー付きのリンクを落としています')
    if targets('[題](ops/a%20b.md)', 'docs/x.md') != ['docs/ops/a b.md']:
        bad.append('%20 を復号していません（正しいリンクを実在しないと読みます）')
    # ★`./` の無い相対リンク。捨てると検査が穴になる（Codex の指摘で判明）。
    if targets('[題](server-installation.md)', 'docs/SDK.md') != ['docs/server-installation.md']:
        bad.append('`./` の無い相対リンクを解けていません —— 表示だけ直して'
                   '行き先が古いまま、を見逃します')
    if targets('[題](ops/x.md)', 'docs/a.md') != ['docs/ops/x.md']:
        bad.append('子ディレクトリへの裸の相対リンクを解けていません')
    if targets('[題](/docs/a.md)', 'docs/x.md'):
        bad.append('サイト絶対パスを repo のパスとして拾っています')
    # backtick の裸の名前は、どこを指すか決まらないので判定しない
    if targets('`server-installation.md`', 'docs/SDK.md'):
        bad.append('裸の backtick を repo 相対として拾っています')
    return bad


def main() -> int:
    if broken := selftest():
        print('検査自身が壊れています:')
        for b in broken:
            print(f'  - {b}')
        return 2

    found, n_md, n_ref = problems()

    if n_md < MD_FLOOR:
        print(f'markdown が {n_md} 本しか見つかりません（下限 {MD_FLOOR}、実測 250 本）。'
              '**走査が壊れています** —— この状態の 0 件は「全部辿れる」ではありません')
        return 2
    if n_ref < REF_FLOOR:
        print(f'文書どうしの参照が {n_ref} 件しか読めていません（下限 {REF_FLOOR}）。'
              '**走査が壊れています**')
        return 2

    if found:
        print(f'辿れない参照が {len(found)} 種あります:')
        for p in found:
            print(f'  - {p}')
        return 1

    print(f'ok — markdown {n_md} 本・文書どうしの参照 {n_ref} 件、辿れない参照 0 件')
    return 0


if __name__ == '__main__':
    sys.exit(main())
