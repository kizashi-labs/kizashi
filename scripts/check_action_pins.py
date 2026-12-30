#!/usr/bin/env python3
"""ワークフローが使う action が、動かないもの（commit SHA）で固定されているか。

**タグは動く。** `@v7` は「いま v7 が指しているもの」であって、特定のコードでは
ない。action の持ち主（または持ち主の資格情報を取った誰か）がタグを別の
コミットへ動かせば、**次の走行から別のコードが、こちらの権限で走る。**

## なぜ要るか（2026-11-12 実測）

	uses: の総数 159 / ワークフロー 28 本
	★ SHA で固定されていない    36 件

うち 4 件は**第三者の action** で、しかも `docker.yml` の中だった:

	docker/build-push-action@v7     docker/metadata-action@v6
	docker/setup-buildx-action@v4   nick-fields/retry@v4

`docker.yml` の権限は `packages: write`（GHCR へ push）と
`id-token: write`（AWS OIDC → SSM で検証 EC2 へ配備）である。**動くタグの
第三者コードに、イメージを配る権限と実機を触る権限を渡していた。**

★**固定する意図はあった。** 同じ `docker/build-push-action` と
`docker/setup-buildx-action` が、別の場所では SHA で固定されていた。
つまり方針の選択ではなく、取りこぼしである。だから「増やさない」検査が要る。

## 何を許すか

	uses: owner/repo@<40桁の SHA>   ○（`# v7` の注記は付けてよい）
	uses: ./.github/actions/...     ○（この repo の中。タグが無い）
	uses: docker://...              ○（イメージの参照。別の固定の仕組み）
	uses: owner/repo@v7             ×
	uses: owner/repo@main           ×

## ★正規表現ではなく YAML として読む（Codex の指摘、2026-11-12）

同じ意味の書き方を、同じに扱えないと穴になる:

	- uses: actions/checkout@v7          行の形。正規表現でも拾える
	- {uses: actions/checkout@v7}        flow 形式。**行頭の形が違うので拾えない**
	  uses: "owner/repo@<SHA>"           引用符が値に残り、**固定済みを落とす**

前者は**未固定を見逃し**、後者は**固定済みを誤って落とす**。どちらも
「他の参照は読めている」ので、件数の下限では気づけない。YAML として読めば、
どの書き方でも同じ値になる。

終了コード: 0 = 全部固定 / 1 = 固定されていないものがある / 2 = 走査が壊れている
"""
import os
import sys

import yaml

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
WF = os.path.join(ROOT, '.github', 'workflows')

# 走査が壊れていないことの負の対照。0 件は「全部固定」ではない。
USES_FLOOR = 100   # 実測 2026-11-12: 159 件
WF_FLOOR = 20      # 実測 2026-11-12: 28 本

_HEX = '0123456789abcdef'


def _is_sha(v: str) -> bool:
    return len(v) == 40 and all(c in _HEX for c in v)


def _walk(node, out: list[str]) -> None:
    """入れ子のどこに居ても `uses:` を拾う。

    PyYAML は `- uses: x` と `- {uses: x}` を同じ dict にするので、
    書き方の違いはここに届かない。
    """
    if isinstance(node, dict):
        for k, v in node.items():
            if k == 'uses' and isinstance(v, str):
                out.append(v.strip())
            else:
                _walk(v, out)
    elif isinstance(node, list):
        for v in node:
            _walk(v, out)


def refs() -> list[tuple[str, str]]:
    """(ワークフロー名, uses の値) の一覧。"""
    out = []
    for f in sorted(os.listdir(WF)):
        if not f.endswith(('.yml', '.yaml')):
            continue
        path = os.path.join(WF, f)
        with open(path, encoding='utf-8', errors='replace') as fh:
            try:
                doc = yaml.safe_load(fh)
            except yaml.YAMLError as e:
                # **読めないものを飛ばさない。** 飛ばすと、その 1 本の
                # 未固定が永久に見えなくなる。
                raise SystemExit(f'{f} を YAML として読めません: {e}')
        got: list[str] = []
        _walk(doc, got)
        out.extend((f, r) for r in got)
    return out


def unpinned(ref: str) -> bool:
    """この参照が「動くもの」を指しているか。"""
    if ref.startswith('./') or ref.startswith('docker://'):
        return False
    if '@' not in ref:
        return True           # タグすら無い。常に最新を引く
    return not _is_sha(ref.rsplit('@', 1)[1])


def problems(rows: list[tuple[str, str]]) -> list[str]:
    out = []
    for f, ref in rows:
        if not unpinned(ref):
            continue
        name = ref.split('@')[0]
        third = not name.startswith(('actions/', 'github/'))
        mark = '**第三者の action**。' if third else ''
        out.append(
            f'{f}: `{ref}` は commit SHA で固定されていません。{mark}'
            'タグは動くので、次の走行から別のコードがこちらの権限で走りえます。'
            f'`{name}@<40桁の SHA>  # <元のタグ>` に直してください')
    return out


def selftest() -> list[str]:
    bad = []
    if unpinned('actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1'):
        bad.append('SHA 固定を未固定と判定しています')
    if not unpinned('actions/checkout@v7'):
        bad.append('タグ参照を固定済みと判定しています')
    if not unpinned('owner/repo@main'):
        bad.append('ブランチ参照を固定済みと判定しています')
    if not unpinned('owner/repo'):
        bad.append('@ の無い参照を固定済みと判定しています')
    if unpinned('./.github/actions/local'):
        bad.append('repo 内の action を未固定と判定しています')
    if unpinned('docker://alpine:3'):
        bad.append('docker:// の参照を未固定と判定しています')
    # 短い 16 進（SHA のつもりの書き間違い）は通さない
    if not unpinned('owner/repo@3d3c42e5'):
        bad.append('短縮 SHA を通しています（40 桁でなければ固定ではありません）')
    if not unpinned('owner/repo@' + 'g' * 40):
        bad.append('16 進でない 40 文字を SHA として通しています')
    # ★書き方が違っても同じ値になること（Codex の指摘で入れた）
    got: list[str] = []
    _walk(yaml.safe_load('jobs:\n  a:\n    steps:\n'
                         '      - uses: owner/repo@v1\n'
                         '      - {uses: owner/repo@v2}\n'
                         '      - uses: "owner/repo@v3"\n'), got)
    if got != ['owner/repo@v1', 'owner/repo@v2', 'owner/repo@v3']:
        bad.append('書き方の違いで拾い方が変わります（flow 形式・引用符）: %r' % got)
    if unpinned('owner/repo@' + '0' * 40) or unpinned('"x"'[1:-1] + '/y@' + '0' * 40):
        bad.append('引用符を外した値を未固定と判定しています')
    if len(problems([('x.yml', 'owner/repo@v1')])) != 1:
        bad.append('判定が鳴っていません')
    if problems([('x.yml', 'owner/repo@' + '0' * 40)]):
        bad.append('固定済みを落としています')
    return bad


def main() -> int:
    if broken := selftest():
        print('検査自身が壊れています:')
        for b in broken:
            print(f'  - {b}')
        return 2

    rows = refs()
    n_wf = len({f for f, _ in rows})
    if n_wf < WF_FLOOR or len(rows) < USES_FLOOR:
        print(f'ワークフロー {n_wf} 本・uses {len(rows)} 件しか読めていません'
              f'（下限 {WF_FLOOR} / {USES_FLOOR}、実測 28 本 / 159 件）。'
              '**走査が壊れています** —— この状態の 0 件は「全部固定」ではありません')
        return 2

    found = problems(rows)
    if found:
        print(f'固定されていない action が {len(found)} 件あります:')
        for p in found:
            print(f'  - {p}')
        return 1

    print(f'ok — ワークフロー {n_wf} 本・uses {len(rows)} 件、すべて commit SHA で固定')
    return 0


if __name__ == '__main__':
    sys.exit(main())
