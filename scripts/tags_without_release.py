#!/usr/bin/env python3
"""`v*` タグがあるのに GitHub Release が無い状態を見つける。

## なぜ要るのか（2026-11-13）

**タグを押しても `release.yml` が起動しないことがあり、それはどこにも赤く
出ない。** GitHub はコミットメッセージのどこかに CI 省略の指示があると、
`push` のワークフローを 1 本も起動しない。そして **main の直近 40 件のうち
20 件が、その指示を持つ自動コミットである**（`ci.yml` の deploy-binaries が
`downloads/` を更新するたびに書く。印を外すと `downloads/` だけの push で
5 本のワークフローが走ってしまうので、印自体は費用のために要る）。

したがって**タグを押す先の約半分は、押しても何も起きないコミット**である。

	v1.4.27  2026-10-15  `ci: update agent binaries` の上に付いた
	                     → release.yml も docker.yml も 1 本も起動せず、
	                       Release もイメージも作られないまま 1 か月気づかれず

`Skip CI Guard` は `pull_request_target` でしか走らないので、タグ押しは
守備範囲の外にある。**起動しなかったことは検出できないので、結果を見る。**

## 判定

	v* タグがあり Release が無い          赤（下の既知を除く）
	既知の 1 件に Release ができた        赤（**一覧から外させる**）
	既知の 1 件のタグが消えた              赤（同上）
	タグや Release が下限より少ない        2（測れていない。0 件を健全と混ぜない）

既知を「一覧から外させる」のは、監視側の `ALERTMANAGER_ALLOW_BROKEN` と
同じ作法である。**残したままだと、次に同じ穴が開いたとき素通りする。**
"""
import json
import os
import subprocess
import sys

REPO = os.environ.get('GITHUB_REPOSITORY', 'kizashi-labs/kizashi')

# ★**既知の穴。**（2026-11-13 実測）直すには、タグを押さずに
# `gh workflow run release.yml --ref main -f tag=<タグ> -f create_release=true`
# を流す。**ただしイメージ（docker.yml）も無いので、Release だけ作ると
# 「承認すると pull で失敗する更新」を画面に置くことになる。**
KNOWN_GAPS = {
    'v1.3.13': '2026-04-29。Release が作られていない（経緯不明）',
    'v1.3.14': '2026-04-29。同上',
    'v1.3.15': '2026-04-29。同上',
    'v1.3.16': '2026-04-30。release.yml が linux/arm64 で落ち、release ジョブごと止まった（台帳 P2）',
    'v1.4.27': '2026-10-15。CI 省略の指示を持つコミットに付いたので 1 本も起動しなかった',
}

# 下限。これを割ったら「穴が無い」ではなく「読めていない」。
TAG_FLOOR = 20   # 実測 27
REL_FLOOR = 15   # 実測 23


def problems(tags: list[str], releases: list[str],
             known: dict[str, str] | None = None) -> list[str]:
    """赤にすべき点を、そのまま表示できる文で返す。

    `known` を渡せるのは**自己試験のため**。既定の一覧を混ぜたままでは、
    「既知が消えた」の判定が毎回 5 件出て、他の場合分けが埋もれる
    （最初の版はそれで自己試験が通らなかった）。
    """
    known = KNOWN_GAPS if known is None else known
    vt = {t for t in tags if t.startswith('v')}
    rel = set(releases)
    out = []

    for t in sorted(vt - rel):
        if t not in known:
            out.append(
                f'{t}: タグはあるが Release が無い。'
                'release.yml が起動しなかった可能性が高い'
                '（コミット本文の CI 省略指示。`gh run list --workflow release.yml` で確かめる）'
            )

    for t, why in sorted(known.items()):
        if t in rel:
            out.append(f'{t}: Release ができています。**KNOWN_GAPS から外してください**'
                       f'（残すと次の穴を素通りさせます）。記録: {why}')
        elif t not in vt:
            out.append(f'{t}: タグがもうありません。**KNOWN_GAPS から外してください**。'
                       f'記録: {why}')
    return out


def _gh(path: str) -> list:
    out = subprocess.run(
        ['gh', 'api', '--paginate', path],
        capture_output=True, text=True, encoding='utf-8', errors='replace',
    )
    if out.returncode != 0:
        raise SystemExit(f'gh api {path} に失敗しました: {out.stderr.strip()[:300]}')
    # --paginate は JSON 配列を連結して返すので、継ぎ目を直して読む。
    body = (out.stdout or '').strip()
    if not body:
        raise SystemExit(f'gh api {path} が空を返しました。'
                         '**これは「0 件」ではありません。**')
    return json.loads(body.replace('][', ','))


def fetch() -> tuple[list[str], list[str]]:
    tags = [t['name'] for t in _gh(f'repos/{REPO}/tags?per_page=100')]
    rels = [r['tag_name'] for r in _gh(f'repos/{REPO}/releases?per_page=100')]
    return tags, rels


def selftest() -> list[str]:
    """検査自身が効いているか。"""
    bad = []
    K = {'v0.0.1': '試験用'}      # 合成の既知一覧
    N: dict[str, str] = {}        # 既知なし

    if problems(['v9.0.0'], ['v9.0.0'], N):
        bad.append('Release のあるタグを赤にしています')
    if not problems(['v9.0.0'], [], N):
        bad.append('Release の無いタグを見逃しています')
    if problems(['v0.0.1'], [], K):
        bad.append('既知の穴を赤にしています')
    if not problems(['v0.0.1'], ['v0.0.1'], K):
        bad.append('既知の穴が解消したのに、一覧から外させていません')
    if not problems([], [], K):
        bad.append('既知のタグが消えたのに、一覧から外させていません')
    # v が付かないタグ（rescue/... など）は対象外
    if problems(['rescue/root-tree-20260907'], [], N):
        bad.append('v で始まらないタグを対象にしています')
    # 既知が 2 件あっても、1 件につき 1 行
    if len(problems([], [], {'v0.0.1': 'a', 'v0.0.2': 'b'})) != 2:
        bad.append('既知の穴について、1 件につき 1 行になっていません')
    # 既知と新しい穴が混ざっても、新しい方を落とす
    got = problems(['v0.0.1', 'v9.9.9'], [], K)
    if not any('v9.9.9' in g for g in got):
        bad.append('既知が在ると、新しい穴を見落とします')
    # **既定の一覧が実物と噛み合っているか**は main 側（floor と fetch）で見る
    return bad


def main() -> int:
    if broken := selftest():
        print('検査自身が壊れています:')
        for b in broken:
            print(f'  - {b}')
        return 2

    tags, rels = fetch()
    vt = [t for t in tags if t.startswith('v')]
    if len(vt) < TAG_FLOOR or len(rels) < REL_FLOOR:
        print(f'v* タグ {len(vt)} 本・Release {len(rels)} 件しか読めていません'
              f'（下限 {TAG_FLOOR} / {REL_FLOOR}、実測 27 本 / 23 件）。'
              '**この状態の「穴なし」は測れていないという意味です。**')
        return 2

    found = problems(tags, rels)
    if found:
        print(f'::error::Release が無いタグ、または古くなった既知の一覧が {len(found)} 件あります')
        for p in found:
            print(f'  - {p}')
        return 1

    print(f'ok — v* タグ {len(vt)} 本・Release {len(rels)} 件。'
          f'新しい穴はありません（既知 {len(KNOWN_GAPS)} 本は一覧のとおり）')
    return 0


if __name__ == '__main__':
    # Windows の端末（cp932）でも手元で流せるように。
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass
    sys.exit(main())
