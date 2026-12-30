#!/usr/bin/env bash
# フロントの型検査と vitest を、作業ツリーから Docker（Linux・Node 24）で回す。
#
#   scripts/frontend-check.sh                     # tsc + tests/lib の検査（走査ゲート）
#   scripts/frontend-check.sh tests/lib/foo.test.ts tests/components/Bar.test.tsx
#   scripts/frontend-check.sh --tsc-only
#   scripts/frontend-check.sh --all               # vitest を全部（CI の npm test と同じ）
#
# ## なぜ要るか
#
# 作業ツリー（.claude/worktrees/<名前>）には node_modules が無い。共有ツリーの
# node_modules をジャンクションで繋ぐと、作業ツリーを消したときに本体を壊した
# 前例がある（記憶 feedback_junction_into_worktree_destroys_source）。そのため
# フロントの検査を手元で回さずに push し、CI で赤を出すことが続いた。
#
# 実測 (2026-11-11): 2 本の PR（#1848・#1866）で、手元で見つけられたはずの
# フロントの赤を CI で 4 回出した。型検査 1 回（同じキーが 2 つ）と、
# tests/lib の走査ゲート 3 回（サイドバーの準備中の上限・固定値ゲート 2 回）。
#
# ## 仕組み
#
# - 作業ツリーは読み取り専用で渡し、リポジトリ全体から重いもの（.git・.claude・
#   downloads・node_modules・.next・*.o・*.exe）だけを除いてコンテナへ写す。
#   tests/lib の走査ゲートはフロントの外も読む（server/internal/api の
#   ルーティング表・.github/workflows・mobile/ など）。写す場所を 1 つずつ
#   足すと漏れる（実測: frontend だけ → 12 本赤、server・.github・scripts を
#   足して → mobile/ を読む 1 本が赤）。
# - node_modules は名前付きボリュームに置く。**ボリュームは package-lock.json の
#   sha256 ごとに分ける**（edr-frontend-node-modules-<先頭 12 文字>）。中身が
#   ロックファイルで決まるので、別のロックファイルの実行とは決して共有しない。
# - 同じボリュームを使う実行どうしは flock で守る。揃っていれば共有（-s）の
#   まま並んで検査し、入れ直すときだけ排他（-x）を取る。検査の間は共有を
#   持ち続けるので、誰かが検査している最中に node_modules が入れ替わることはない。
# - 目印（.lock-sum）が合っていても、tsc と vitest が無ければ入れ直す。
#   目印は npm ci の**前に空にし、ボリュームへ写し終えた後に**書く。
# - npm ci はコンテナの中の本物のディレクトリへ入れ、終わってからボリュームへ
#   写す。**symlink 越しには入れない** —— npm（11.19 で実測）は node_modules の
#   symlink を本物のディレクトリに置き換えて入れるので、ボリュームは空のまま
#   「入れた」の目印だけが残る。
#
# 実測 (2026-12-07): ボリュームが**目印だけが書かれた空の状態**（node_modules
# 0 件・12K）になり、以後の実行はすべて `Cannot find module 'vitest/config'` で
# 落ちるか、型検査で止まり続けた（同時に 3 つ止まっていた）。最初は同時実行の
# 消し合いを疑ったが、空のボリュームに 1 回入れるだけで同じ状態が再現した
# （`added 568 packages` の後もボリュームは 0 件）。原因は上の symlink の置き換え。
# 同時実行の消し合いも起こりうるので、分けると並べるも残している。
# - Windows の Node では vitest の既定の pool が落ちる（記憶
#   reference_frontend_scan_harness_local）。Linux のコンテナなら素のまま動く。
#
# ## 注意
#
# **この PC は自前の CI ランナーと CPU を分け合う**（記憶
# feedback_local_docker_starves_selfhosted_ci）。既定で CPU を 2 つに絞る。
# CI が走っている最中に --all を回すと、CI の方が時間切れになりうる。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CPUS="${FRONTEND_CHECK_CPUS:-2}"
IMAGE="node:24-bookworm"

mode=lib
files=()
for a in "$@"; do
  case "$a" in
    --tsc-only) mode=tsc ;;
    --all) mode=all ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) files+=("$a"); mode=files ;;
  esac
done

if ! command -v docker >/dev/null 2>&1; then
  echo "docker がありません。この道具は Docker の Linux で回します" >&2
  exit 2
fi
if [ ! -f "$ROOT/frontend/package-lock.json" ]; then
  echo "frontend/package-lock.json がありません: $ROOT" >&2
  exit 2
fi

host_root="$(cd "$ROOT" && (pwd -W 2>/dev/null || pwd))"
lock_sum="$(sha256sum "$ROOT/frontend/package-lock.json" | cut -d' ' -f1)"
VOLUME="${FRONTEND_CHECK_VOLUME:-edr-frontend-node-modules-${lock_sum:0:12}}"

case "$mode" in
  tsc)   tests="" ;;
  lib)   tests="tests/lib" ;;
  all)   tests="ALL" ;;
  files) tests="${files[*]}" ;;
esac

# ロックファイルごとに 1 つ増えるので、溜まったら言う（消すのは人。使用中かは
# `docker ps --filter volume=<名前>` で見てから）。
n_vol="$(docker volume ls -q --filter name=edr-frontend-node-modules | wc -l)"
if [ "$n_vol" -gt 4 ]; then
  echo "（node_modules のボリュームが $n_vol 個あります。古いものは docker volume ls --filter name=edr-frontend-node-modules で確かめて消せます）" >&2
fi

MSYS_NO_PATHCONV=1 docker run --rm --cpus "$CPUS" \
  -v "$host_root:/src:ro" \
  -v "$VOLUME:/nm" \
  -e LOCK_SUM="$lock_sum" -e TESTS="$tests" \
  "$IMAGE" bash -c '
set -uo pipefail
mkdir -p /work && cd /src
# 重いものだけ除いて全体を写す（node_modules はボリュームの方を使う）。
tar --exclude=./.git --exclude=./.claude --exclude=./downloads \
    --exclude=node_modules --exclude=.next \
    --exclude="*.o" --exclude="*.exe" -cf - . | tar -C /work -xf -
cd /work/frontend
installed() {
  [ "$(cat /nm/.lock-sum 2>/dev/null)" = "$LOCK_SUM" ] &&
    [ -x /nm/node_modules/.bin/tsc ] && [ -x /nm/node_modules/.bin/vitest ]
}
# 読むだけの実行は共有（-s）で並んで走る。入れ直すときだけ排他（-x）を取り、
# 読んでいる実行が全部抜けるのを待つ。待つ間はそう言う（黙って止まって見えないように）。
exec 9>/nm/.install.lock
if ! flock -n -s 9; then
  echo "== 同じボリュームを別の実行が入れ直し中です。終わるのを待ちます"
  flock -s 9
fi
if ! installed; then
  flock -u 9
  if ! flock -n -x 9; then
    echo "== 入れ直すので、同じボリュームを使っている実行が終わるのを待ちます"
    flock -x 9
  fi
fi
if installed; then
  ln -s /nm/node_modules node_modules
else
  echo "== npm ci（このロックファイルの node_modules がまだ揃っていません）"
  : > /nm/.lock-sum
  # npm ci はボリュームへの symlink を本物のディレクトリに置き換えて、そこへ
  # 入れる（npm 11.19 で実測）。symlink 越しに入れるとボリュームは空のまま
  # 目印だけが書かれるので、ここで入れてからボリュームへ写す。
  npm ci --no-audit --no-fund --loglevel=error || { echo "npm ci が失敗しました" >&2; exit 2; }
  rm -rf /nm/node_modules && mkdir -p /nm/node_modules
  cp -a node_modules/. /nm/node_modules/ || { echo "ボリュームへ写せませんでした" >&2; exit 2; }
  echo "$LOCK_SUM" > /nm/.lock-sum
  installed || { echo "npm ci の後も、ボリュームに tsc / vitest がありません" >&2; exit 2; }
fi
# 検査の間は共有で持つ（排他から下げる。読むだけの実行は元から共有）。
# 入れ直したい実行はこれが外れるまで待つ。
flock -s 9
rc=0
echo "== 型検査（npx next typegen && npx tsc --noEmit）"
if npx next typegen >/dev/null 2>&1 && npx tsc --noEmit; then echo "型検査: ok"; else echo "型検査: 赤"; rc=1; fi
if [ -n "$TESTS" ]; then
  if [ "$TESTS" = ALL ]; then
    echo "== vitest（全部）"; npx vitest run || rc=1
  else
    echo "== vitest: $TESTS"; npx vitest run $TESTS || rc=1
  fi
fi
exit $rc
'
