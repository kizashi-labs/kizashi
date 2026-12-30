#!/bin/bash
# 検証 EC2 の上で動く。scripts/release.sh publish から verify-ec2.sh --script で送られる。
#
#   publish-remote.sh <版> <名乗り> <署名済み release.json の base64> <release.json.sig の base64>
#
# ~/prep-<版> に署名済みの一覧を戻し、**releasegen --check が通ったときだけ**
# /srv/downloads を差し替えて api を再起動する。差し替えの順はバイナリ →
# .sha256 → release.json → .sig（一覧が先に入ると、まだ無い中身を指す瞬間ができる）。
# 印（.verify-in-progress）は呼び出し側（scripts/release.sh）が取る。
#
# ★**外すのはこちらの側（箱の上）でもする。** 5 つ目の引数に verify-marker.sh の
# base64 が来たら、終わるとき（成功・失敗・途中の exit のどれでも）に自分の印を
# release する。呼び出し側の release だけだと、**手元のプロセスが殺されたとき**
# （見張りの親を止めた・端末を閉じた）に印が期限まで残る。かといって手元で
# trap して外すのは**誤り** —— 手元が死んでも、SSM で送ったこの本体は箱の上で
# 走り続けるので、差し替えの最中に印だけが消える。外してよいのは、本体が
# 終わったことを知っている者（＝この本体）だけである。
# SSM の時間切れで殺された（SIGKILL）ときは trap も走らないので、期限が受け皿。
#
# ★**配布中と同じ版番号で中身の違う一覧は配らない**（releasegen --check --current。
# 終了コード 5）。2026-11-20 の 1.4.50 は、同じ版番号を別のセッションが別の SHA から
# 組めた。印は「同時に触らない」しか見ないので、時間をずらせば 2 回目も通っていた。
# 端末の降格ガードは版番号しか見ないので、同じ版番号の別の中身は端末にとって
# 「更新なし」になり、先に入った方が残り続ける。
#
# ★**配布中と 1 バイトも違わない一覧と署名で、かつ前回の publish が api の再起動まで
# 終えた記録（~/prep-<版>/.published）があるときだけ、何もしない**（終了コード 0）。
# 1.4.48 では見張りの子が生き残って publish が 3 回走り、api を 3 回再起動した
# （CLAUDE.md「印は『何回触ったか』を見ていない」）。2 回目以降はここで止まる。
# **バイト列が同じだけでは飛ばさない。** 差し替えの後・再起動の前で止まった publish を
# 流し直したとき、api は案内する版を起動時に決めるので、前の版を案内し続ける
# （PR #2489 のレビュー）。記録は api が healthy になってから書く。
set -euo pipefail
VER="$1"; BY="$2"; JSON64="$3"; SIG64="$4"; MARKER64="${5:-}"
# 配布ディレクトリは試験（scripts/tests/release-publish-guard.sh）だけが差し替える。
# SSM 越しには環境変数が届かないので、本番では常に /srv/downloads。
P=~/prep-$VER; D="${RELEASE_DIST_DIR:-/srv/downloads}"; W=/tmp/wt-release-$VER-$BY
release_marker() {
  [ -n "$MARKER64" ] || return 0
  # ★/tmp に置いて実行しない。`bash /tmp/…` は検証 EC2 の自分の EDR の
  # 「Script Execution from World-Writable Directory (Linux)」を毎回鳴らす
  # （PR #2047 のレビュー）。ssm-run.sh と同じく、ホームの 0700 のディレクトリに置く。
  local d=~/.ssm-run vm
  mkdir -p "$d" && chmod 700 "$d" || return 0
  vm=$(mktemp "$d/verify-marker-XXXXXX.sh") || return 0
  if echo "$MARKER64" | base64 -d > "$vm"; then
    bash "$vm" release "$BY" || echo "::warning:: 印を外せませんでした（$BY）。verify-marker.sh show で確かめてください" >&2
  fi
  rm -f "$vm"
}
on_exit() {
  git -C ~/edr-platform worktree remove --force "$W" >/dev/null 2>&1 || true
  release_marker
}
trap on_exit EXIT
cd ~/edr-platform
[ -d "$P" ] || { echo "$P がありません。先に scripts/release.sh prepare $VER" >&2; exit 2; }

echo "$JSON64" | base64 -d > "$P/release.json"
echo "$SIG64"  | base64 -d > "$P/release.json.sig"
echo "受け取った一覧: $(sha256sum "$P/release.json" | cut -c1-16)…  署名: $(sha256sum "$P/release.json.sig" | cut -c1-16)…"

DONE="$P/.published"   # 中身: 配布した release.json と .sig の sha256（再起動まで済んだ印）
pair_sum() { cat "$1/release.json" "$1/release.json.sig" 2>/dev/null | sha256sum | cut -c1-64; }
if cmp -s "$P/release.json" "$D/release.json" && cmp -s "$P/release.json.sig" "$D/release.json.sig"; then
  if [ -f "$DONE" ] && [ "$(cat "$DONE")" = "$(pair_sum "$D")" ]; then
    echo "配布中の release.json と署名に 1 バイトも違いがなく、前回の publish は api の再起動まで終えています。何もしません（既に配布済み）。"
    exit 0
  fi
  echo "配布中と同じ一覧ですが、前回の publish が api の再起動まで終えた記録がありません。再起動まで流し直します。"
fi

SHA=$(git rev-parse origin/main)
git worktree add -q --detach "$W" "$SHA"
echo "== releasegen --check（api が起動時に見るのと同じ判定）＋配布中の一覧との突き合わせ"
# --current: 配布中と同じ版番号で中身（ファイル名と sha256 の組）が違えば 5 で断る。
# 中身が同じ（署名のし直し・流し直し）なら通す。どちらも誰がどのコミットから
# 組んだかを並べて出す（release.json の notes の build-provenance 行）。
# ★**go run で起こさない。** go run の終了コードはバイナリの終了コードではない
# （0 以外はすべて 1 になる。`go help run`）ので、5 が 1 に化けて 4 の経路へ落ちる
# （PR #2489 のレビュー）。建ててから直に走らせ、sh の終了コード＝releasegen のものにする。
# 置き場は /tmp にしない（誰でも書ける場所からの実行は自分の EDR を鳴らす。release_marker と同じ）。
grc=0
docker run --rm -e GOTOOLCHAIN=auto -v edr-gomod:/go/pkg/mod -v edr-gocache:/root/.cache/go-build -v "$W":/src -v "$P":/downloads:ro -v "$D":/current:ro -w /src/server \
  golang:1.26 sh -c 'go build -o /root/releasegen ./cmd/releasegen && exec /root/releasegen "$@"' releasegen \
  --check /downloads --version "$VER" --current /current 2>&1 | grep -v '^go: downloading' \
  || grc=${PIPESTATUS[0]}
case "$grc" in
  0) ;;
  5) echo "配布中と同じ版番号で中身が違います。版番号を上げて組み直してください。$D には何も入れていません" >&2; exit 5 ;;
  *) echo "検査を通りません（終了コード $grc）。$D には何も入れていません" >&2; exit 4 ;;
esac

TS=$(date -u +%Y%m%dT%H%M%SZ)
cur=$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "$D/release.json" | head -1)
B=~/dist-bak-${cur:-unknown}-$TS
mkdir -p "$B"; sudo sh -c "cp -p $D/edr-* $D/release.json $D/release.json.sig $B/"
echo "控え: $B（$(ls "$B" | wc -l) 件）"
bins=$(cd "$P" && ls edr-* | grep -v '\.sha256$'); sides=$(cd "$P" && ls edr-*.sha256)
for f in $bins;  do sudo install -o root -g root -m 755 "$P/$f" "$D/$f"; done
for f in $sides; do sudo install -o root -g root -m 644 "$P/$f" "$D/$f"; done
sudo install -o root -g root -m 644 "$P/release.json"     "$D/release.json"
sudo install -o root -g root -m 644 "$P/release.json.sig" "$D/release.json.sig"
(cd "$D" && for s in edr-*.sha256; do sudo sha256sum -c --quiet "$s"; done) && echo "配布ディレクトリの .sha256 ok"

edr-change dist --by "$BY" --why "$VER を配布（${cur:-?} から。控え $B）" || true
edr-change run --by "$BY" --service api --why "署名済み $VER を案内する版へ" -- \
  docker compose -f docker-compose.yml -f docker-compose.prod.yml restart api
for i in $(seq 1 60); do s=$(docker inspect kizashi-api --format '{{.State.Health.Status}}'); [ "$s" = healthy ] && break; sleep 5; done
echo "api health=$s"
docker logs --since 3m kizashi-api 2>&1 | grep -E '案内する版|署名済みリリースマニフェスト|配布' | cut -c1-240 | tail -5
[ "$s" = healthy ]
pair_sum "$D" > "$DONE"   # 再起動まで済んだ印（次の流し直しを空振りにする）
