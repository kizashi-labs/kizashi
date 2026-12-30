#!/bin/bash
# 検証 EC2 の上で動く。scripts/release.sh prepare から verify-ec2.sh --script で送られる。
#
#   prepare-remote.sh <版> <main の SHA> <リリースノート> <名乗り> [置き換える理由]
#
# 配布一式を /srv/downloads の**外**（~/prep-<版>）に組み、署名前の release.json を
# 標準出力に base64 で出す。/srv/downloads・稼働中のコンテナには触らない。
#
# 1.4.37 を手で組んだときに踏んだもの（docs/ops/リリース一式の組み立て.md）:
#   - CI 配備のイメージの配布物は版が main-<sha>。版を焼くには --build-arg GIT_COMMIT で
#     手元で焼いたイメージから取り出す
#   - 強制版（-ebpf / -prevention）は api イメージの中の物を使わない（-ebpf の名前で
#     入っているのは通常版の複製）。2026-12-15 からは、ここで同じ SHA から焼く
#     （scripts/release/build-forced.sh。以前は main の downloads/ に CI がコミットした物）
#   - 取り出し用の docker create のコンテナが、失敗時に残った → trap で必ず消す
#
# ★**~/prep-<版> を黙って消さない。** 以前はここで `rm -rf` していたので、同じ版を
# 2 つのセッションが組むと、後から来た方が先の一式を消していた（2026-11-20 の
# 1.4.50 は 2 セッションが同じ版番号で別々に組んだ。CLAUDE.md「同じ版番号を
# 2 つのセッションが別々に組める」）。いまは:
#
#   無い                               mkdir で取る（同時に来ても通るのは 1 つ）
#   自分が同じ SHA で組みかけたもの    流し直し。脇へ退けて（消さずに）組み直す
#   それ以外（別の名乗り・別の SHA・   断る（終了コード 3）。持ち主と SHA を出す
#   この仕組みより前の一式）
#
# 断られても組み直すなら、5 つ目の引数に理由を渡す（scripts/release.sh では
# RELEASE_REPLACE_PREP='理由'）。そのときも消さずに ~/prep-<版>.aside-<時刻> へ退ける。
set -euo pipefail
VER="$1"; SHA="$2"; NOTES="$3"; BY="$4"; REPLACE="${5:-}"
[[ "$VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "版の形が違います: $VER" >&2; exit 2; }
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || { echo "SHA は 40 桁で渡してください: $SHA" >&2; exit 2; }
[[ "$BY" =~ ^[^[:space:]=]+$ ]] || { echo "名乗りは空白と = を含まない 1 語にしてください: $BY" >&2; exit 2; }

cd ~/edr-platform
W=/tmp/wt-release-$VER-$BY; P=~/prep-$VER
IMG=ghcr.io/kizashi-labs/kizashi-server-api:release-$VER-${SHA:0:8}
cid=""
cleanup() {
  [ -n "$cid" ] && docker rm "$cid" >/dev/null 2>&1 || true
  git worktree remove --force "$W" >/dev/null 2>&1 || true
}
trap cleanup EXIT

git fetch -q origin main
git cat-file -e "$SHA^{commit}"
git merge-base --is-ancestor "$SHA" origin/main || { echo "$SHA は main に入っていません。マージ前の枝は配りません" >&2; exit 3; }
git worktree add -q --detach "$W" "$SHA"
have=$(tr -d '[:space:]' < "$W/server/VERSION")
[ "$have" = "$VER" ] || { echo "server/VERSION は $have です（$VER ではない）。版上げの PR が main に入っているか確かめてください" >&2; exit 3; }

# ─── ~/prep-<版> を取る（焼く前に。10 分焼いてから断られないように）─────
# 持ち主の記録は 1 行: by=<名乗り> sha=<SHA> at=<開始時刻>
OWNER_FILE=.prepared-by
TS=$(date -u +%Y%m%dT%H%M%SZ)
set_aside() {
  local to="$P.aside-$TS"
  mv "$P" "$to"
  echo "== 既にあった $P を $to へ退けました（消していません）" >&2
}
if [ -e "$P" ]; then
  prev=$(cat "$P/$OWNER_FILE" 2>/dev/null || true)
  if [ "$prev" != "" ] && [ "${prev% at=*}" = "by=$BY sha=$SHA" ]; then
    echo "== $P は自分（$BY）が同じ SHA で組みかけたものです。流し直します" >&2
    set_aside
  elif [ -n "$REPLACE" ]; then
    echo "== $P を置き換えます（理由: $REPLACE。前の持ち主: ${prev:-記録なし}）" >&2
    set_aside
  else
    {
      echo "$P は既にあります。別の組み立てを消さないよう、ここで止めます。"
      echo "  前の持ち主: ${prev:-（記録なし。この仕組みより前に組まれた一式）}"
      echo "  今回:       by=$BY sha=$SHA"
      [ -f "$P/release.json" ] && echo "  前の一覧:   $(grep -o 'build-provenance: [^"]*' "$P/release.json" || echo '出どころの記載なし') / $(grep -o '"created_at": *"[^"]*"' "$P/release.json" | head -1)"
      echo "  同じ版番号を 2 つのセッションが別々に組むと、先に publish した方が配られます（1.4.50）。"
      echo "  持ち主に確かめてから、置き換えるなら RELEASE_REPLACE_PREP='理由' を付けて流し直してください。"
      echo "  中身が違うなら、版番号を上げる方が正しいことが多いです（publish は配布中と同じ版番号の別の中身を断ります）。"
    } >&2
    exit 3
  fi
fi
# mkdir（-p なし）で取る。同時に 2 つ来ても、作れるのは 1 つだけ。
mkdir "$P" 2>/dev/null || { echo "$P を作れません（同時に別の組み立てが取りました）" >&2; exit 3; }
echo "by=$BY sha=$SHA at=$TS" > "$P/$OWNER_FILE"

echo "== api イメージを焼く（版 $VER、$SHA）" >&2
docker build -q --build-arg GIT_COMMIT="$SHA" -f "$W/server/Dockerfile" --target api -t "$IMG" "$W" >&2

cid=$(docker create "$IMG")
docker cp "$cid:/opt/edr/dist/." "$P/"
docker rm "$cid" >/dev/null; cid=""

echo "== 強制版を同じ SHA から焼く（scripts/release/build-forced.sh）" >&2
# 以前は main の downloads/ に CI がコミットした物を `git show` で取り出していた。
# その CI はホストのランナーでしか動かず、予算切れの間は次の版を組めなかった
# （2026-12-14〜）。いまは api イメージと同じく、ここで SHA から焼く。
#
# ★**eBPF の生成物は、この箱のカーネルの BTF から作る。** 焼く場所を GitHub の
#   ランナーからここへ移した最初の版では、RHEL 機で LSM が読み込まれることを
#   確かめること（docs/ops/リリース一式の組み立て.md）。
BUILDER=edr-forced-builder:$(sha256sum "$W/scripts/release/forced-builder.Dockerfile" | cut -c1-12)
docker image inspect "$BUILDER" >/dev/null 2>&1 \
  || docker build -q -t "$BUILDER" -f "$W/scripts/release/forced-builder.Dockerfile" "$W/scripts/release" >&2
# 作業ツリーの .git は共有クローンの .git/worktrees/… を指すので、同じパスで見せる
# （見えないと go build が vcs の刻印で落ちる）。
GITDIR=$(git -C "$W" rev-parse --git-common-dir)
GITDIR=$(cd "$W" && cd "$GITDIR" && pwd)
docker run --rm -v "$W":"$W" -v "$GITDIR":"$GITDIR":ro -v "$P":/out \
  -v edr-gomod:/go/pkg/mod -v edr-gocache:/root/.cache/go-build \
  -e GOMODCACHE=/go/pkg/mod -e GOCACHE=/root/.cache/go-build \
  "$BUILDER" bash "$W/scripts/release/build-forced.sh" "$W" /out >&2
sudo chown "$(id -u):$(id -g)" "$P"/edr-agent-linux-amd64-ebpf* "$P"/edr-agent-windows-amd64-prevention.exe*
chmod 755 "$P/edr-agent-linux-amd64-ebpf" "$P/edr-agent-windows-amd64-prevention.exe"
(cd "$P" && for s in *.sha256; do sha256sum -c --quiet "$s"; done)

echo "== 全バイナリの版と build タグ（go version -m）" >&2
docker run --rm -v "$P":/p:ro golang:1.26 sh -c '
  rc=0
  cd /p && for f in edr-agent-* edr-watchdog-*; do
    case $f in *.sha256) continue;; esac
    v=$(go version -m "$f" | sed -n "s/.*main.version=\([0-9.]*\).*/\1/p" | head -1)
    t=$(go version -m "$f" | sed -n "s/.*-tags=\([^ ]*\).*/\1/p" | head -1)
    echo "$f ver=$v tags=$t"
    [ "$v" = "'"$VER"'" ] || { echo "  ✗ 版が '"$VER"' ではありません"; rc=1; }
    case $f in
      *-ebpf|*-prevention.exe) case ",$t," in *,prevention,*) ;; *) echo "  ✗ 強制版なのに prevention タグがありません"; rc=1;; esac;;
    esac
  done
  exit $rc' >&2

echo "== 署名前の release.json を作る" >&2
docker run --rm -e GOTOOLCHAIN=auto -v edr-gomod:/go/pkg/mod -v edr-gocache:/root/.cache/go-build -v "$W":/src -v "$P":/downloads -w /src/server \
  golang:1.26 go run ./cmd/releasegen --dir /downloads --version "$VER" --notes "$NOTES" \
  --commit "$SHA" --built-by "$BY" >&2
sudo chown "$(id -u):$(id -g)" "$P/release.json"
echo "release.json sha256: $(sha256sum "$P/release.json" | cut -c1-64)" >&2
echo "BEGIN64"; base64 -w0 "$P/release.json"; echo; echo "END64"
