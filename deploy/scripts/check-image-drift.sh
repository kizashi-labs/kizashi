#!/usr/bin/env bash
#
# check-image-drift.sh — いま動いているコンテナと、compose が起動するはずの
# イメージがズレていないかを見る。
#
# ## なぜ要るか
#
# `docker compose up -d` は「今と同じものを立て直す」操作ではない。
# `.env` の `IMAGE_TAG` が指すイメージで立て直す。サービス単位で焼いて
# 1 つだけ recreate する運用だと `.env` は必ずどれかとズレるので、
# **素の `up -d` がズレているサービスだけを静かに巻き戻す。**
#
# 2026-09-08 に検証 EC2 で実測: `IMAGE_TAG` が指す api は 1 世代前で、
# 素の `up -d` を打てば api だけ戻る状態だった。**他の 3 つは一致して
# いたので、`docker ps` を見ても異常には見えなかった。**
#
# ## 測り方
#
# タグは付け替えられるので、タグ名の比較では新旧を判定できない。
# **image ID (sha256) で突合する。**
#
# ## 使い方
#
#   deploy/scripts/check-image-drift.sh            # 突合するだけ
#   deploy/scripts/check-image-drift.sh --fix-tags # 稼働中の ID にタグを付け替える
#
# ズレがあれば終了コード 1。`up -d` の前に走らせること。
set -euo pipefail

cd "$(dirname "$0")/../.."

FIX=0
[[ "${1:-}" == "--fix-tags" ]] && FIX=1

if ! docker compose version >/dev/null 2>&1; then
  echo "docker compose が使えません" >&2
  exit 2
fi

# **動いている組み合わせで、サービスごとに測る。**
#
# 検証 EC2 では、api/detection/ingestion/frontend は docker-compose.yml と
# docker-compose.prod.yml（override）で、updater や監視系は docker-compose.yml
# だけで起動されている。1 つの組み合わせで全部を描くと、片方の側を必ず
# 取り違える。
#   - 以前は -f を付けず docker-compose.yml だけを読み、override を一度も見ていなかった
#   - #1529 では「最初に見つかったコンテナのラベル」1 つで描いたので、たまたま
#     updater のラベル（root だけ）を拾うと、やはり override を見なかった
#     （2026-10-15 に検証 EC2 で、ずれ 0 と出たのに override を読んでいなかった）
#
# そこで各コンテナ自身のラベル（com.docker.compose.project.config_files と
# com.docker.compose.service）を読み、組み合わせごとに config を描いて、その
# 組み合わせで起動されたサービスだけをその像と比べる。COMPOSE_FILE が
# 設定されていれば、それ 1 つで全部を描く（手で指定した人の意図を優先）。
mapfile -t rows < <(
  python3 - "$PWD" <<'PY'
import json, os, subprocess, sys
wd = sys.argv[1]

def run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout

def render(files):
    args = ["docker", "compose"]
    for f in files:
        args += ["-f", f]
    return json.loads(run(args + ["config", "--format", "json"])).get("services", {})

# COMPOSE_FILE が設定されていれば、描く像はそれ 1 つ（fs=() で compose に任せる）。
# **コンテナはどちらでも探す。** 以前は指定時にコンテナを探さず、全サービスが
# 「未起動」になったうえで「ズレなし」と言っていた（偽の緑）。
explicit = bool(os.environ.get("COMPOSE_FILE"))
containers = {}  # service -> (cid, files tuple)
out = run(["docker", "ps", "--filter", "label=com.docker.compose.project.working_dir=" + wd,
           "--format", '{{.ID}}\t{{.Label "com.docker.compose.service"}}\t{{.Label "com.docker.compose.project.config_files"}}'])
for line in out.splitlines():
    cid, svc, files = (line.split("\t") + ["", "", ""])[:3]
    if svc:
        fs = () if explicit else tuple(f for f in files.split(",") if f and os.path.isfile(f))
        containers[svc] = (cid, fs)

groups = {}
for svc, (cid, fs) in containers.items():
    groups.setdefault(fs, []).append(svc)
# 未起動のサービスを描く像: ファイルの多い組み合わせ（override 込み）。COMPOSE_FILE なら空＝既定。
widest = max(groups, key=len) if groups else ()

seen = set()
for fs in sorted(set(groups) | {widest}, key=len):
    cfg = render(fs)
    for name, svc in sorted(cfg.items()):
        image = svc.get("image", "")
        if "edr-platform" not in image:
            continue
        cid, used = containers.get(name, ("", widest))
        if used != fs or name in seen:
            continue
        seen.add(name)
        label = " ".join(os.path.basename(f) for f in fs) or "(既定)"
        # 区切りは \x1f（空白扱いされない）。タブだと bash の read が連続を 1 つに
        # まとめ、未起動（cid が空）の行で欄がずれる。
        print("\x1f".join([name, image, cid, label]))
PY
)

if [[ ${#rows[@]} -eq 0 ]]; then
  # **「ズレ 0 件」と「1 つも見ていない」は同じ形をしている。**
  echo "自前のイメージを使うサービスが 1 つも見つかりません。この突合が壊れています" >&2
  exit 2
fi

drift=0
compared=0
printf '%-22s %-14s %-14s %s\n' SERVICE RUNNING COMPOSE ''
for row in "${rows[@]}"; do
  IFS=$'\x1f' read -r svc image cid files <<<"$row"
  echo "# $svc: $files"
  if [[ -z "$cid" ]]; then
    printf '%-22s %-14s %-14s %s\n' "$svc" '-' '-' '未起動 (スキップ)'
    continue
  fi
  compared=$((compared + 1))
  running="$(docker inspect -f '{{.Image}}' "$cid" | cut -c8-19)"
  want="$(docker image inspect -f '{{.Id}}' "$image" 2>/dev/null | cut -c8-19 || true)"

  if [[ -z "$want" ]]; then
    printf '%-22s %-14s %-14s %s\n' "$svc" "$running" '<なし>' "★ $image がローカルに無い（up -d は pull/build を試みる）"
    drift=1
    continue
  fi
  if [[ "$running" == "$want" ]]; then
    printf '%-22s %-14s %-14s %s\n' "$svc" "$running" "$want" 'OK'
    continue
  fi

  drift=1
  printf '%-22s %-14s %-14s %s\n' "$svc" "$running" "$want" "★ ズレ: up -d で $image に入れ替わる"
  if [[ $FIX -eq 1 ]]; then
    docker tag "$(docker inspect -f '{{.Image}}' "$cid")" "$image"
    echo "    → $image を稼働中のイメージに付け替えました"
  fi
done

if [[ $compared -eq 0 ]]; then
  # **「ズレ 0 件」と「1 つも比べていない」は同じ形をしている。**
  echo "稼働中のサービスを 1 つも突き合わせられませんでした（コンテナが見つからない）。判定できません" >&2
  exit 2
fi

if [[ $drift -eq 1 && $FIX -eq 0 ]]; then
  cat >&2 <<'MSG'

ズレがあります。どちらかを選んでください:
  a) いま動いているものを正とする → --fix-tags で付け替える
     （または .env の <SERVICE>_IMAGE_TAG に稼働中のタグを書く）
  b) compose 側を正とする → そのまま up -d（入れ替わる内容を上の表で確認してから）
MSG
  exit 1
fi

echo
echo "ズレなし: docker compose up -d は同じイメージで立て直します"
