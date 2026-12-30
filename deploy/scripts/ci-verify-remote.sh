#!/usr/bin/env bash
# docker.yml の deploy ジョブの「Verify deployment health」を、検証 EC2 の上で
# 1 回の SSM 実行で済ませる本体。送り方は deploy/scripts/ssm-run.sh。
#
# 呼び出し側が先頭に export して渡す値:
#   IMAGE_TAG   このランが建てた不変タグ（sha-<7>）
#   GHCR_OWNER  イメージの所有者（ghcr.io/<owner>/edr-platform-*）
#
# ここで `::error::` を出すと、SSM の出力経由で GitHub の注釈になる。
set -uo pipefail
: "${IMAGE_TAG:?}" "${GHCR_OWNER:?}"

cd /home/ubuntu/edr-platform
COMPOSE="docker compose -f docker-compose.yml -f docker-compose.prod.yml"

# `up -d` は api の healthcheck（Healthy）を待つので、ここに来た時点で起きているはず。
# ランナーからの公開 HTTPS 確認は、Caddy が nip.io の SNI で振り分けるため当てにならない。
STATUS=$($COMPOSE ps --format '{{.Service}}={{.State}}' api detection ingestion frontend)
echo "$STATUS"
if echo "$STATUS" | grep -q "^api=running" && echo "$STATUS" | grep -q "^frontend=running"; then
  echo "api and frontend are running after deploy"
else
  echo "::error::api or frontend is not running after deploy"
  exit 1
fi

# ── Silent-rollback guard ──────────────────────────────────────────
# 動いている各コンテナのイメージが、このランの sha-<7> と完全に同じかを確かめる。
# キャッシュ・競合・タグのずれで古いイメージが紛れ込む型の失敗（検知ロールバック事件）を
# デプロイ時点で捕まえる —— 検知ルールの二重管理とデプロイ.md §6.1。
echo "Verifying running containers match immutable ${IMAGE_TAG}"
MISMATCH=0
for pair in api:server-api detection:server-detect ingestion:server-ingest frontend:frontend; do
  svc="${pair%%:*}"; repo="${pair##*:}"
  img="ghcr.io/${GHCR_OWNER}/edr-platform-${repo}:${IMAGE_TAG}"
  # 見つからないとき docker inspect は空行を出してから失敗するので、`|| echo` で
  # 後ろに足すと "\nMISSING" になる。失敗したら値ごと置き換える。
  want=$(docker image inspect --format '{{.Id}}' "${img}" 2>/dev/null) || want="MISSING"
  cid=$($COMPOSE ps -q "${svc}")
  got=$(docker inspect --format '{{.Image}}' "${cid}" 2>/dev/null) || got="MISSING"
  [[ -n "${want}" ]] || want="MISSING"
  [[ -n "${got}" ]] || got="MISSING"
  if [[ "${want}" == "${got}" && "${want}" != "MISSING" ]]; then
    echo "  ${svc}: OK (${want})"
  else
    echo "::error::${svc} is NOT running the image built by this run — want=${want} got=${got}. Silent rollback detected."
    MISMATCH=1
  fi
done
[[ "${MISMATCH}" -eq 0 ]] || exit 1
echo "All services verified against ${IMAGE_TAG} — no silent rollback"
