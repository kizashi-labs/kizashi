#!/usr/bin/env bash
# docker.yml の deploy ジョブが、検証 EC2 の上で ubuntu として実行する本体。
# 送り方は deploy/scripts/ssm-run.sh（SSM Run Command）。
#
# 呼び出し側が先頭に export して渡す値:
#   IMAGE_TAG       このランが建てた不変タグ（sha-<7>）
#   GHCR_USER       docker login のユーザー名
#   GHCR_TOKEN_URL  GHCR トークンを 1 回だけ取りに行く presigned URL（数分で失効）
#   CHANGE_BY       変更記録（/var/log/edr-changes.log）に残す名前。例 "ci:docker.yml run 123/1 (actor)"
#   DEPLOY_OWNER    実機確認中の印（.verify-in-progress）に書く名乗り。例 "ci-deploy-123"
#   VERIFY_MARKER_URL     scripts/verify-marker.sh を 1 回だけ取りに行く presigned URL
#   VERIFY_MARKER_SHA256  その中身の SHA-256（ランナーで計ったもの）
#
# **トークンそのものはこのスクリプトに書かない。** SSM に送った本文はコマンド履歴に
# 残るので、履歴に残るのは失効済みの URL だけにする。
set -euo pipefail
: "${IMAGE_TAG:?}" "${GHCR_USER:?}" "${GHCR_TOKEN_URL:?}" "${DEPLOY_OWNER:?}"

# ── 実機確認中なら入れ替えない ───────────────────────────────────
#
# 検証サーバは複数のセッションが実機確認に使う。確認中のセッションは印
# （~/edr-platform/.verify-in-progress）を scripts/verify-marker.sh で取る（CLAUDE.md）。
# この配備は 4 つのサービスをまとめて入れ替えるのに、**印を見ていなかった**。
# 人とセッションは印を見る決まりなのに、いちばん大きく入れ替える自動の経路だけが
# 素通りしていた（2026-09-24 に #1229 の確認中の api が入れ替えられた事故と同じ形を、
# CI がいつでも起こせた）。
#
# 印を**取ってから**入れ替える（見てから入れ替えるのではない。その間に別の
# セッションが印を置ける）。取れなければ何も触らずに失敗する —— 黙って飛ばすと
# 「配備した」に見えるので、::error:: で理由と印の中身を出す。
#
# 印の扱いは verify-marker.sh をそのまま使う（排他・期限・道具を通さずに消された
# 印の影まで、判定を 2 か所に書かない）。サーバの作業ツリーは古いブランチのことが
# あるので、サーバ側の verify-marker.sh は使わず、このランのものを取ってくる。
# 取れない・中身が違うときは、印を見ずには入れ替えない。
VM="$(mktemp)"
if [ -z "${VERIFY_MARKER_URL:-}" ] || [ -z "${VERIFY_MARKER_SHA256:-}" ] \
   || ! curl -fsS --max-time 30 "${VERIFY_MARKER_URL}" -o "$VM" \
   || [ "$(sha256sum "$VM" | cut -d' ' -f1)" != "${VERIFY_MARKER_SHA256}" ]; then
  rm -f "$VM"
  echo "::error::verify-marker.sh を取れないか、中身が一致しません（docker.yml の組み立てを確認してください）。印を見ずには入れ替えません"
  exit 2
fi
vm() { bash "$VM" "$@"; }
# 配備は ssm-run.sh の待ち時間（1800 秒）を超えないので、期限は 60 分で足りる。
# 印が残っても、期限が切れれば show / expire で見分けられる。
if ! vm --ttl 60 claim "${DEPLOY_OWNER}" "docker.yml が api/detection/ingestion/frontend を ${IMAGE_TAG} へ入れ替え中"; then
  rm -f "$VM"
  echo "::error::検証サーバで実機確認中（.verify-in-progress）のため配備しませんでした。印の持ち主に確認し、印が消えてから docker.yml を再実行してください"
  exit 3
fi
# 途中で失敗しても自分の印は消す。他人の印は消さない（release が持ち主を見る）。
trap 'vm release "${DEPLOY_OWNER}" >/dev/null || true; rm -f "$VM"' EXIT

# GHCR のパッケージは非公開なので、pull の前に認証が要る。トークンは標準入力で渡し、
# プロセスの引数に出さない。
curl -fsS --max-time 30 "${GHCR_TOKEN_URL}" | docker login ghcr.io -u "${GHCR_USER}" --password-stdin

cd "${EDR_DIR:-/home/ubuntu/edr-platform}"

# ── 動いている版より古い版で上書きしない ─────────────────────────
#
# docker.yml はディスパッチした時点のコミットを焼き、**焼き終わってから**入れ替える。
# その間に main が進み、誰かが新しい版を入れていると、この配備がそれを古い版で
# 上書きする。実例 (2026-10-14/15): 20:02Z にディスパッチした de0be92 の配備が
# 00:33Z に走り、#1522（検知を端末ごとに順番どおり処理する）入りの detection を
# #1522 前に戻した。印（上）は「誰かが確認中か」しか見ないので止まらない。
#
# 動いている各サービスのタグ（sha-<7> / local-<8>）を git で引き、入れようとして
# いる版がその**祖先**（＝動いている方が新しい）なら、何も触らずに失敗する。
# 意図して戻すときだけ ALLOW_OLDER_DEPLOY=1。git で確かめられないときは警告して
# 従来どおり進む（配備そのものを止めない）。
if [ "${ALLOW_OLDER_DEPLOY:-0}" != "1" ]; then
  deploy_rev=""
  if git fetch -q origin main 2>/dev/null; then
    deploy_rev="$(git rev-parse -q --verify "${IMAGE_TAG#sha-}^{commit}" 2>/dev/null || true)"
  fi
  if [ -z "$deploy_rev" ]; then
    echo "::warning::${IMAGE_TAG} のコミットを git で引けませんでした。動いている版との前後を確かめずに進みます"
  else
    newer=""
    for c in kizashi-api kizashi-detection kizashi-ingestion edr-frontend; do
      img="$(docker inspect "$c" --format '{{.Config.Image}}' 2>/dev/null || true)"
      tag="${img##*:}"
      case "$tag" in
        sha-*) short="${tag#sha-}" ;;
        local-*) short="${tag#local-}" ;;
        *) continue ;;
      esac
      run_rev="$(git rev-parse -q --verify "${short}^{commit}" 2>/dev/null || true)"
      [ -n "$run_rev" ] && [ "$run_rev" != "$deploy_rev" ] || continue
      if git merge-base --is-ancestor "$deploy_rev" "$run_rev" 2>/dev/null; then
        newer="${newer} ${c}=${tag}"
      fi
    done
    if [ -n "$newer" ]; then
      echo "::error::入れようとしている ${IMAGE_TAG} より新しい版が動いています:${newer}。古い版で上書きしません。最新の main で docker.yml を起動し直してください（意図して戻すなら ALLOW_OLDER_DEPLOY=1）"
      exit 4
    fi
  fi
fi

export IMAGE_TAG
# override はサービス別のタグを優先する（docker-compose.prod.yml）。.env に別の
# セッションが書いた古いサービス別のタグがあっても負けないよう、同じ値で export する。
export API_IMAGE_TAG="${IMAGE_TAG}" DETECT_IMAGE_TAG="${IMAGE_TAG}"   INGEST_IMAGE_TAG="${IMAGE_TAG}" FRONTEND_IMAGE_TAG="${IMAGE_TAG}"
COMPOSE="docker compose -f docker-compose.yml -f docker-compose.prod.yml"
echo "== pull (${IMAGE_TAG})"
$COMPOSE pull api detection ingestion frontend
echo "== up"
# 検証 EC2 の変更記録に、前後のイメージを 1 サービス 1 行で残す（docs/ops/検証EC2の変更記録.md）。
# 記録が書けなくてもデプロイは止めない。書けなかったことは注釈で見えるようにする。
if command -v edr-change >/dev/null 2>&1; then
  EDR_CHANGE_VIA=ssm:ci edr-change run --by "${CHANGE_BY:-ci:docker.yml (名乗りなし)}" \
    --service api,detection,ingestion,frontend --why "docker.yml deploy ${IMAGE_TAG}" \
    -- $COMPOSE up -d api detection ingestion frontend
else
  echo "::warning::検証 EC2 に edr-change が無いので、このデプロイは変更記録に残りません"
  $COMPOSE up -d api detection ingestion frontend
fi

# 入れたタグを .env にも書き戻す。**書かないと、次に素の `up -d` を打った人が
# .env の古いタグへ黙って戻す**（2026-10-15 に検証 EC2 で、4 サービスのうち
# 2 つが別の版に戻る状態だったのを実測）。書き戻しの失敗ではデプロイを失敗にしない。
if [[ -f .env ]]; then
  bak=".env.bak-ci-${IMAGE_TAG}-$(date -u +%Y%m%dT%H%M%SZ)"
  if cp -p .env "$bak"; then
    for v in API_IMAGE_TAG DETECT_IMAGE_TAG INGEST_IMAGE_TAG FRONTEND_IMAGE_TAG; do
      if grep -q "^${v}=" .env; then
        sed -i "s|^${v}=.*|${v}=${IMAGE_TAG}|" .env
      else
        printf '%s=%s
' "$v" "${IMAGE_TAG}" >> .env
      fi
    done
    if command -v edr-change >/dev/null 2>&1; then
      EDR_CHANGE_VIA=ssm:ci edr-change env --by "${CHANGE_BY:-ci:docker.yml (名乗りなし)}" --from "$bak"         --undo "cp -p $bak .env" --why "docker.yml deploy ${IMAGE_TAG} の版を .env に記録" || true
    fi
  else
    echo "::warning::.env の控えを作れなかったので、サービス別のタグを書き戻していません"
  fi
fi

docker image prune -f || true
echo "Deployed ${IMAGE_TAG} images for api/detection/ingestion/frontend"
