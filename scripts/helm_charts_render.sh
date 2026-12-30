#!/usr/bin/env bash
# deploy/helm/ の chart が実際に描画できることを確かめます。
#
# なぜ要るか（2026-10-14 実測）:
#   `deploy/helm/kizashi` は terraform の aws/gcp が指し、運用文書が顧客に
#   案内している唯一の chart ですが、**2026-03-20 に作られてから一度も
#   `helm template` が通っていませんでした。** `kizashi.dbSecretKey` が
#   `{{- else }}` の後ろの改行を出力に残し、`key:` の値が次の行へ落ちて
#   YAML として壊れていました（既定の構成で起きる＝誰が入れても失敗する）。
#   lint も CI も無く、気づく経路が存在しませんでした。
#
#   同時に、使われていない chart が 2 本ありました（`deploy/helm/edr-platform`
#   と直下の `helm/edr-platform`）。後者は依存に redis を挙げていて、
#   この製品の構成ですらありませんでした。
#
# **helm が無いときは skip せず落とします。** 「道具が無いので緑」は、
# 壊れていることを隠すのと同じです。
set -uo pipefail

# Git Bash は docker に渡す `/w` を `W:/` に書き換えてしまう。
# Linux では無害な指定なので、無条件で止める。
export MSYS_NO_PATHCONV=1

cd "$(dirname "$0")/.."

HELM_IMAGE="${HELM_IMAGE:-alpine/helm:3.16.2}"

run_helm() {
  if command -v helm >/dev/null 2>&1; then
    helm "$@"
  elif command -v docker >/dev/null 2>&1; then
    docker run --rm -v "$PWD":/w -w /w "$HELM_IMAGE" "$@"
  else
    echo "helm も docker も無いので、chart を描画できません。" >&2
    echo "どちらかを入れてください（この検査は skip しません）。" >&2
    exit 2
  fi
}

shopt -s nullglob
charts=(deploy/helm/*/)
if [ ${#charts[@]} -eq 0 ]; then
  echo "deploy/helm/ に chart が 1 つもありません。走査が壊れていませんか" >&2
  exit 2
fi

rc=0
for c in "${charts[@]}"; do
  c="${c%/}"
  [ -f "$c/Chart.yaml" ] || continue

  # 利用者が必ず渡す値。kizashi は端末が繋ぐ名前（ingestion.tls.hosts）が無いと
  # fail で止める（空のまま入れると ingestion が起動時に TLS の設定を断るため。P5-54）。
  base=""
  [ "$(basename "$c")" = kizashi ] && base="--set ingestion.tls.hosts=ingest.example.com"

  # 既定のままの描画は断ること（上の fail が効いていること）も確かめる。
  if [ -n "$base" ] && run_helm template t "$c" >/dev/null 2>&1; then
    echo "✗ $c: ingestion.tls.hosts が空なのに描画できました（fail が外れています）" >&2
    rc=1
  fi

  # shellcheck disable=SC2086
  if ! out=$(run_helm lint "$c" $base 2>&1); then
    echo "✗ $c: helm lint が落ちました" >&2
    echo "$out" | tail -20 >&2
    rc=1
    continue
  fi

  # 既定の値と、秘密を外から渡す形の両方で描画する。
  # 既定だけ見ていると、existingSecret 側の分岐が壊れていても気づけない。
  # api を 2 台以上にする形は CA の Secret が要る（無いと fail で止める。api-deployment.yaml）。
  for args in "" "--set global.postgresql.existingSecret=s --set global.jwt.existingSecret=j" "--set ingress.enabled=true" "--set api.replicaCount=2 --set api.ca.existingSecret=ca --set api.autoscaling.enabled=true"; do
    # shellcheck disable=SC2086
    if ! out=$(run_helm template t "$c" $base $args 2>&1); then
      echo "✗ $c: helm template が落ちました（${args:-既定値}）" >&2
      echo "$out" | tail -20 >&2
      rc=1
    fi
  done

  [ $rc -eq 0 ] && echo "✓ $c"
done

if [ $rc -eq 0 ]; then
  echo "chart ${#charts[@]} 本すべて lint と描画を通りました"
fi
exit $rc
