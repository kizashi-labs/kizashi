#!/usr/bin/env bash
# 登録済みなら登録を省いてそのまま待ち受ける。未登録なら RUNNER_TOKEN で登録する。
# 登録済みでも RUNNER_TOKEN が渡されたら、登録し直す（下の「古い登録情報」）。
#
# RUNNER_TOKEN は登録トークン（1 時間で失効、登録にしか使えない）。
# **echo しない・set -x しない。** 登録が済んだら環境から消す。
set -euo pipefail
cd /home/runner/actions-runner

: "${REPO_URL:?REPO_URL を設定してください}"
: "${RUNNER_LABELS:=edr-selfhosted}"
: "${RUNNER_NAME:=edr-ci-$(hostname)}"

# 登録情報は state ボリュームに置く。コンテナを作り直しても登録し直さずに済む。
STATE=/home/runner/state
FILES=".runner .credentials .credentials_rsaparams"

link_state() {
  for f in $FILES; do
    [ -e "$STATE/$f" ] && ln -sf "$STATE/$f" "$f"
  done
  return 0
}

# config.sh が失敗したら 1 を返す。if の条件の中では set -e が効かないので、
# `|| return 1` が無いと失敗のあとも mv に進んでしまう。
register() {
  ./config.sh --unattended --replace --disableupdate \
    --url "$REPO_URL" --token "$RUNNER_TOKEN" \
    --name "$RUNNER_NAME" --labels "$RUNNER_LABELS" --work _work || return 1
  for f in $FILES; do
    mv "$f" "$STATE/$f" && ln -sf "$STATE/$f" "$f" || return 1
  done
}

link_state

if [ ! -e .runner ]; then
  if [ -z "${RUNNER_TOKEN:-}" ]; then
    echo "未登録です。RUNNER_TOKEN（登録トークン）を渡して起動してください。" >&2
    exit 1
  fi
  register || { echo "登録に失敗しました（トークンの失効・REPO_URL を確かめてください）。" >&2; exit 1; }

# ── 古い登録情報 ──────────────────────────────────────────────
# GitHub は 14 日以上オフラインのセルフホストランナーの登録を自動で消す。
# state に .runner が残っていると、ここまでの作りでは登録を飛ばし、**消えた ID で
# 繋ぎに行って失敗していた**（README の手順どおりトークンを渡しても使われない）。
# 実測 2026-11-22: runner-ebpf の state は agentId 25 を指していたが、GitHub の
# 一覧は 22/23/24 だけだった。profile で常駐させない設計なので 2 週間ごとに必ず起きる。
#
# トークンが渡された＝登録し直す意図として扱う。ただし**失敗したら元の登録情報に
# 戻して起動を続ける**。Env に失効済みのトークンが残ったままコンテナが再起動する
# （PC の再起動・restart: unless-stopped）たびに登録し直しに失敗して止まると、
# 有効な登録を持つランナーまで起動しなくなるため。
elif [ -n "${RUNNER_TOKEN:-}" ]; then
  prev="$STATE/prev"
  rm -rf "$prev" && mkdir -p "$prev"
  for f in $FILES; do
    [ -e "$STATE/$f" ] && mv "$STATE/$f" "$prev/$f"
    rm -f "$f"
  done
  if register; then
    echo "登録済みの情報がありましたが、RUNNER_TOKEN が渡されたので登録し直しました。"
    rm -rf "$prev"
  else
    echo "登録し直しに失敗しました。元の登録情報で起動を続けます（トークンが失効しているなら、RUNNER_TOKEN を外して作り直してください）。" >&2
    for f in $FILES; do
      rm -f "$f" "$STATE/$f"
      [ -e "$prev/$f" ] && mv "$prev/$f" "$STATE/$f"
    done
    rm -rf "$prev"
    link_state
  fi
fi
unset RUNNER_TOKEN

exec ./run.sh
