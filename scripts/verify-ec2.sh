#!/usr/bin/env bash
# 検証 EC2 で 1 行のコマンドを SSM で実行する。SSH の代わり。
#
#   SSM_COMMENT="<セッション名> <目的>" scripts/verify-ec2.sh '<コマンド>'
#   SSM_COMMENT="<セッション名> <目的>" scripts/verify-ec2.sh --script <手元のスクリプト> [引数...]
#
# 例:
#   SSM_COMMENT="claude-abc 印を見る" scripts/verify-ec2.sh --script scripts/verify-marker.sh show
#   SSM_COMMENT="claude-abc docker を見る" scripts/verify-ec2.sh 'docker ps'
#
# --script は手元のファイルを送って、引数を付けて実行する（ssh host 'bash -s' -- args < file と同じ）。
# サーバの作業ツリーは古いブランチのことがあるので、サーバ側のスクリプトは使わない。
#
# ## なぜ SSH ではないか
#
# 22 番は運用者 PC の公開 IP だけを許している。その IP は接続ごとに変わるので
# （2026-10-05 だけで 198.51.100.44 → 198.51.100.45）、許可は黙って切れ、
# 付け替えのたびに複数のセッションが同じ SG を触って互いの許可を外す事故が
# 起きた。SSM は IP に関係なく届き、CI のデプロイ（#1297）も既にこれを使う。
#
# ## 動き
#
# - 中身は deploy/scripts/ssm-run.sh。**ubuntu ユーザーで**、ホームを
#   /home/ubuntu にして実行する（SSH と同じ。`~/edr-platform` がそのまま通る）
# - 端末側の終了コードで終わる。標準出力・標準エラーはそのまま出る
# - **SSM_COMMENT は必須。** CloudTrail の送信元 IP と IAM ユーザーは全セッション
#   共通で、誰が送ったかを区別できるのはこの欄だけ
# - 送ったコマンドは SSM の履歴に残る。秘密を書かないこと
# - 宛先は VERIFY_EC2_INSTANCE_ID（既定は検証 EC2 の i-0123456789abcdef0）、
#   待ち時間は VERIFY_EC2_TIMEOUT 秒（既定 300）
set -euo pipefail

if [[ $# -lt 1 || ( "$1" == "--script" && $# -lt 2 ) ]]; then
  echo "usage: SSM_COMMENT=\"<セッション名> <目的>\" $0 '<コマンド>'" >&2
  echo "       SSM_COMMENT=\"<セッション名> <目的>\" $0 --script <ファイル> [引数...]" >&2
  exit 2
fi
if [[ -z "${SSM_COMMENT:-}" ]]; then
  echo "SSM_COMMENT に「セッション名と目的」を入れてください（送り手を区別できるのはこの欄だけです）" >&2
  exit 2
fi

iid="${VERIFY_EC2_INSTANCE_ID:-i-0123456789abcdef0}"
here="$(cd "$(dirname "$0")" && pwd)"
# 写しは自分のホームの専用ディレクトリ（0700）に置く。素の mktemp（Windows の
# Temp）では、ssm-run.sh が読む前に消えることがあった（ssm-run.sh の注記）。
mkdir -p "${HOME:-/tmp}/.cache" 2>/dev/null || true
tmpdir="$(mktemp -d "${HOME:-/tmp}/.cache/edr-verify-XXXXXX" 2>/dev/null || mktemp -d)"
chmod 700 "$tmpdir"
tmp="$tmpdir/script.sh"
trap 'rm -rf "$tmpdir"' EXIT
if [[ "$1" == "--script" ]]; then
  src="$2"; shift 2
  [[ -f "$src" ]] || { echo "スクリプトがありません: $src" >&2; exit 2; }
  # 引数は printf %q で 1 つずつ引用し、スクリプト本体の前で set -- する。
  #
  # ★**%q は UTF-8 のロケールで動かす。** ロケールが空（LANG= / LC_ALL 無し）の
  # シェルだと、bash の %q は日本語の一部のバイトだけを  のように書き換え、
  # 残りを生のまま出すので、**本文が UTF-8 として壊れる**（ssm-run.sh が
  # 「スクリプトが UTF-8 ではありません」で断る）。実測 (2026-11-10): 日本語の
  # 名乗りを付けた `verify-marker.sh claim` がこれで失敗し、印が取れなかった。
  export LC_ALL=C.UTF-8
  {
    printf 'set --'
    for a in "$@"; do printf ' %q' "$a"; done
    printf '\n'
    cat "$src"
  } > "$tmp"
else
  printf '%s\n' "$*" > "$tmp"
fi

rc=0
SSM_COMMENT="$SSM_COMMENT" bash "$here/../deploy/scripts/ssm-run.sh" "$iid" "$tmp" "${VERIFY_EC2_TIMEOUT:-300}" || rc=$?
exit "$rc"
