#!/usr/bin/env bash
# attack-live-measure.yml の live-measure ジョブが、検証ホストの上で ubuntu として
# 実行する本体。送り方は deploy/scripts/ssm-run.sh（SSM Run Command）。
#
# 以前は scp でファイルを送り、scp で結果を回収していた。SSM はファイルを運べないので、
# 行きも帰りも S3 の presigned URL を使う（非公開バケット、1 日で消える）。
#
# 呼び出し側が先頭に export して渡す値:
#   REMOTE_DIR              作業ディレクトリの名前（run_id 付き）。`/` で始まらなければ
#                           ~/.cache/edr-live-measure/ の下に作る。作業ツリーには触れない
#   URL_CI_LIVE_MEASURE     deploy/validation/ci-live-measure.sh の取得用 URL
#   URL_ATOMIC_RUNNER       deploy/validation/atomic-runner.sh の取得用 URL
#   URL_RUN_ATOMICS         agent/scripts/run-atomics.sh の取得用 URL
#   URL_ATTACK_SCORER       CI が建てた attack-scorer（linux/amd64）の取得用 URL
#   PUT_SCORECARD / PUT_RUNLOG / PUT_ALERTS   結果を置く書き込み用 URL
#   PROFILE / WINDOW / AGENT_HOSTNAME_IN      計測の指定（空の AGENT_HOSTNAME_IN はこの箱の hostname）
#   URL_RUNLOG_IN           （任意）別の端末で TTP を流した runlog の取得用 URL。あれば
#                           この箱では TTP を実行せず、採点だけする（URL_ATOMIC_RUNNER /
#                           URL_RUN_ATOMICS は要らない）
#   PREFLIGHT_ONLY          （任意）1 なら ci-live-measure.sh の事前確認だけをして終わる。
#                           別の端末で TTP を流す前に呼ぶ（TTP 用のファイルは取得しない）
set -euo pipefail
: "${REMOTE_DIR:?}" "${PROFILE:?}" "${WINDOW:?}"

# 作業ディレクトリは /tmp に置かない。以前は /tmp/edr-live-measure-<id> に attack-scorer
# を落として chmod +x し、そこから動かしていたので、検証サーバ自身の agent が毎回
# 「/tmp または /dev/shm からの実行ファイル起動」（sev 8）・「curl/wget による /tmp への
# ファイルダウンロード」・「Suspicious chmod of Executable in /tmp」を出し、
# [KILLCHAIN] の材料にもなっていた（2026-11-03 の 2 回の Windows 計測）。/tmp から
# 実行ファイルを動かすのは攻撃の典型で、計測の仕組みがわざわざその形を取る理由は無い。
case "${REMOTE_DIR}" in
  /*) ;;
  */*|.*|'') echo "REMOTE_DIR は名前（/ を含まない）か絶対パスで渡してください: ${REMOTE_DIR}" >&2; exit 2 ;;
  *) REMOTE_DIR="${HOME}/.cache/edr-live-measure/${REMOTE_DIR}" ;;
esac
mkdir -p "${REMOTE_DIR}"

# 計測が途中で落ちても、そこまでの runlog は回収する（何が実行されたかの証跡）。
# 最後に作業ディレクトリを消す（以前の「Clean up remote workspace」）。
finish() {
  rc=$?
  put() { [[ -f "${REMOTE_DIR}/$1" ]] && curl -fsS --max-time 120 -X PUT --upload-file "${REMOTE_DIR}/$1" "$2" >/dev/null \
            && echo "uploaded $1" || echo "$1 なし（または回収失敗）"; }
  put scorecard.csv "${PUT_SCORECARD}"
  put runlog.csv "${PUT_RUNLOG}"
  put alerts-fixture.json "${PUT_ALERTS}"
  rm -rf "${REMOTE_DIR}"
  exit "$rc"
}
trap finish EXIT

fetch() { curl -fsS --max-time 300 -o "${REMOTE_DIR}/$1" "$2"; }
fetch ci-live-measure.sh "${URL_CI_LIVE_MEASURE}"
if [[ "${PREFLIGHT_ONLY:-0}" == "1" ]]; then
  :  # 事前確認だけ。TTP のランナーも runlog も要らない
elif [[ -n "${URL_RUNLOG_IN:-}" ]]; then
  fetch runlog-in.csv "${URL_RUNLOG_IN}"
  export RUNLOG_IN="${REMOTE_DIR}/runlog-in.csv"
else
  fetch atomic-runner.sh   "${URL_ATOMIC_RUNNER}"
  fetch run-atomics.sh     "${URL_RUN_ATOMICS}"
fi
fetch attack-scorer      "${URL_ATTACK_SCORER}"
chmod +x "${REMOTE_DIR}/ci-live-measure.sh" "${REMOTE_DIR}/attack-scorer"

AGENT_HOSTNAME="${AGENT_HOSTNAME_IN:-}"
[[ -n "${AGENT_HOSTNAME}" ]] || AGENT_HOSTNAME="$(hostname)"
echo "計測対象: ${AGENT_HOSTNAME} / profile=${PROFILE} / window=${WINDOW}s"

# 設定は変えないが、攻撃手順を実行してアラート（と自動隔離の可能性）を起こすので、
# 「この時間帯のアラートは計測」と後から分かるよう変更記録に 1 行残す。書けなくても続ける。
if [[ "${PREFLIGHT_ONLY:-0}" == "1" ]]; then
  :  # 事前確認は何も起こさないので変更記録には書かない
elif command -v edr-change >/dev/null 2>&1; then
  EDR_CHANGE_VIA=ssm:ci edr-change add --by "${CHANGE_BY:-ci:attack-live-measure.yml (名乗りなし)}" \
    --target "measure:${AGENT_HOSTNAME}" \
    --change "攻撃手順の実機計測を開始 profile=${PROFILE} window=${WINDOW}s（最長 25 分）" \
    --why "attack-live-measure.yml" >/dev/null || true
else
  echo "::warning::検証 EC2 に edr-change が無いので、この計測は変更記録に残りません"
fi

cd "${REMOTE_DIR}"
AGENT_HOSTNAME="${AGENT_HOSTNAME}" PROFILE="${PROFILE}" WINDOW="${WINDOW}" ./ci-live-measure.sh
