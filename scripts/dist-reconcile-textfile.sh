#!/usr/bin/env bash
# dist-reconcile-textfile.sh — 配布ディレクトリの警報（P1-19、sev8）を変更記録と
# auditd に照合し（scripts/dist-alert-reconcile.sh）、結果を node-exporter の
# textfile 形式で書く。
#
# 使い方（root で。監査の記録を読むのと docker exec に要る）:
#   scripts/dist-reconcile-textfile.sh <出力先 .prom>
#   例: scripts/dist-reconcile-textfile.sh /var/lib/edr-drift/edr_dist_reconcile.prom
#
# deploy/drift-check/edr-drift-check.service が ExecStartPre=-+ で毎時起こす。
#
# 出す指標（警報は deploy/prometheus/rules/edr-infra-alerts.yml の edr_drift）:
#   kizashi_drift_dist_reconcile_ok                  1 = 照合が最後まで走った / 0 = 走らなかった
#                                                      （0 のときは下の 3 つを出さない）
#   kizashi_drift_dist_alerts_open                   照合した open の警報の数（直近 30 日）
#   kizashi_drift_dist_alerts_unexplained            うち、変更記録が無い・パスが読めない・
#                                                      監査と食い違う（「✗」）の数
#   kizashi_drift_dist_audit_readable                1 = 監査の記録を読めた / 0 = 読めなかった
#   kizashi_drift_dist_reconcile_last_run_timestamp_seconds  最後に走った時刻（走れても走れなくても）
#
# ★なぜ要るか: 照合の道具は人が SSM で流したときにしか走らなかった。2026-10-16〜11-17
# に auditd が止まっていたことも、人が照合して初めて分かった。**警報は鳴っても、
# それが説明のつく置き換えかどうかは、誰かが手で突き合わせるまで分からない。**
# 「✗」が出たら鳴るようにして、突き合わせを毎時の検査に入れる。
#
# ★この道具も閉じない。「✗」の警報を閉じるのは人で（docs/debt/P1.md P1-19）、
# 閉じれば open から外れて数字が下がる。記録を後から足しても「✗」は消えうるので、
# 数字が下がったことは「説明がついた」証拠ではない（照合の道具の冒頭の注記）。
set -u

out="${1:-}"
if [ -z "$out" ]; then
  echo "使い方: $0 <出力先 .prom>" >&2
  exit 2
fi
here="$(cd "$(dirname "$0")" && pwd)"
tool="${DIST_RECONCILE_TOOL:-$here/dist-alert-reconcile.sh}"

output=$(bash "$tool" 2>&1)
rc=$?
printf '%s\n' "$output" | sed 's/^/[dist] /'

# 集計行は人向けの行と別に、欄の名前で読む。照合が途中で落ちると出ない。
sumline=$(printf '%s\n' "$output" | grep -E '^集計	' | tail -1)
field() { printf '%s\n' "$sumline" | tr '\t' '\n' | awk -F= -v k="$1" '$1 == k {print $2; exit}'; }
alerts=$(field alerts)
no_record=$(field no_record)
audit_bad=$(field audit_bad)
unexplained=$(field unexplained)
audit_read=$(field audit_read)

ok=1
for v in "$alerts" "$no_record" "$audit_bad" "$unexplained" "$audit_read"; do
  [[ "$v" =~ ^[0-9]+$ ]] || ok=0
done
# 0 = 説明のつかないもの無し、3 = あり。それ以外（2 = 引数、1 = psql などが落ちた）は
# 集計行があっても信じない。
if [ "$rc" -ne 0 ] && [ "$rc" -ne 3 ]; then
  ok=0
fi
if [ "$ok" = 0 ]; then
  echo "[dist] 照合が走りませんでした（rc=$rc・集計行: ${sumline:-なし}）" >&2
fi

m=""
add() { m+="$1"$'\n'; }
add "# HELP kizashi_drift_dist_reconcile_ok 1 if the distribution-alert reconciliation ran to completion."
add "# TYPE kizashi_drift_dist_reconcile_ok gauge"
add "kizashi_drift_dist_reconcile_ok $ok"
if [ "$ok" = 1 ]; then
  add "# HELP kizashi_drift_dist_alerts_open Open distribution-directory alerts reconciled (last 30 days)."
  add "# TYPE kizashi_drift_dist_alerts_open gauge"
  add "kizashi_drift_dist_alerts_open $alerts"
  add "# HELP kizashi_drift_dist_alerts_unexplained Open distribution-directory alerts with no change record, no path, or an audit mismatch."
  add "# TYPE kizashi_drift_dist_alerts_unexplained gauge"
  # 警報ごとに 1 件で数えた値を使う。no_record + audit_bad は同じ警報を 2 度数える
  # （記録も監査の書き込みも無い警報。PR #1978 の指摘）
  add "kizashi_drift_dist_alerts_unexplained $unexplained"
  add "# HELP kizashi_drift_dist_audit_readable 1 if the auditd log could be read for the reconciliation."
  add "# TYPE kizashi_drift_dist_audit_readable gauge"
  add "kizashi_drift_dist_audit_readable $audit_read"
fi
add "# HELP kizashi_drift_dist_reconcile_last_run_timestamp_seconds Unix time the reconciliation last ran (completed or not; see reconcile_ok)."
add "# TYPE kizashi_drift_dist_reconcile_last_run_timestamp_seconds gauge"
add "kizashi_drift_dist_reconcile_last_run_timestamp_seconds $(date +%s)"

dir=$(dirname "$out")
tmp=$(mktemp "$dir/.edr_dist_reconcile.XXXXXX") || { echo "一時ファイルを作れません: $dir" >&2; exit 1; }
printf '%s' "$m" >"$tmp"
chmod 0644 "$tmp"
mv -f "$tmp" "$out"
[ "$ok" = 1 ] || exit 1
