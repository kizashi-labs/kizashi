#!/usr/bin/env bash
#
# Alertmanager が「いま通知を出せているか」を箱の中から読む。
#
# ## なぜ要るか（台帳 P1-20）
#
# `EDRSlackDeliveryFailing`（2026-12-04 に `EDRReceiverDeliveryFailing` へ改名）は
# **Slack が壊れていると言うために Slack を通る。** いまの出口はメール
# （integration="email"）で、この検査は integration ごとに数えるのでそのまま載る。
# 設計上の逃げ道は外側のデッドマンスイッチ（`EDRWatchdog`）だが、
# `ALERT_WATCHDOG_URL` が未設定ならそれは armed ではない。GitHub の Heartbeat は
# `/health` と CI レーンの齢しか見ないので、**箱は生きていて Slack だけ落ちた**
# ときは緑のままだった。これはその穴を埋める。
#
# 外部サービスのアカウントは要らない。配備（`docker.yml`）と `sg-audit.yml` が
# 使っている AWS OIDC + SSM で箱に入り、**読むのは通知カウンタだけ**で、
# 受け手の設定（webhook の URL など）は読まない。
#
# ## ★累積カウンタの比では、落ちたことが分からない
#
# 最初の版は Alertmanager の `/metrics` を読み、**累積の failed/total** を
# 比べていた。これは**間違い**である。実測の基準線は `slack` が
# 1,154 件成功・0 件失敗。ここから Slack が完全に落ちて 100 件全滅しても
#
#	total=1254  failed=100  →  失敗率 8%  →  緑
#
# となり、既定の 99% に届くには **114,246 回連続で失敗**する必要がある。
# つまり**障害のあいだ毎時緑を返し続ける** —— この変更が足そうとしていた
# 独立した検出をそのまま打ち消していた（Codex の指摘、2026-11-12）。
#
# **だから窓で見る。** Prometheus の `increase()` を使うので、カウンタの
# リセット（Alertmanager の再起動）も正しく扱える。既存の警報ルール
# `EDRReceiverDeliveryFailing` も `increase(...[15m])` で同じ見方をしている。
#
# ## 判定（既定 1 時間の窓。Heartbeat は毎時なので隙間が出ない）
#
#   窓の試行 0 件         この窓では送っていない。注記だけ        → 0
#   失敗率 >= 99%（既定） その経路は届いていない                  → 1
#   0 < 失敗率 < 99%      一部失敗。注記だけ                      → 0
#   Prometheus が読めない 測れない（健全と混ぜない）              → 2
#   系列が 1 つも無い     測れない（読み方が壊れている疑い）      → 2
#
# **「窓に試行が無い」を健全と読まない。** 送っていない経路は、落ちていても
# 数字が動かない。`EDRWatchdog`（常に発火する拍動）はそのために在る ——
# 受け手が設定されていれば窓に必ず試行が出る。
#
# ## つまみ
#
#   ALERTMANAGER_WINDOW         窓（既定 1h）
#   ALERTMANAGER_FAIL_PCT       壊れていると見なす失敗率（既定 99）
#   ALERTMANAGER_ALLOW_BROKEN   既知で壊れている integration（カンマ区切り）
#   PROM_CONTAINER              Prometheus のコンテナ名（既定 edr-prometheus）
#   PROM_QUERY_CMD              問い合わせを差し替える（試験用。判定は同じ）
#
# ## 使い方
#
#   箱の上で:   bash scripts/alertmanager-delivery-check.sh
#   手元から:   SSM_COMMENT='<名前> 通知経路' scripts/verify-ec2.sh \
#                 --script scripts/alertmanager-delivery-check.sh
#   CI:        .github/workflows/heartbeat.yml の notify-path job
#
# 終了コード: 0 健全 / 1 壊れている / 2 測れない
set -uo pipefail

WINDOW="${ALERTMANAGER_WINDOW:-1h}"
PCT="${ALERTMANAGER_FAIL_PCT:-99}"
PROM_CONTAINER="${PROM_CONTAINER:-edr-prometheus}"
# ALERTMANAGER_ALLOW_BROKEN — **既知で壊れている経路。**
#
# これは承認ではなく**基準線**である。恒常的に赤いレーンは読まれなくなり、
# 「箱は生きていて Slack だけ落ちた」を検出するという本来の目的を失う。
#
# ★**窓の中で健全だった項目がここに残っていたら落とす**（その窓に試行が
# あった場合だけ。試行 0 件では「直った」と断定できない）。残すと、その経路が
# 次に壊れたときに素通りする。
ALLOW="${ALERTMANAGER_ALLOW_BROKEN:-}"

# prom_query <promql> → Prometheus の JSON を stdout へ
#
# `edr-prometheus` はホストに口を出していない（実測 2026-11-12: `docker ps` の
# 公開欄が空）。**だから docker 経由で聞く** —— ランブックが Alertmanager に
# 対してやっているのと同じ作法。
prom_query() {
  local q="$1"
  if [[ -n "${PROM_QUERY_CMD:-}" ]]; then
    "$PROM_QUERY_CMD" "$q"
    return $?
  fi
  local enc
  enc="$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' "$q")" || return 3
  docker exec "$PROM_CONTAINER" \
    wget -qO- "http://127.0.0.1:9090/api/v1/query?query=${enc}" 2>/dev/null
}

read_series() {
  local metric="$1" out
  out="$(prom_query "sum by (integration) (increase(${metric}[${WINDOW}]))")" || return 1
  printf '%s' "$out" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin)
except Exception as e:
    sys.stderr.write("JSON として読めません: %s\n" % e)
    raise SystemExit(1)
if d.get("status") != "success":
    sys.stderr.write("status=%s %s\n" % (d.get("status"), d.get("error", "")))
    raise SystemExit(1)
for x in d["data"]["result"]:
    integ = x["metric"].get("integration", "?")
    try:
        v = float(x["value"][1])
    except (TypeError, ValueError):
        continue
    # increase() は外挿するので端数が出る。四捨五入して整数で扱う。
    print("%s %d" % (integ, int(v + 0.5)))
' | tr -d '\r'
  # ★`tr -d` は必須。**Windows の python3 は `\r\n` を出す**ので、CR が残ると
  # `(( total <= 0 ))` が「無効な演算子」で失敗する。bash は `(( ))` の失敗を
  # 偽として扱うので、**判定が黙って「健全」に倒れる**（実測 2026-11-12:
  # 1 系列のときは期待値と一致して隠れていた）。
}

# **数値でない値を健全に倒さない。** 上の罠と同じ形で、読めない値を
# 0 として扱うと「失敗 0 件」に見える。
require_numeric() {
  local what="$1" k v
  while read -r k v; do
    [[ -z "$k" ]] && continue
    if [[ ! "$v" =~ ^-?[0-9]+$ ]]; then
      echo "::error::${what} の ${k} の値を数として読めません（${v@Q}）。"
      echo "  **これは「失敗 0 件」ではありません。** 読み方が壊れています。"
      return 1
    fi
  done
  return 0
}

tot_raw="$(read_series alertmanager_notifications_total)" || {
  echo "::error::Prometheus に通知カウンタを問い合わせられません"
  echo "  （コンテナ ${PROM_CONTAINER}、窓 ${WINDOW}）。"
  echo "  **これは「失敗 0 件」ではありません。** 箱は生きているのに"
  echo "  監視の土台が黙っている状態かもしれません。"
  exit 2
}
fail_raw="$(read_series alertmanager_notifications_failed_total)" || {
  echo "::error::失敗カウンタを問い合わせられません（窓 ${WINDOW}）。"
  exit 2
}

require_numeric "試行" <<< "$tot_raw" || exit 2
require_numeric "失敗" <<< "$fail_raw" || exit 2

if [[ -z "${tot_raw//[[:space:]]/}" ]]; then
  echo "::error::integration の系列が 1 つも返りません（窓 ${WINDOW}）。"
  echo "  **これは「健全」ではありません。** Prometheus が Alertmanager を"
  echo "  集めていないか、読み方が壊れています。"
  exit 2
fi

declare -A TOT=() FAIL=()
while read -r k v; do
  [[ -z "$k" ]] && continue
  TOT["$k"]=$v
done <<< "$tot_raw"
while read -r k v; do
  [[ -z "$k" ]] && continue
  FAIL["$k"]=$v
done <<< "$fail_raw"

allowed() {
  local want="$1" x
  IFS=',' read -r -a _a <<< "$ALLOW"
  for x in ${_a[@]+"${_a[@]}"}; do
    [[ "${x// /}" == "$want" ]] && return 0
  done
  return 1
}

broken=0
partial=0
attempted=0
declare -a allow_broken=() allow_healthy=()

echo "直近 ${WINDOW} の通知（integration ごと。increase() なのでリセットも織り込む）:"
for integ in $(printf '%s\n' "${!TOT[@]}" | sort); do
  total=${TOT[$integ]}
  failed=${FAIL[$integ]:-0}
  if (( total <= 0 )); then
    printf '  %-14s 試行 0（この窓では送っていない）\n' "$integ"
    continue
  fi
  attempted=1
  (( failed > total )) && failed=$total   # 外挿で越えることがある
  rate=$(( failed * 100 / total ))
  printf '  %-14s 試行=%-7s 失敗=%-7s 成功=%-7s 失敗率=%s%%\n' \
    "$integ" "$total" "$failed" "$(( total - failed ))" "$rate"
  if (( failed * 100 >= total * PCT )); then
    if allowed "$integ"; then
      echo "::warning::${integ} は直近 ${WINDOW} の失敗率 ${rate}% ですが、既知として"
      echo "  外しています（ALERTMANAGER_ALLOW_BROKEN）。**承認ではなく基準線です**"
      echo "  —— 直すべき対象として台帳 P1-20 に残っています。"
      allow_broken+=("$integ")
      continue
    fi
    echo "::error::${integ} は直近 ${WINDOW} に ${total} 回試みて ${failed} 回失敗"
    echo "  （失敗率 ${rate}% >= ${PCT}%）。**この経路は届いていません。**"
    echo "  受け手の設定か到達性を確かめてください"
    echo "  （docs/ops/監視ランブック.md、台帳 P1-20）。"
    broken=1
  elif (( failed > 0 )); then
    echo "::warning::${integ} は直近 ${WINDOW} に ${total} 回のうち ${failed} 回失敗（${rate}%）。"
    partial=1
  else
    allowed "$integ" && allow_healthy+=("$integ")
  fi
done

# **一覧に残っていて、窓の中で健全だったものを落とす。**
# 試行 0 件のものは「直った」と断定できないので、ここでは触らない。
for h in ${allow_healthy[@]+"${allow_healthy[@]}"}; do
  echo "::error::ALERTMANAGER_ALLOW_BROKEN の ${h} は、直近 ${WINDOW} に"
  echo "  失敗していません。**一覧から外してください** —— 残すと、この経路が"
  echo "  次に壊れたときに素通りします。"
  broken=1
done

if (( broken )); then
  exit 1
fi

if (( attempted == 0 )); then
  echo "::warning::直近 ${WINDOW} に 1 回も通知を試みていません。"
  echo "  **これは「失敗 0 件」ではありません。** 送っていない経路は、"
  echo "  落ちていても数字が動きません。常に発火する拍動（EDRWatchdog）の"
  echo "  受け手が設定されているかを確かめてください（台帳 P1-20）。"
fi
if (( partial )); then
  echo "一部失敗はありますが、閾値（${PCT}%）未満なので落としません。"
fi
echo "通知経路: 直近 ${WINDOW} に失敗率 ${PCT}% 以上の integration はありません"
if [[ -n "$ALLOW" ]]; then
  echo "（既知として外した経路: ${ALLOW} —— 台帳 P1-20 の未了分）"
fi
exit 0
