#!/usr/bin/env bash
#
# `alertmanager-delivery-check.sh` の判定が生きていることを、合成した
# Prometheus の応答で確かめる。
#
# **本体は箱の中でしか動かせない**（`docker exec edr-prometheus`）。だから
# CI で回せるのはここだけで、ここが骨抜きになると「毎時走っているのに何も
# 見ていない」状態になる。`PROM_QUERY_CMD` で問い合わせだけ差し替え、
# **判定は同じコードを通す。**
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CHECK="$HERE/alertmanager-delivery-check.sh"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 問い合わせの差し替え。promql に failed が入っていれば失敗側を返す。
cat > "$TMP/q.sh" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  *notifications_failed_total*) cat "$FAKE_FAIL" ;;
  *)                            cat "$FAKE_TOTAL" ;;
esac
STUB
chmod +x "$TMP/q.sh"

# series <ファイル> <integration:値> ...
series() {
  local out="$1"; shift
  {
    printf '{"status":"success","data":{"resultType":"vector","result":['
    local first=1 pair integ val
    for pair in "$@"; do
      integ="${pair%%:*}"; val="${pair##*:}"
      (( first )) || printf ','
      first=0
      printf '{"metric":{"integration":"%s"},"value":[1762900000,"%s"]}' "$integ" "$val"
    done
    printf ']}}'
  } > "$out"
}

fail=0
# run <名前> <期待 rc> <ALLOW> <total の組...> -- <failed の組...>
run() {
  local name="$1" want="$2" allow="$3"; shift 3
  local -a tot=() fl=()
  local seen_sep=0 a
  for a in "$@"; do
    if [[ "$a" == '--' ]]; then seen_sep=1; continue; fi
    if (( seen_sep )); then fl+=("$a"); else tot+=("$a"); fi
  done
  series "$TMP/t.json" ${tot[@]+"${tot[@]}"}
  series "$TMP/f.json" ${fl[@]+"${fl[@]}"}
  local out got
  out="$(ALERTMANAGER_ALLOW_BROKEN="$allow" PROM_QUERY_CMD="$TMP/q.sh" \
         FAKE_TOTAL="$TMP/t.json" FAKE_FAIL="$TMP/f.json" \
         bash "$CHECK" 2>&1)"
  got=$?
  if [[ "$got" != "$want" ]]; then
    echo "NG  $name: rc=$got（期待 $want）"
    printf '%s\n' "$out" | sed 's/^/      /'
    fail=1
  else
    echo "ok  $name (rc=$got)"
  fi
}

# ★**Codex が示した筋書き（2026-11-12）。** 累積比では、基準線の
#   「slack 1,154 件成功」のあとに 100 件全滅しても 100/1254 = 8% で緑だった。
#   窓で見れば 100/100 = 100% で赤になること。**この 1 行がこの変更の要。**
run slack_outage_after_success 1 '' 'slack:100' -- 'slack:100'

# 窓の中で健全。
run healthy          0 '' 'slack:50'              -- 'slack:0'
# 一部失敗（閾値未満）は落とさない。
run partial_ok       0 '' 'slack:100'             -- 'slack:5'
# 窓に試行が無い経路は、落とさないが注記する。
run quiet_window     0 '' 'slack:50' 'email:0'    -- 'slack:0' 'email:0'
# **どの経路も窓で試行 0** —— 緑だが注記する（送っていないことは健全ではない）。
run all_quiet        0 '' 'slack:0'               -- 'slack:0'
# 複数経路のうち 1 つだけ全滅していれば赤。
run one_of_many      1 '' 'slack:60' 'webhook:40' -- 'slack:0' 'webhook:40'
# 既知として外した分は落とさない。
run allow_known      0 'webhook' 'slack:60' 'webhook:40' -- 'slack:0' 'webhook:40'
# **一覧に残っていて、窓の中で健全だったものは落とす。**
run allow_stale      1 'webhook' 'slack:60' 'webhook:40' -- 'slack:0' 'webhook:0'
# 試行 0 件の経路は「直った」と断定しない（一覧に残っていても落とさない）。
run allow_quiet      0 'webhook' 'slack:60' 'webhook:0'  -- 'slack:0' 'webhook:0'
# 外挿で failed > total になっても率は 100% で止まる（増加分は外挿される）。
run extrapolated     1 '' 'webhook:10'            -- 'webhook:12'

# 系列が 1 つも無い → 測れない(2)。健全(0) と混ぜない。
series "$TMP/t.json"
series "$TMP/f.json"
PROM_QUERY_CMD="$TMP/q.sh" FAKE_TOTAL="$TMP/t.json" FAKE_FAIL="$TMP/f.json" \
  bash "$CHECK" >/dev/null 2>&1
got=$?
if [[ "$got" != 2 ]]; then echo "NG  no_series: rc=$got（期待 2）"; fail=1
else echo "ok  no_series (rc=2)"; fi

# 問い合わせ自体が失敗 → 測れない(2)。
printf '#!/usr/bin/env bash\nexit 7\n' > "$TMP/bad.sh"; chmod +x "$TMP/bad.sh"
PROM_QUERY_CMD="$TMP/bad.sh" bash "$CHECK" >/dev/null 2>&1
got=$?
if [[ "$got" != 2 ]]; then echo "NG  query_fails: rc=$got（期待 2）"; fail=1
else echo "ok  query_fails (rc=2)"; fi

# JSON が壊れていても「健全」にしない。
printf '#!/usr/bin/env bash\necho "not json"\n' > "$TMP/junk.sh"; chmod +x "$TMP/junk.sh"
PROM_QUERY_CMD="$TMP/junk.sh" bash "$CHECK" >/dev/null 2>&1
got=$?
if [[ "$got" != 2 ]]; then echo "NG  junk_json: rc=$got（期待 2）"; fail=1
else echo "ok  junk_json (rc=2)"; fi

if (( fail )); then
  echo "判定が壊れています"
  exit 1
fi
echo "すべての判定が生きています"
