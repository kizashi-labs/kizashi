#!/usr/bin/env bash
# prometheus-reload.sh — Prometheus が「ホストに在る設定」を読み込んでいない状態を
# 直す。設定ファイルが読込より新しければ /-/reload を打ち、据わったことを確かめて
# 記録を 1 行書く。結果は node-exporter の textfile に出す。
#
# 使い方:
#   scripts/prometheus-reload.sh                   # check（測るだけ。打たない）
#   scripts/prometheus-reload.sh apply <名乗り>     # 要るときだけ読み直させる
#   SSM_COMMENT="<名前> 読み直し" scripts/verify-ec2.sh --script scripts/prometheus-reload.sh apply 手動
#
# 終了コード: 0 = 揃っている／読み直した / 1 = 直せない（下記）/ 2 = 使い方の誤り
#             3 = 実機確認の印があって見送った
#
# 環境変数: EDR_REPO（既定: このスクリプトの親が作業ツリーならそこ、違えば ~/edr-platform）
#           PROM_CONTAINER（既定: edr-prometheus）
#           EDR_PROM_RELOAD_OUT（指標の出力先。空なら書かない）
#
# ─── なぜ要るか（2026-12-09 に測った） ──────────────────────────────
# `scripts/config-drift.sh` は 2026-11-12 からこのずれを**報告している**。報告だけで
# 何も直さないので、**読み直させる人が居なかった**。12-03〜12-09 の 7 日間で、
# `[config]` の NG を数えると:
#
#	74 件  設定ファイルが、Prometheus が最後に読み込んだ後に変わっています  ← 圧倒的多数
#	 7 件  作業ツリーが main から 23 コミット遅れ…
#	 5 件  同様（遅れの数が違うだけ）
#
# PR が警報ルールを変えるたびにこの NG が立ち、誰かが思い出すまで消えない。
# **イメージの片付けと同じ形**（道具はあったが起こす人が居なかった）なので、
# 同じようにタイマーで起こす。
#
# ★**実害の実例。** #2347 で足した警報 `EDRImagePruneUntracked` は 12-09 01:06Z に
# main へ入り、ファイルは正しく置かれ promtool も通っていたが、**Prometheus は
# 12-05 02:06:58Z に読んだ一式を持ったまま**だった。15:51Z に手で読み直させるまで
# 14 時間、その警報は**存在しなかった**（`/api/v1/rules` に出てこない）。
#
# ★**「ずれの警報が鳴っていたのに気づかなかった」が本当の形である。**
# `EDRDeployedStateDrift`（`kizashi_drift_ok == 0`, for 6h）は 12-03 00:00Z から
# firing し続けていた。メール通知も出ていた（累計 261 件・失敗 0）。つまり
# **仕組みは動いていて、常時鳴っていたので情報を運んでいなかった**。さらに:
#
#	12-08 12:51Z  別の設定変更が未読込 → NG。drift_ok{config}=0 / problems=1
#	12-09 01:06Z  #2347 が入る
#	12-09 01:07Z  NG の文面の時刻だけ差し替わる。**ok も problems も警報も動かない**
#
# `kizashi_drift_ok == 0` のラベルは `check` だけなので、**同じ check の中で別の
# 問題に入れ替わっても区別できない**。だから「新しく壊れた」は測れなかった。
# この道具が 74 件の出どころを消せば、あの警報は常時点灯から外れる。
#
# ─── 打たない場合（reload では直らない・直してはいけない） ─────────────
# 1. **中身がホストと違う**（ファイル単体の bind mount が古い inode を掴んでいる）。
#    `/-/reload` は**同じ古い中身を読み直すだけ**で直らない。コンテナの再起動が要る
#    （実測 2026-11-12。`config-drift.sh` の冒頭の注記と同じ）。
#    → `kizashi_prom_reload_restart_required 1` を出して、打たずに終わる
# 2. **直近の読み込みが失敗している**。設定が壊れているので、もう一度打っても同じ
#    ところで落ちる。人がログを読む必要がある
#    → `kizashi_prom_reload_failed 1` を出して、打たずに終わる
# 3. **実機確認の印がある**。別のセッションが測っている最中に警報の一式を入れ替える
#    と、その測定の意味が変わる。`ec2-image-prune.sh` と同じく見送る
#    → `kizashi_prom_reload_skipped 1`、終了コード 3
#    ★**見送るのは打つ操作だけで、測るのは先に済ませる。** 印の確認を先に置くと、
#    見送った走行が `needed=0` を書いてしまい、印の置き忘れのあいだ
#    `EDRPrometheusConfigStale` が永久に鳴らない（Codex の指摘、2026-12-10）
#
# ★**この道具は印を取らない（見るだけ）。** CLAUDE.md「変更するなら claim で止める」
# は**セッションの作業**の作法で、1 時間ごとのタイマーが印を取ると、その間ずっと人が
# 取れなくなる。`ec2-image-prune.sh` が同じ理由で「印が在れば見送る」にしている。
# 見送りは `skipped` で出るので、黙って飛ばしたのとは区別できる。
set -u

MODE=check
BY="prometheus-reload"
case "${1:-}" in
  "") ;;
  check) MODE=check ;;
  apply) MODE=apply; BY="${2:?apply には名乗りが要ります（記録に残します）}" ;;
  -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
  *) echo "不明な引数: $1（--help を参照）" >&2; exit 2 ;;
esac

here="$(cd "$(dirname "$0")/.." 2>/dev/null && pwd)"
if [ -n "${EDR_REPO:-}" ]; then
  REPO="$EDR_REPO"
elif [ -f "$here/docker-compose.yml" ]; then
  REPO="$here"
else
  REPO="$HOME/edr-platform"
fi
PROM="${PROM_CONTAINER:-edr-prometheus}"
OUT="${EDR_PROM_RELOAD_OUT:-}"

needed=0 done_=0 restart_required=0 failed=0 skipped=0 unreadable=0 reload_ts=0

write_metrics() {
  [ -n "$OUT" ] || return 0
  local tmp="$OUT.tmp.$$"
  # ★**数でない値を書かないこと。** `read_state` の awk は系列が無ければ**何も
  # 出さない**ので、`reload_ts` が空文字列になりうる。空のまま書くと
  # `kizashi_prom_reload_config_timestamp_seconds ` という**値の無い行**になり、
  # node-exporter は**ファイルを丸ごと捨てる** —— 同じ走行で書いた
  # `unreadable=1` も `failed=1` も走行時刻も届かず、「読めなかった」が
  # 「走っていない」と区別できなくなる（Codex の指摘、2026-12-10。偽 docker で
  # 再現した: `/metrics` から読込の系列を抜くと、この行だけ値が消えた）。
  case "${reload_ts:-}" in ''|*[!0-9]*) reload_ts=0 ;; esac
  {
    echo "# HELP kizashi_prom_reload_needed 1 if a config/rule file is newer than Prometheus' last successful load."
    echo "# TYPE kizashi_prom_reload_needed gauge"
    echo "kizashi_prom_reload_needed $needed"
    echo "# HELP kizashi_prom_reload_done 1 if this run actually made Prometheus reload."
    echo "# TYPE kizashi_prom_reload_done gauge"
    echo "kizashi_prom_reload_done $done_"
    echo "# HELP kizashi_prom_reload_restart_required 1 if the container's files differ from the host, which a reload cannot fix."
    echo "# TYPE kizashi_prom_reload_restart_required gauge"
    echo "kizashi_prom_reload_restart_required $restart_required"
    echo "# HELP kizashi_prom_reload_failed 1 if Prometheus' last load failed, or the reload did not take."
    echo "# TYPE kizashi_prom_reload_failed gauge"
    echo "kizashi_prom_reload_failed $failed"
    echo "# HELP kizashi_prom_reload_skipped 1 if this run stood down because a verification marker was held."
    echo "# TYPE kizashi_prom_reload_skipped gauge"
    echo "kizashi_prom_reload_skipped $skipped"
    echo "# HELP kizashi_prom_reload_unreadable 1 if the container, its files or its metrics could not be read."
    echo "# TYPE kizashi_prom_reload_unreadable gauge"
    echo "kizashi_prom_reload_unreadable $unreadable"
    echo "# HELP kizashi_prom_reload_config_timestamp_seconds Unix time of Prometheus' last successful config load."
    echo "# TYPE kizashi_prom_reload_config_timestamp_seconds gauge"
    echo "kizashi_prom_reload_config_timestamp_seconds $reload_ts"
    echo "# HELP kizashi_prom_reload_last_run_timestamp_seconds Unix time this tool last ran (including a skipped run)."
    echo "# TYPE kizashi_prom_reload_last_run_timestamp_seconds gauge"
    echo "kizashi_prom_reload_last_run_timestamp_seconds $(date +%s)"
  } >"$tmp" 2>/dev/null || { rm -f "$tmp"; return 0; }
  chmod 0644 "$tmp" 2>/dev/null
  mv -f "$tmp" "$OUT" 2>/dev/null || rm -f "$tmp"
}

cd "$REPO" 2>/dev/null || { echo "作業ツリーに入れません: $REPO" >&2; unreadable=1; write_metrics; exit 1; }

if ! docker inspect "$PROM" >/dev/null 2>&1; then
  echo "NG  $PROM を読めません（動いていない？ PROM_CONTAINER で名前を変えられます）"
  unreadable=1; write_metrics; exit 1
fi

# ─── 1. 中身がホストと同じか（違えば reload では直らない） ────────────────
# config-drift.sh と同じ見方。単一ファイル mount の古いコンテナも在るので
# config/ を先に見る。
ctr_cfg_path=$(docker exec "$PROM" sh -c 'for p in /etc/prometheus/config/prometheus.yml /etc/prometheus/prometheus.yml; do [ -f "$p" ] && { echo "$p"; break; }; done' 2>/dev/null)
host_cfg=$(sha256sum deploy/prometheus/config/prometheus.yml 2>/dev/null | cut -d' ' -f1)
ctr_cfg=$(docker exec "$PROM" sha256sum "${ctr_cfg_path:-/etc/prometheus/config/prometheus.yml}" 2>/dev/null | cut -d' ' -f1)
host_rules=$(cd deploy/prometheus/rules 2>/dev/null && find . -type f -name '*.yml' | sort | xargs -r sha256sum)
ctr_rules=$(docker exec "$PROM" sh -c 'cd /etc/prometheus/rules && find . -type f -name "*.yml" | sort | xargs sha256sum' 2>/dev/null)

if [ -z "$host_cfg" ] || [ -z "$ctr_cfg" ]; then
  echo "NG  prometheus.yml の中身を読めません（ホスト: ${host_cfg:-なし} / コンテナ: ${ctr_cfg:-なし}）"
  unreadable=1; write_metrics; exit 1
fi
if [ "$host_cfg" != "$ctr_cfg" ] || [ "$host_rules" != "$ctr_rules" ]; then
  echo "NG  $PROM の中の設定がホストと違います。**読み直しでは直りません**（古い inode を"
  echo "    掴んでいます）。コンテナの再起動が要ります:"
  echo "      edr-change run --by <名前> --service prometheus --why '<理由>' -- docker restart $PROM"
  restart_required=1; write_metrics; exit 1
fi

# ─── 2. 読み込みの時刻とファイルの時刻 ──────────────────────────────
read_state() {
  local m
  m=$(docker exec "$PROM" wget -qO- http://localhost:9090/metrics 2>/dev/null)
  reload_ok=$(printf '%s\n' "$m" | awk '/^prometheus_config_last_reload_successful /{print $2}')
  reload_ts=$(printf '%s\n' "$m" | awk '/^prometheus_config_last_reload_success_timestamp_seconds /{printf "%d", $2}')
}
read_state
newest=$(docker exec "$PROM" sh -c 'stat -c %Y '"${ctr_cfg_path:-/etc/prometheus/config/prometheus.yml}"'; find /etc/prometheus/rules -type f -name "*.yml" -exec stat -c %Y {} +' 2>/dev/null | sort -n | tail -1)

if [ -z "${reload_ts:-}" ] || [ "$reload_ts" = 0 ] || [ -z "$newest" ]; then
  echo "NG  Prometheus の読み込み時刻か、ファイルの更新時刻を読めません"
  unreadable=1; write_metrics; exit 1
fi
if [ "${reload_ok:-}" != "1" ]; then
  echo "NG  Prometheus の直近の設定の読み込みが失敗しています（古い設定のまま動いています）。"
  echo "    **もう一度打っても同じところで落ちます。** docker logs $PROM で理由を見ること"
  failed=1; write_metrics; exit 1
fi
if [ "$newest" -le "$reload_ts" ]; then
  echo "OK  Prometheus は今のファイルを読み込み済みです（$(date -u -d "@$reload_ts" +%FT%TZ)）"
  write_metrics; exit 0
fi

needed=1
echo "要: 設定ファイルが読込より新しいです（$(date -u -d "@$reload_ts" +%FT%TZ) に読込、$(date -u -d "@$newest" +%FT%TZ) に更新）"
if [ "$MODE" != apply ]; then
  echo "    （check なので打っていません。apply <名乗り> で読み直させます）"
  write_metrics; exit 0
fi

# ─── 3. 印（見るだけ。取らない。理由は冒頭） ──────────────────────────
# ★**測り終えてから見送ること。** 最初は印の確認を**いちばん先**に置いていたが、
# それだと見送った走行が `needed=0` を書く —— 実際にずれているのに、である。
# 印が置き忘れられたまま（18〜36 時間の実例が 2 日続けてある。CLAUDE.md
# 「持ち主が消えた印」）だと、**毎時 `needed=0` が上書きされて
# `EDRPrometheusConfigStale` の pending が解除され続け、何時間続いても鳴らない。**
# いま見送るのは**打つ操作だけ**で、測った結果（`needed` / `restart_required` /
# `failed`）はそのまま出す。だから印が居座れば ConfigStale が鳴り、
# `EDRPrometheusReloadStoodDown` が「なぜ打てていないか」を言う
# （Codex の指摘、2026-12-10）。
if [ -e .verify-in-progress ]; then
  echo "検証 EC2 の印があります。読み直しは別のセッションの作業が終わってから:" >&2
  head -3 .verify-in-progress >&2
  skipped=1; write_metrics; exit 3
fi

# ─── 4. 読み直させて、据わったことを確かめる ────────────────────────────
before=$reload_ts
docker exec "$PROM" wget -qO- --post-data= http://localhost:9090/-/reload >/dev/null 2>&1
# /-/reload は受けた時点で返る。指標に出るまで少し待つ。
for _ in 1 2 3 4 5 6 7 8 9 10; do
  sleep 1
  read_state
  [ "${reload_ts:-0}" -gt "$before" ] && break
done

if [ "${reload_ok:-}" != "1" ] || [ "${reload_ts:-0}" -le "$before" ]; then
  echo "NG  読み直しが据わりませんでした（ok=${reload_ok:-?} 読込=$(date -u -d "@${reload_ts:-0}" +%FT%TZ)）。"
  echo "    docker logs $PROM で理由を見ること"
  failed=1; write_metrics; exit 1
fi

# 据わった後にもう一度測る。打った後にまたファイルが変わっていれば needed は 1 のまま
# （次の走行が拾う）。
newest=$(docker exec "$PROM" sh -c 'stat -c %Y '"${ctr_cfg_path:-/etc/prometheus/config/prometheus.yml}"'; find /etc/prometheus/rules -type f -name "*.yml" -exec stat -c %Y {} +' 2>/dev/null | sort -n | tail -1)
[ -n "$newest" ] && [ "$newest" -le "$reload_ts" ] && needed=0
done_=1
echo "OK  読み直しました（$(date -u -d "@$before" +%FT%TZ) → $(date -u -d "@$reload_ts" +%FT%TZ)）"
groups_n=$(docker exec "$PROM" wget -qO- 'http://localhost:9090/api/v1/rules?type=alert' 2>/dev/null | grep -o '"interval":' | wc -l)
echo "    いま読み込まれている警報のグループ: $groups_n 件"
write_metrics

# 記録は**据わった後に**書く（先に書くと、落ちたときに「誰も触っていない変更」が残る）。
edr-change add --by "$BY" --target "service:prometheus" \
  --change "設定を読み直させた（$(date -u -d "@$before" +%FT%TZ) → $(date -u -d "@$reload_ts" +%FT%TZ)）。中身はホストと同一を確認済み" \
  --why "ホストのファイルが読込より新しく、置いた警報ルールが効いていなかった" \
  --undo "戻す必要はない（ホストのファイルを読み直しただけ。中身は変えていない）" 2>/dev/null \
  || echo "    （記録を書けませんでした。edr-change が無いか、打てません）"
exit 0
