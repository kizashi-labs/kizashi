#!/usr/bin/env bash
# 検証環境の定期測定。
#
# **「数字が正常に見えるのに実際は違う」ものだけを測ります。**
# 2026-09-04 の作業で、次がすべて「見た目は正常」でした:
#
#   open_alerts        207,231 と報告（実際は 45,838。auto_resolved 混入）
#   smtp_host          mail.gmail.com（DNS 解決すらできない）
#   image_load         ビルドタグが外れていて 0 件（センサの故障に見える）
#   通知               経路が繋がっておらず 1 通も出ていない
#
# 終了コードの約束:
#
#   0  測れた
#   1  測れて、閾値を超えた項目があった
#   2  **測れなかった**（DB に届かない等）
#
# 2 を 1 と分けないと、「確かめられなかった」が「問題なし」と同じ行に
# なります。それがこの環境で繰り返し起きている失敗そのものです。
set -uo pipefail

OUT_DIR=/home/ubuntu/measure
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$OUT_DIR" || { echo "測定先を作れません: $OUT_DIR"; exit 2; }
REPORT="$OUT_DIR/$STAMP.txt"
PREV=$(ls -1 "$OUT_DIR"/*.txt 2>/dev/null | tail -1)

# **`events` はテナントで絞られたビューです。**
#
# 2026-09-04 に `events` は `events_raw`（実体）へ改名され、`events` は
# `app.tenant_id` で絞るビューになりました。**名乗らない接続には 0 行を
# 返します**（fail-closed）。ここは psql で直に読むので、名乗らないと
# 毎回「取り込みが止まっています」を報告し続けることになります。
#
# 実際、この変更に気づく前に**「イベントが全消失した」と誤認しました** ——
# 48,175,364 行が健在なのに 0 件に見えました。
q() {
  docker exec -e PGOPTIONS="-c app.tenant_id=system" kizashi-postgres \
    psql -U edr -d edrplatform -At -F'|' -c "$1" 2>/dev/null
}

# 名乗らない版。**下の対照でしか使いません。**
q_anon() { docker exec kizashi-postgres psql -U edr -d edrplatform -At -F'|' -c "$1" 2>/dev/null; }

# 届かないなら測れない。**空の結果を 0 件として報告しないこと。**
if ! q "SELECT 1" | grep -q 1; then
  echo "DB に届きません。測れませんでした。" | tee "$REPORT"
  exit 2
fi

# **名乗れているかを、測る前に確かめます。**
#
# ビューの定義が変わる / GUC の名前が変わる / PGOPTIONS が効かなくなる ——
# どれが起きても、この検査が無ければ**静かに「取り込み 0 件」を報告し
# 続けます**。実体（`events_raw`）に行があるのにビュー越しに 0 なら、
# それは「イベントが無い」ではなく「見えていない」です。
raw=$(q "SELECT count(*) FROM events_raw" 2>/dev/null)
via=$(q "SELECT count(*) FROM events")
if [ -z "$raw" ] || [ -z "$via" ]; then
  echo "events / events_raw を数えられません。測れませんでした。" | tee "$REPORT"
  exit 2
fi
if [ "$raw" -gt 0 ] && [ "$via" -eq 0 ]; then
  {
    echo "テナントを名乗れていません。**測れませんでした**（0 件ではありません）。"
    echo "  events_raw: ${raw} 行 / events(ビュー経由): ${via} 行"
    echo "  ビューの定義か GUC 名が変わった可能性があります:"
    echo "    docker exec kizashi-postgres psql -U edr -d edrplatform \\"
    echo "      -c \"SELECT pg_get_viewdef('public.events'::regclass, true);\""
  } | tee "$REPORT"
  exit 2
fi

problems=0
say() { echo "$@" | tee -a "$REPORT"; }
flag() { say "  !! $*"; problems=$((problems+1)); }

say "# 検証環境の測定  $STAMP"
say ""

say "## 取り込み（直近1時間）"
total=$(q "SELECT count(*) FROM events WHERE time > now() - interval '1 hour'")
say "  events: ${total} 件/時"
[ "${total:-0}" -eq 0 ] && flag "取り込みが止まっています"
say "  種別ごと:"
q "SELECT event_type, count(*) FROM events WHERE time > now() - interval '24 hours' GROUP BY 1 ORDER BY 2 DESC" \
  | awk -F'|' '{printf "    %-24s %s\n", $1, $2}' | tee -a "$REPORT"
# **テナント越しに見えている量と、実体の量。** 差が開いたら、それは
# 「イベントが減った」ではなく「見えなくなった」かもしれません。
anon=$(q_anon "SELECT count(*) FROM events WHERE time > now() - interval '1 hour'")
say "  （名乗らない接続からは ${anon:-?} 件に見えます —— events はテナントで絞るビューです）"

say ""
say "## アラート（直近24時間）"
a24=$(q "SELECT count(*) FROM alerts WHERE created_at > now() - interval '24 hours'")
say "  新規: ${a24} 件"
# **未対応の実数。** auto_resolved を混ぜない（2026-09-04 に 4.5 倍で報告されていた）
openN=$(q "SELECT count(*) FROM alerts WHERE status NOT IN ('resolved','auto_resolved','false_positive','closed')")
naive=$(q "SELECT count(*) FROM alerts WHERE status NOT IN ('resolved','false_positive','closed')")
say "  未対応: ${openN} 件"
# **参考値。** 古い綴り（auto_resolved を落とす）で数えるとこうなります。
# 差が開くほど、まだ直っていない読み出し側の影響が大きい。
say "  （auto_resolved を混ぜた古い数え方: ${naive} 件 / 差 $(( ${naive:-0} - ${openN:-0} )) 件）"

# **出自は `source` 列で見ます。** `rule_id` の接頭辞から推測していた
# ときは、1件も返らないのに「分布なし」としか出ませんでした ——
# 空の結果と「そういう分布」は同じ形をしています。
say "  出自:"
q "SELECT COALESCE(source,'(なし)'), count(*) FROM alerts WHERE created_at > now() - interval '24 hours' GROUP BY 1 ORDER BY 2 DESC LIMIT 10" \
  | awk -F'|' '{printf "    %-24s %s\n", $1, $2}' | tee -a "$REPORT"

say ""
say "## 端末"
q "SELECT status, count(*) FROM agents GROUP BY 1 ORDER BY 2 DESC" \
  | awk -F'|' '{printf "    %-24s %s\n", $1, $2}' | tee -a "$REPORT"
# **非UUID の agent_id はコンソールに現れません**（アラートは鳴るのに端末が無い）
bad=$(q "SELECT count(*) FROM alerts WHERE created_at > now() - interval '24 hours' AND agent_id::text !~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'")
if [ -z "$bad" ]; then
  flag "非UUID の agent_id を数えられませんでした（**0件ではありません**）"
else
  say "  非UUID の agent_id を持つアラート: ${bad} 件"
fi
[ "${bad:-0}" -gt 0 ] && flag "コンソールに存在しない端末からのアラートがあります"

say ""
say "## 通知"
enabled=$(q "SELECT count(*) FROM notification_channels WHERE enabled")
say "  有効なチャンネル: ${enabled} 個"
[ "${enabled:-0}" -eq 0 ] && flag "通知チャンネルが1つも有効ではありません（誰にも届きません）"
q "SELECT status, count(*) FROM notification_history WHERE sent_at > now() - interval '24 hours' GROUP BY 1" \
  | awk -F'|' '{printf "    %-24s %s\n", $1, $2}' | tee -a "$REPORT"

# **送るべき材料があったのに、一通も出ていない。**
#
# これが 2026-09-06 まで気づかれなかった壊れ方です。`server-api` の
# AlertPipeline がリアルタイムのアラートをほぼ全部作るのに、通知を
# 一度も呼んでいませんでした (#1033)。24 時間で severity 8 以上が 86 件、
# 通知は 0 件。**画面にはアラートが普段どおり並ぶので、見た目は正常です。**
#
# 件数の比では測れません —— 重複統合・抑制・プレイブック由来の通知が
# あるので、1対1にはなりません。**「材料があるのに 0 件」だけを見ます。**
# そこだけは、どんな理屈でも説明が付きません。
#
# 下限は有効チャンネルのうち最も低い min_severity。それ未満のアラートは
# 送られなくて正しいので、母数に入れると毎回誤報になります。
floor=$(q "SELECT min(min_severity) FROM notification_channels WHERE enabled")
if [ -n "${floor:-}" ]; then
  say "  送信の下限 (有効チャンネルの最小 min_severity): ${floor}"
  material=$(q "SELECT count(*) FROM alerts WHERE created_at > now() - interval '24 hours' AND severity >= ${floor}")
  sent24=$(q "SELECT count(*) FROM notification_history WHERE sent_at > now() - interval '24 hours'")
  say "  下限以上のアラート(24h): ${material:-?}   通知(24h): ${sent24:-?}"
  if [ "${material:-0}" -gt 0 ] && [ "${sent24:-0}" -eq 0 ]; then
    flag "下限以上のアラートが ${material} 件あるのに通知が 1 通も出ていません（経路が繋がっていない可能性）"
  fi
fi

# #991 の遮断器
brk=$(docker exec edr-prometheus wget -qO- 'http://localhost:9090/api/v1/query?query=increase(edr_background_failures_total{component="notification_channel_open"}[24h])' 2>/dev/null | grep -o '"value":\[[^]]*\]' | grep -oE '[0-9.]+"$' | tr -d '"' | head -1)
say "  遮断器の発火(24h): ${brk:-0}"

say ""
say "## 保持"
# **時間窓のある問い合わせに現れないイベント。**
#
# 実測 (2026-09-04): `time` が 1970-01-01 のイベントが 10,450 件あり、
# **1端末の image_load だけ**でした。retention は成功しているのに残って
# います（56年前のチャンクなので本来なら落ちる）。「直近24時間」「直近
# 7日」で数えると存在しないので、検知にも画面にも出ません —— タイム
# スタンプを設定し損ねた収集経路があると、こうなります。
epoch=$(q "SELECT count(*) FROM events WHERE time < '2000-01-01'")
if [ -z "$epoch" ]; then
  flag "epoch 付近のイベントを数えられませんでした（**0件ではありません**）"
elif [ "$epoch" -gt 0 ]; then
  flag "time が 2000年より前のイベントが ${epoch} 件あります（時間窓の問い合わせに現れません）"
  q "SELECT event_type, count(*) FROM events WHERE time < '2000-01-01' GROUP BY 1 ORDER BY 2 DESC LIMIT 5" \
    | awk -F'|' '{printf "      %-24s %s\n", $1, $2}' | tee -a "$REPORT"
fi
q "SELECT 'alerts', count(*), min(created_at)::date FROM alerts UNION ALL SELECT 'events', count(*), min(time)::date FROM events" \
  | awk -F'|' '{printf "    %-10s %-12s 最古 %s\n", $1, $2, $3}' | tee -a "$REPORT"
say "  DB: $(q "SELECT pg_size_pretty(pg_database_size('edrplatform'))")"
say "  ディスク空き: $(df -h / | awk 'NR==2{print $4}')"

say ""
say "## 認証"
act=$(q "SELECT count(*) FROM users WHERE is_active")
mfa=$(q "SELECT count(*) FROM users WHERE is_active AND mfa_enabled")
say "  有効なアカウント: ${act}（うち MFA 有効: ${mfa}）"
[ "${act:-0}" -ne "${mfa:-0}" ] && flag "MFA の無い有効アカウントがあります"

say ""
say "## バックアップ"

# **ダンプは資格情報の保管庫でもある。**
#
# 完全な pg_dump なので `notification_channels.config` が丸ごと入る ——
# SMTP のパスワード、Slack / Teams の webhook URL、PagerDuty の routing_key、
# `uninstall_guards` の salt。**gzip は圧縮であって暗号化ではない。**
#
# ここで見るのは容量ではなく**鍵の残存期間**。資格情報を入れ替えても、
# 古いダンプには旧い値が残り続ける。実測 (2026-09-06): 8/21 のダンプが
# 3 週間残っていた —— **残っていること自体が誰にも見えていなかった。**
#
# 消すかどうかは復旧可能性とのトレードオフで、ここでは判断しない。
# **見えるようにするだけ。**
BK_MAX_AGE_DAYS=${BK_MAX_AGE_DAYS:-14}
bk_lines=0
for vol in api_backups updater_backups; do
  d=/var/lib/docker/volumes/edr-platform_${vol}/_data
  # sudo が要る。使えないなら**数えられないと言う**（0 件と報告しない）。
  if ! sudo -n test -d "$d" 2>/dev/null; then
    say "  ${vol}: 数えられません（sudo 不可）"; bk_lines=$((bk_lines+1))
    continue
  fi
  # **バックスラッシュのエスケープを使わない。**
  #
  # 最初 `find ... -printf '...%Td\n'` と書いたところ、この節が丸ごと
  # 消えました —— 転送の途中で `\n` が本物の改行になり、引用符が
  # ずれて以降が文字列に飲まれたためです。**見出しだけ出て中身が無く、
  # それでも「問題なし」で終わりました。**
  # ★**名前は 1 パターンでは足りません。** 元は `*.sql*` だけを数えており、
  # PR #1049 で custom フォーマットに変えて拡張子が `.dump` になった時点で
  # **`api_backups: 0 本` と報告し続けていました**（実測 2026-09-10: 実際は
  # 3 本ある）。沈黙ではなく、**積極的に誤った記述**になっていました。
  # `updater_backups` は今も `.sql.gz` なので、両方を数えます。
  n=$(sudo -n find "$d" -maxdepth 1 -type f \
        \( -name '*.dump' -o -name '*.sql*' \) 2>/dev/null | wc -l)
  if [ "${n:-0}" -eq 0 ]; then
    say "  ${vol}: 0 本"; bk_lines=$((bk_lines+1))
    continue
  fi
  gb=$(sudo -n du -sBG "$d" 2>/dev/null | cut -f1)
  oldest=$(sudo -n find "$d" -maxdepth 1 -type f \
             \( -name '*.dump' -o -name '*.sql*' \) \
             -exec stat -c %Y {} + 2>/dev/null | sort -n | head -1)
  if [ -z "${oldest:-}" ]; then
    say "  ${vol}: ${n} 本 / ${gb:-?} / 最古を取れません"; bk_lines=$((bk_lines+1))
    continue
  fi
  age=$(( ( $(date +%s) - oldest ) / 86400 ))
  say "  ${vol}: ${n} 本 / ${gb:-?} / 最古 $(date -u -d "@${oldest}" +%Y-%m-%d)（${age} 日前）"
  bk_lines=$((bk_lines+1))
  if [ "${age:-0}" -gt "$BK_MAX_AGE_DAYS" ]; then
    flag "${vol} に ${age} 日前のダンプが残っています（資格情報も同じだけ残ります）"
  fi
done

# **正の対照。** この節は一度、見出しだけ出て中身が空のまま「問題なし」で
# 終わりました（転送でエスケープが壊れ、以降が文字列に飲まれた）。
# **空の節と「調べて何も無かった」は同じ形をしています。**
if [ "$bk_lines" -lt 2 ]; then
  flag "バックアップの節が $bk_lines 行しか出ていません（想定 2）。**この節は測れていません**"
fi

# **あと何日で埋まるか。**
#
# 容量そのものより、**増える速さと残りの比**が効きます。ここが埋まると
# SSH ごと落ちます（過去に一度、並列ビルドで起きています）。
# **「空き 45GB」だけ見ると余裕に見える**ので、日数に直します。
#
# ## ★★ここは 2 回壊れました。どちらも「黙って」です
#
# **1 回目: 名前で数えていた。** 元の実装はバックアップの本数を
# `-name '*.sql*'` で数えていました。PR #1049 で custom フォーマットに変えて
# 拡張子が `.dump` になった時点で**該当 0 件**になり、`if` を通らなくなって
# **警告が一度も出なくなりました**（実測 2026-09-10: `*.sql*` が 0 件、
# `*.dump` が 3 件）。実装を直した本人が、この監視を無効にしていました。
#
# **2 回目: 増分の出どころを取り違えていた。** 名前を直しても足りません。
# 元の式は**バックアップ置き場の増分**から 1 日あたりを出していました。
# ところが実測（2026-09-10）で、減っているのはバックアップではありません:
#
#     ディスクの減り     17G/日
#     バックアップの寄与  2.7G/日（custom フォーマットで 1 本 2.7GB、1 日 1 本）
#     残りの寄与         Docker のイメージとビルドキャッシュ
#                        （複数セッションが箱の上でビルドして配備するため）
#
# バックアップだけで計算すると「残り約 21 日」と出ますが、実際は 3 日です。
# **沈黙より悪い、誤った安心**になります。
#
# ## だから、空きそのものの変化を測ります
#
# 前回の実測値を残しておき、**実際に減った量**から 1 日あたりを出します。
# 何が減らしているかに依らないので、原因が変わっても追随します。
# 初回は比較対象が無いので日数を出しません（**推測で埋めません**）。
free_g=$(df -BG --output=avail / 2>/dev/null | tail -1 | tr -dc '0-9')
STATE="${STATE_DIR:-/var/tmp}/measure-verification-disk"
now_s=$(date +%s)

if [ -n "${free_g:-}" ]; then
  say "  空き ${free_g}G"
  if [ -r "$STATE" ]; then
    read -r prev_s prev_g < "$STATE" 2>/dev/null || true
    elapsed=$(( now_s - ${prev_s:-now_s} ))
    # 6 時間未満の差分では速さが安定しないので出しません。
    if [ -n "${prev_g:-}" ] && [ "$elapsed" -ge 21600 ]; then
      lost=$(( prev_g - free_g ))
      if [ "$lost" -gt 0 ]; then
        per_day=$(( lost * 86400 / elapsed ))
        [ "$per_day" -lt 1 ] && per_day=1
        days=$(( free_g / per_day ))
        say "  実測 約 ${per_day}G/日 減 → 残り約 ${days} 日"
        if [ "$days" -lt 7 ]; then
          flag "ディスクが約 ${days} 日で埋まります（枯渇すると SSH ごと落ちます）"
        fi
      else
        say "  前回より増えています（$(( -lost ))G 回収されました）"
      fi
    fi
  fi
  printf '%s %s\n' "$now_s" "$free_g" > "$STATE" 2>/dev/null || true
fi

# **何が占めているかも出します。** 減っているのがバックアップとは限らないため。
# 実測 (2026-09-10) では容量の 95% はビルドキャッシュにありました
# （イメージのタグを 30 個消しても 0.87GB しか戻らない ——
# レイヤーが共有されているので、`docker system df` の RECLAIMABLE は
# **上限であって見込みではありません**）。
if command -v docker >/dev/null 2>&1; then
  docker system df 2>/dev/null \
    | awk 'NR>1 && ($1=="Images" || $1=="Build") {printf "  %-14s %s\n", $1" "$2, $(NF-2)}' \
    | tee -a "$REPORT"
fi

# 前回との差分。**変化が無いことも情報**（取り込みが止まると全部同じになる）
if [ -n "$PREV" ] && [ "$PREV" != "$REPORT" ]; then
  say ""
  say "## 前回($(basename "$PREV" .txt))からの差分"
  diff <(grep -E '^\s+(events|alerts|新規|未対応|有効)' "$PREV") \
       <(grep -E '^\s+(events|alerts|新規|未対応|有効)' "$REPORT") \
       | sed 's/^/    /' | tee -a "$REPORT" || true
fi

say ""
if [ "$problems" -gt 0 ]; then
  say "見つかった問題: ${problems} 件"
  exit 1
fi
say "問題なし"
exit 0
