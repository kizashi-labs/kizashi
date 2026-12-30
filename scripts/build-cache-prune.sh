#!/usr/bin/env bash
# build-cache-prune.sh — docker のビルドキャッシュを決まった基準で片付け、
# 結果を node-exporter の textfile に書く。
#
#   手で:   SSM_COMMENT="<名乗り> キャッシュの棚卸し" scripts/verify-ec2.sh --script scripts/build-cache-prune.sh list
#           SSM_COMMENT="<名乗り> キャッシュの剪定"   scripts/verify-ec2.sh --script scripts/build-cache-prune.sh apply <名乗り>
#   定期で: deploy/build-cache-prune/ の timer が 1 日 1 回 apply を打つ
#
# **既定は list（消さない）。** apply は下の 2 段を打ち、前後を測って
# edr-change に 1 行書く。
#
#   第 1 段  docker builder prune -f --filter until=<MIN_AGE_HOURS>h
#            **最後に使われてから MIN_AGE_HOURS（既定 48）たったものだけ。**
#            走っている焼きが使っているキャッシュには当たらない（下の実測）。
#   第 2 段  docker builder prune -f --filter until=<H>h を、H を下げながら繰り返す
#            第 1 段の後もまだ上限（既定 12GB。2026-12-08 に 20GB から下げた）を
#            超えているときだけ。
#            H は AGE_LADDER（既定 24 12 6 3 1）。上限を下回ったら止める。
#            **こちらは新しいキャッシュも削る**ので、歯止めとしてだけ使う。
#            ★床は 1 時間。走っている焼きのキャッシュは最後まで守る。
#
# ─── なぜ「上限」が要るのか（年齢だけでは足りない。実測） ───────────────────
# ★**剪定が無かったのではない。年齢だけの剪定では追いつかなかった。**
# 検証 EC2 には 2026-10 以前から日次の cron が入っていて（ubuntu の crontab、
# `prune -af --filter until=48h`、記録は ~/docker-prune.log）、**毎日ちゃんと
# 回収していた** —— 直近 20 日はすべて非ゼロで、最大 8.37GB/日。それでも:
#
#   11-16 04:00  56%    （剪定後）
#   11-20 04:00  69%    1.319GB 回収
#   11-21 04:00  73%    1.409GB 回収
#   11-22 04:00  71%    123.5MB 回収  ← もう「48 時間より古いもの」が残っていない
#   11-23 01:47  72%    手で素の prune を打ったら **22.42GB** 回収
#
# 11-20〜22 は 1.4.48〜1.4.50 の配布で何度も焼いた日である。**配布の焼き込みは
# 48 時間以内に 20GB 以上を作る**ので、年齢で絞る剪定はその 2 日間は何も消せず、
# その間にディスク警報の閾値（70%）を越える。11-23 に 22.42GB を回収できたのは、
# 年齢の下限を外したから（素の prune）であって、剪定を初めて打ったからではない。
#
# だから年齢の下限は**残したまま**（走っている焼きを守るため）、量の歯止めを
# 第 2 段として足す。
#
# ─── ★上限を 20GB → 12GB に下げた（2026-12-08） ─────────────────────────────
# **20GB だと第 1 段ぶんしか減らない。** 上限は第 2 段の引き金なので、第 1 段の後に
# 上限を下回ってしまうと、そこで止まる。実測 (2026-12-08、検証 EC2) の内訳:
#
#	最後に使われてから  量        20GB なら   12GB なら
#	48h 以上（第 1 段）  4.45 GB   消える      消える
#	24〜48h             6.79 GB   ★残る       消える（24h の段）
#	12〜24h             3.51 GB   残る        残る（24h の段で下回るので）
#	1〜3h               0.73 GB   残る        残る
#	1h 未満（床）        6.55 GB   残る        残る
#	合計               22.02 GB   → 17.6 GB   → 10.8 GB
#
# 20GB では 4.45 GB しか減らず（その日の実績がちょうど 4.3 GB だった）、
# **ディスクは 69% で張り付いていた**。12GB なら約 11 GB 減り、約 64% になる。
#
# ★**配備して 1 回流した結果（2026-12-08 12:52Z、同じ箱）。量は読みどおり、
# 段は 2 つ下だった。**
#
#	第 1 段 until=48h   356 MB     ← 上の表では 4.45 GB のはずだった
#	第 2 段 until=24h   0 B        （→ 22GB のまま）
#	        until=12h   1.306 GB   （→ 21GB）
#	        until=6h    874.9 MB   （→ 20GB）
#	        until=3h    8.689 GB   （→ 11GB。ここで下回って停止）
#	合計               11.23 GB    23GB → 11GB、ディスク 70% → **64%**
#
# ★**上の年齢別の表は「どの段で止まるか」を当てられない。** 総量（11.24 GB の
# 見込みに対して実測 11.23 GB）は合っていたのに、止まった段は 24h ではなく 3h
# だった。レコードの年齢は**最後に使われた時刻**なので、表を測ってから流すまでの
# 間に焼きがレコードを触ると若返る —— と読んでいるが、**対照は取っていない**
# （確かなのは「表の 24h/48h の束にあった量が、実際に打ったときには無かった」まで）。
# どちらにせよ、**この道具が事前計算をしない理由がここにも出ている**（下の
# `buildx du --filter until=` の節と同じ形）。段を当てたいなら打つしかない。
#
# ★**実際に効いた余裕は、表が示すより小さい。** 12GB は床（1 時間）の 1 つ上の段で
# ようやく下回った。**配布の焼き込みの最中でなくても `cap_not_met` は立ち得る。**
#
# ★**12GB を選んだ理由は「床の約 2 倍」。** 第 2 段の床は 1 時間なので、
# **最後の 1 時間に使われたキャッシュは絶対に残る**（走っている焼きを壊さないため）。
# 実測でそれが 6.55 GB だったので、上限をそれに近づけると、焼いている最中の走行が
# 毎回「床まで下げても下回りませんでした」になる。12GB はその倍を残す。
# ★それでも配布の焼き込み（48 時間で 20GB 以上。上の 11-20〜22）の最中は下回れない。
# **これは警報にはならない**（`EDRBuildCacheLarge` は上限と無関係な 30GB の絶対値）。
# journal に 1 行出て `kizashi_build_cache_prune_cap_not_met` が立つだけ。
#
# ★**これ以上は下げられない。** 床が 1 時間で、そこに焼きたてが 6.55 GB 載るので、
# 上限を 7GB 未満にすると「下回れない」が常態になる（歯止めとして意味を失う）。
#
# ─── ★上限は「共有分を除いた量」で見る（2026-12-22 に実機で判明） ─────────
# それまでは `docker system df` の合計（Size）を上限と比べていた。合計には
# **イメージと共有しているキャッシュ**が入る。検証 EC2 で 2 日続けて床まで下げても
# 下回れず、EDRBuildCachePruneCapNotMet が鳴り続けた:
#
#	12-22 04:22Z  33GB → 床（1h）まで打って 17GB（108 件）で止まる
#	残り 16.69GB の内訳   Shared 16.03GB ／ Private 658.1MB
#
# ★**「残りは床より新しい」ではなかった。** 残りのほとんどは最後に使われてから
# 3 時間〜12 日で、until=1h は 0B。年齢の下限をいくら下げても減らない分で、中身は
# イメージ側にも残っている（消してもディスクは空かない）。減るのは、イメージの
# 片付け（scripts/ec2-image-prune.sh）が元のイメージを消して共有が外れた後である。
#
# だから上限は Reclaimable（同じ JSON の欄。上の実測で Private と一致した）で見る。
# 合計も指標とログには残す。**Reclaimable を読めなければ合計で見る** —— 0 と読むと
# 「上限内」になり、歯止めが黙って外れる。
# ★Reclaimable には使用中（InUse）のキャッシュが入らない。焼いている最中は小さめに
# 出るが、その分はどのみち剪定で消せない。
#
# ─── ★`--max-used-space` は上限として機能しない（2026-11-24 に実機で判明） ──
# 2026-11-23 の初版はこの第 2 段を `prune -f --max-used-space <上限>` で書いた。
# **動かなかった。** タイマーの初回実行（2026-11-24 04:19Z、検証 EC2）で、
# 書かれた目的の場面がそのまま来たのに **0B しか回収しなかった**:
#
#   いまのビルドキャッシュ: 181 件 / 22GB
#   第 1 段 until=48h             → Total: 0B   （48h より古いものが無い。正しい）
#   第 2 段 --max-used-space 20GB → Total: 0B   ★上限を 1.59GB 超えているのに 0
#   回収: 0B（22GB → 22GB）。ディスク 74%       ← DiskSpaceLow（70%）が発火
#
# レコード 181 件はすべて 3〜17 時間前、Private 21.3GB（回収可能）、Shared は
# 285.8MB だけ。**共有レイヤのせいではない。** 同日その場で打ち分けて測った:
#
#   prune -af --max-used-space 20GB    0B      ★-a を足しても効かない
#   prune -f  --filter until=24h       0B      （24h より古いものが無い。正しい）
#   prune -f  --filter until=6h        10.94GB ← これだけが効いた
#
# ★**効く primitive は年齢フィルタだけ。** だから第 2 段も年齢フィルタで組み、
# 上限を下回るまで年齢の下限を下げていく。`--max-used-space` は使わない。
#
# ★**初版の根拠が足りなかった。** 2026-11-23 に「単独なら上限が効く」と書いた
# 根拠は、使い捨ての 1 層ビルドのキャッシュ（4 件 6.838MB）に
# `--max-used-space 1KB` を打って **12.29kB（2 件）が消えた**ことだけだった。
# 確かめたのは「旗が受理され、何かが消えた」ことで、**「上限まで削る」ことでは
# なかった。** 1 件の小さな観測から旗の意味を一般化してはいけない。
#
# ─── 年齢フィルタの意味は実測で決めた（docker 29.3.0、2026-11-23） ─────────
#   prune -f  --filter until=168h                      0 件（新しいので残る。これが欲しい挙動）
#   prune -af --filter until=168h                      0 件（-a はフィルタを上書きしない）
#   prune -f  --filter until=168h --max-used-space 1   0 件（混ぜても何も起きない）
#
# ★**`docker buildx du --filter until=` は年齢で絞れない**（同日実測: 7 秒前に
# 作ったレコードを返した）。`prune` と同じ綴りの旗だが意味が違うので、**「何が
# 消えるか」の予測には使えない。** だから list は総量だけを報告し、消える分の
# 事前計算をしない —— apply が出す数は、推測ではなく前後の実測である。
#
# 姉妹の道具は scripts/ec2-image-prune.sh（イメージの側。こちらはキャッシュだけで、
# イメージ・ボリューム・コンテナ・配布物には一切触らない）。
set -uo pipefail

MODE="${1:-list}"; BY="${2:-}"
MIN_AGE_HOURS="${MIN_AGE_HOURS:-48}"
MAX_USED_SPACE="${MAX_USED_SPACE:-12GB}"
# 第 2 段で下げていく年齢の下限（時間）。降順で、最後が床。
AGE_LADDER="${AGE_LADDER:-24 12 6 3 1}"
OUT="${EDR_BUILD_CACHE_OUT:-}"

case "$MODE" in
  list|apply) ;;
  *) echo "usage: $0 list | apply <名乗り>   （環境変数 MIN_AGE_HOURS / MAX_USED_SPACE / AGE_LADDER / EDR_BUILD_CACHE_OUT）" >&2; exit 2 ;;
esac
[ "$MODE" = list ] || [ -n "$BY" ] || { echo "apply には名乗りが要ります（記録に残します）" >&2; exit 2; }
case "$MIN_AGE_HOURS" in ''|*[!0-9]*) echo "MIN_AGE_HOURS は時間数（整数）で: $MIN_AGE_HOURS" >&2; exit 2 ;; esac
# 0 だと「最後に使われてから 0 時間」= 走っている焼きのキャッシュまで対象になる。
[ "$MIN_AGE_HOURS" -ge 1 ] || { echo "MIN_AGE_HOURS は 1 以上にしてください（0 は走行中の焼きを壊します）" >&2; exit 2; }
# AGE_LADDER も同じ理由で 0 を受けない。降順でないと「下げていく」にならない。
prev=""
for h in $AGE_LADDER; do
  case "$h" in ''|*[!0-9]*) echo "AGE_LADDER は時間数（整数）の並びで: $AGE_LADDER" >&2; exit 2 ;; esac
  [ "$h" -ge 1 ] || { echo "AGE_LADDER に 0 は置けません（走行中の焼きを壊します）: $AGE_LADDER" >&2; exit 2; }
  if [ -n "$prev" ] && [ "$h" -ge "$prev" ]; then
    echo "AGE_LADDER は降順にしてください（上から下げていくので）: $AGE_LADDER" >&2; exit 2
  fi
  prev="$h"
done

# 印を読む場所。systemd からは install.sh が EDR_REPO を drop-in に書く
# （User= のときの $HOME に頼らない。drift-textfile.sh と同じ）。
REPO="${EDR_REPO:-}"
if [ -z "$REPO" ]; then
  for c in "$HOME/edr-platform" /home/ubuntu/edr-platform; do
    [ -d "$c" ] && { REPO="$c"; break; }
  done
fi
cd "$REPO" 2>/dev/null || { echo "作業ツリーが見つかりません（EDR_REPO で渡してください）: ${REPO:-未設定}" >&2; exit 2; }

# ─── 指標 ───────────────────────────────────────────────────────────────
# skipped を別に出すのは、**「剪定した」と「印があって見送った」を分ける**ため。
# 時刻だけだと、置き忘れた印で何週間も見送られていても Stale が鳴らない
# （置き忘れは実際に 18〜36 時間起きている。CLAUDE.md の「持ち主が消えた印」）。
cache_bytes=0; cache_own_bytes=0; cache_records=0; skipped=0; reclaimed=0; ran=0; capped_under_marker=0
cap_not_met=0; ladder_stopped_at=0

# docker の humanize は SI（1000 進。出力に kB が出ることで確かめた）。
to_bytes() {
  python3 -c '
import re,sys
s=(sys.argv[1] or "").strip()
m=re.match(r"^([0-9.]+)\s*([kKMGTP]?)i?B$", s)
if not m: print(0); sys.exit()
u={"":1,"k":1000,"K":1000,"M":1000**2,"G":1000**3,"T":1000**4,"P":1000**5}[m.group(2)]
print(int(float(m.group(1))*u))' "$1" 2>/dev/null || echo 0
}

# cache_bytes      合計（共有分を含む）。報告と、回収量の計算に使う。
# cache_own_bytes  共有分を除いた量。**上限と比べるのはこちら**（冒頭の 2026-12-22 の節）。
read_cache() {
  local json line count size own
  json=$(docker system df --format '{{json .}}' 2>/dev/null) || return 1
  line=$(printf '%s\n' "$json" | python3 -c '
import json,re,sys
for l in sys.stdin:
    l=l.strip()
    if not l: continue
    try: d=json.loads(l)
    except ValueError: continue
    if d.get("Type")=="Build Cache":
        size=d.get("Size","0B")
        # 「658.1MB」か「1GB (4%)」。量の形をしていなければ合計で代用する。
        own=re.match(r"[0-9.]+\s*[kKMGTP]?i?B", d.get("Reclaimable") or "")
        print("%s\t%s\t%s" % (d.get("TotalCount","0"), size, own.group(0) if own else size))
        break' 2>/dev/null)
  [ -n "$line" ] || return 1
  IFS=$'\t' read -r count size own <<<"$line"
  cache_records=$count
  cache_bytes=$(to_bytes "$size")
  cache_own_bytes=$(to_bytes "$own")
  return 0
}

write_metrics() {
  [ -n "$OUT" ] || return 0
  local dir tmp; dir=$(dirname "$OUT")
  tmp=$(mktemp "$dir/.edr_build_cache.XXXXXX") || { echo "一時ファイルを作れません: $dir" >&2; return 1; }
  {
    echo "# HELP kizashi_build_cache_bytes Current docker build cache size in bytes."
    echo "# TYPE kizashi_build_cache_bytes gauge"
    echo "kizashi_build_cache_bytes $cache_bytes"
    echo "# HELP kizashi_build_cache_reclaimable_bytes Docker build cache size in bytes excluding cache shared with images. This is what the cap is compared against."
    echo "# TYPE kizashi_build_cache_reclaimable_bytes gauge"
    echo "kizashi_build_cache_reclaimable_bytes $cache_own_bytes"
    echo "# HELP kizashi_build_cache_records Number of docker build cache records."
    echo "# TYPE kizashi_build_cache_records gauge"
    echo "kizashi_build_cache_records $cache_records"
    echo "# HELP kizashi_build_cache_prune_skipped 1 if the prune was skipped entirely because a verification marker is held."
    echo "# TYPE kizashi_build_cache_prune_skipped gauge"
    echo "kizashi_build_cache_prune_skipped $skipped"
    echo "# HELP kizashi_build_cache_prune_capped_under_marker 1 if the cap ran although a verification marker was held (cache was over the cap)."
    echo "# TYPE kizashi_build_cache_prune_capped_under_marker gauge"
    echo "kizashi_build_cache_prune_capped_under_marker $capped_under_marker"
    echo "# HELP kizashi_build_cache_prune_cap_not_met 1 if the prune could not bring the cache under the cap even at the age floor."
    echo "# TYPE kizashi_build_cache_prune_cap_not_met gauge"
    echo "kizashi_build_cache_prune_cap_not_met $cap_not_met"
    echo "# HELP kizashi_build_cache_prune_ladder_stopped_at_hours Age floor (hours) at which the second stage got under the cap; 0 if the second stage did not run or did not succeed."
    echo "# TYPE kizashi_build_cache_prune_ladder_stopped_at_hours gauge"
    echo "kizashi_build_cache_prune_ladder_stopped_at_hours $ladder_stopped_at"
    echo "# HELP kizashi_build_cache_prune_reclaimed_bytes Bytes reclaimed by the last prune (0 when skipped or nothing to do)."
    echo "# TYPE kizashi_build_cache_prune_reclaimed_bytes gauge"
    echo "kizashi_build_cache_prune_reclaimed_bytes $reclaimed"
    echo "# HELP kizashi_build_cache_prune_ran 1 if the last attempt actually pruned (not skipped, not list mode)."
    echo "# TYPE kizashi_build_cache_prune_ran gauge"
    echo "kizashi_build_cache_prune_ran $ran"
    echo "# HELP kizashi_build_cache_prune_last_run_timestamp_seconds Unix time this tool last ran (including a skipped run)."
    echo "# TYPE kizashi_build_cache_prune_last_run_timestamp_seconds gauge"
    echo "kizashi_build_cache_prune_last_run_timestamp_seconds $(date +%s)"
  } >"$tmp"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$OUT"
}

if ! read_cache; then
  echo "docker system df が読めません（docker を使えない持ち主かも）" >&2
  # 指標は書かない。書くと「キャッシュ 0B」という測定結果に見える。
  exit 1
fi
hr() { numfmt --to=si --suffix=B "$1" 2>/dev/null || echo "${1}B"; }
cap_bytes=$(to_bytes "$MAX_USED_SPACE")
# 合計と、上限と比べる量を並べて出す。片方だけだと「17GB なのに上限内」に見える。
sizes_now() { echo "合計 $(hr "$cache_bytes")・共有分を除くと $(hr "$cache_own_bytes")"; }
over_cap() { [ "$cap_bytes" -gt 0 ] && [ "$cache_own_bytes" -gt "$cap_bytes" ]; }
echo "いまのビルドキャッシュ: $cache_records 件 / $(sizes_now)"
echo "基準: 最後に使われてから $MIN_AGE_HOURS 時間（第 1 段）／共有分を除いた量が上限 $MAX_USED_SPACE を超えていれば年齢を $AGE_LADDER 時間へ順に下げる（第 2 段）"

if [ "$MODE" = list ]; then
  # ★ 消える分は事前に計算しない（buildx du の until は年齢で絞れない。冒頭の実測）。
  echo "（list なので何も消していません。消える分は apply 時に docker が選びます）"
  write_metrics
  exit 0
fi

before=$cache_bytes
df_before=$(df -h / | awk 'NR==2{print $5" 使用・空き "$4}')

# ─── 印 ─────────────────────────────────────────────────────────────────
# 姉妹の ec2-image-prune.sh と同じく、実機確認の最中は第 1 段を見送る（その人の
# 焼き直しが伸びるため）。
#
# ★**ただし上限を超えているときは、印があっても第 2 段を打つ。** 配布の焼き込みは
# 印を立てたまま 20GB 以上を作るので（上の 11-20〜22）、印のあいだ全部見送ると、
# **いちばんディスクが危ない時間だけ歯止めが外れる**。キャッシュを失う代償は
# 焼き直しの時間（12〜35 分）だが、ディスクが埋まると過去には SSH ごと失っている。
# 打ったことは capped_under_marker で見えるようにする（黙って削らない）。
marker_held=0
if [ -e .verify-in-progress ]; then
  marker_held=1
  echo
  echo "検証 EC2 の印があります:" >&2
  head -3 .verify-in-progress >&2
  if over_cap; then
    echo "→ ただし共有分を除いて $(hr "$cache_own_bytes") で上限 $MAX_USED_SPACE を超えているので、第 2 段だけ打ちます" >&2
    capped_under_marker=1
  else
    echo "→ 上限内なので何も消しません（第 1 段は見送り）" >&2
    skipped=1
    write_metrics
    exit 3
  fi
fi

if [ "$marker_held" = 0 ]; then
  echo
  echo "第 1 段: 最後に使われてから $MIN_AGE_HOURS 時間たったものを消します"
  docker builder prune -f --filter "until=${MIN_AGE_HOURS}h" 2>&1 | tail -3
  read_cache || true
fi

if over_cap; then
  echo
  echo "第 2 段: 共有分を除いてまだ $(hr "$cache_own_bytes") あり上限 $MAX_USED_SPACE を超えています。"
  echo "         年齢の下限を下げながら、上限を下回るまで打ちます（★新しいキャッシュも対象です）"
  # ★**`--max-used-space` は使わない。** 上限として機能しないことを実機で測った
  # （冒頭の 2026-11-24 の節）。効く primitive は年齢フィルタだけなので、
  # 下限を段階的に下げる。床（既定 1 時間）より下げないのは、走っている焼きの
  # キャッシュを守るため —— ここを 0 にすると焼いている最中のものまで対象になる。
  for h in $AGE_LADDER; do
    # ★飛ばすのは「第 1 段が**実際に打った**」ときだけ。印があると第 1 段は走らない
    # ので（上の `if [ "$marker_held" = 0 ]`）、ここで年齢だけ見て飛ばすと**一段も
    # 打たないことがある**。
    #
    # 実測 (2026-11-30、Codex の指摘): 印あり ＋ `MIN_AGE_HOURS=1` ＋ 既定の段で
    # 全 5 段が飛び、**`docker builder prune` が 0 回**（`system df` だけ）。それでも
    # 「年齢の下限を下げながら…」「床（1 時間）まで下げても上限を下回りませんでした」
    # と出て、60GB が丸ごと残った。**打っていないのに打ったと言う形**だった。
    # （`cap_not_met` は立つので警報は鳴る。鳴らないのではなく、動かない。）
    if [ "$marker_held" = 0 ] && [ "$h" -ge "$MIN_AGE_HOURS" ]; then continue; fi
    echo "  → until=${h}h"
    docker builder prune -f --filter "until=${h}h" 2>&1 | grep -E '^Total:' | sed 's/^/     /'
    read_cache || true
    echo "     いま $(sizes_now)（$cache_records 件）"
    if ! over_cap; then
      echo "  → 上限を下回りました（until=${h}h）"
      ladder_stopped_at="$h"
      break
    fi
  done
  if over_cap; then
    # ★ 共有分は除いてあるので、残る理由は「床より新しい（焼いた直後）」か
    # 「docker が回収しない」のどちらか。**ここでは見分けていないので、
    # どちらかだと言い切らない**（2026-12-22 まで「残りは床より新しい」と出していて、
    # 実際には外れていた）。**黙って通さない。** 指標 cap_not_met で出す。
    cap_not_met=1
    echo "  ★床（${AGE_LADDER##* } 時間）まで下げても上限を下回りませんでした:" \
         "共有分を除いて $(hr "$cache_own_bytes") > $MAX_USED_SPACE"
    echo "    直前に焼いた分なら次の剪定で減ります。続くなら docker buildx du --verbose で" \
         "Shared: false の行の Last used を見てください（床より古いのに残っていれば別の理由です）"
  fi
fi

ran=1
reclaimed=$(( before - cache_bytes ))
[ "$reclaimed" -ge 0 ] || reclaimed=0
df_after=$(df -h / | awk 'NR==2{print $5" 使用・空き "$4}')
echo
echo "回収: $(hr "$reclaimed")（$(hr "$before") → $(hr "$cache_bytes")）。ディスク $df_before → $df_after"
write_metrics

note=""
[ "$capped_under_marker" = 1 ] && note="（印があったので第 2 段のみ）"
[ "$ladder_stopped_at" != 0 ] && note="$note（第 2 段: until=${ladder_stopped_at}h で上限を下回った）"
[ "$cap_not_met" = 1 ] && note="$note（★床まで下げても上限を下回らなかった）"
# イメージ・ボリューム・コンテナ・配布物には触っていないので、戻す必要があるのは
# 焼き直しの時間だけ。undo には「戻せない」ではなくそれを書く。
edr-change add --by "$BY" --target "docker:build-cache" \
  --change "ビルドキャッシュを剪定$note（第 1 段 $MIN_AGE_HOURS 時間以上未使用／上限 $MAX_USED_SPACE）。$(hr "$before") → $(hr "$cache_bytes")、ディスク $df_before → $df_after" \
  --undo "戻す必要はない（キャッシュのみ。次の焼きが作り直す。初回は 12〜35 分伸びる）" || true
