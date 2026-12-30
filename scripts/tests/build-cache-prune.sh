#!/usr/bin/env bash
# scripts/build-cache-prune.sh が、消してはいけないものを消さないかを測る。
#
# 偽の docker を PATH に置くので、**本物の docker にも検証 EC2 にも触らない**
# （偽物は呼ばれた引数をそのまま記録するだけ）。使い捨ての HOME に
# ~/edr-platform を建てて印を置く。
#
# 固定したい性質（どれも実機で測って決めた挙動である）:
#   1. 既定（list）は何も消さない
#   2. apply には名乗りが要る
#   3. 印があり上限内なら消さない。**それでも指標は書く**（見送りを鳴らせるように）
#   4. 剪定の第 1 段は必ず --filter until=<時間>h を伴う（素の prune を打たない）
#   5. ★**第 2 段は年齢の下限を下げていく。--max-used-space は打たない**
#      —— この旗は上限として機能しない（2026-11-24 に実機で測った。本体の冒頭）
#   6. 第 2 段は、第 1 段の後もまだ上限を超えているときだけ打つ
#   6b. ★上限を下回った段で止める（必要以上に新しいキャッシュを削らない）
#   6c. ★床まで下げても下回らなければ cap_not_met を立てる（黙って通さない）
#   6e. ★上限と比べるのは共有分を除いた量（合計ではない）
#   6f. ★その量を読めなければ合計で見る（0 と読んで歯止めを外さない）
#   7. MIN_AGE_HOURS=0 を受け付けない（走行中の焼きのキャッシュまで対象になる）
#   8. ★印があっても、上限を超えていれば第 2 段だけは打つ（第 1 段は打たない）
#   9. AGE_LADDER の床に 0 を置けない／昇順を受け付けない
#
# ★**指標の判定は必ず行頭固定（grep -q '^kizashi_…'）にすること。**
# textfile には `# HELP kizashi_build_cache_prune_skipped 1 if the prune was
# skipped…` のような注記が入る。固定しないと**注記の方に当たって、値を一度も
# 測らずに通る。** 2026-11-24 に 3 件がこれで空振りしていた（うち 2 件は
# #2087 で入れた分）。cap_not_met を立てる行を消しても緑のままで、
# **壊して赤になるかを測って初めて分かった。**
# CLAUDE.md の走査ゲートの注意（注記に同じ文字列があれば満たされる）と同じ形。
#      —— 配布の焼き込みは印を立てたまま 20GB 以上を作るので、印のあいだ全部
#      見送ると、いちばんディスクが危ない時間だけ歯止めが外れる
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; root="$(cd "$here/../.." && pwd)"
TOOL="$root/scripts/build-cache-prune.sh"
VM="$root/scripts/verify-marker.sh"

pass=0; fail=0
ok() { pass=$((pass+1)); echo "  ok   $1"; }
ng() { fail=$((fail+1)); echo "  NG   $1"; }

# ── 偽の docker と edr-change ────────────────────────────────────────────
# sizes の各行を system df が 1 回ずつ返す（尽きたら最後の行を使い回す）。
newbox() {
  local h; h=$(mktemp -d)
  mkdir -p "$h/edr-platform" "$h/bin" "$h/out"
  : >"$h/log"
  cat >"$h/bin/docker" <<'FAKE'
#!/usr/bin/env bash
printf 'docker %s\n' "$*" >> "$FAKE_LOG"
if [ "${1:-}" = system ] && [ "${2:-}" = df ]; then
  n=$(cat "$FAKE_DIR/idx" 2>/dev/null || echo 1)
  total=$(wc -l < "$FAKE_DIR/sizes")
  [ "$n" -le "$total" ] || n=$total
  line=$(sed -n "${n}p" "$FAKE_DIR/sizes")
  echo $((n + 1)) > "$FAKE_DIR/idx"
  echo '{"Active":"14","Reclaimable":"1GB (4%)","Size":"30GB","TotalCount":"195","Type":"Images"}'
  read -r count size own <<<"$line"
  printf '{"Active":"0","Reclaimable":"%s","Size":"%s","TotalCount":"%s","Type":"Build Cache"}\n' \
    "${own:-$size}" "$size" "$count"
  exit 0
fi
if [ "${1:-}" = builder ] && [ "${2:-}" = prune ]; then echo "Total:	0B"; exit 0; fi
exit 0
FAKE
  cat >"$h/bin/edr-change" <<'FAKE'
#!/usr/bin/env bash
printf 'edr-change %s\n' "$*" >> "$FAKE_LOG"
FAKE
  chmod +x "$h/bin/docker" "$h/bin/edr-change"
  echo "$h"
}
# sizes: 「件数 合計 [共有分を除いた量]」を 1 行ずつ（省くと共有なし＝合計と同じ）
sizes() { local h="$1"; shift; printf '%s\n' "$@" > "$h/sizes"; rm -f "$h/idx"; }
run() {
  local h="$1"; shift
  HOME="$h" EDR_REPO="$h/edr-platform" EDR_BUILD_CACHE_OUT="$h/out/c.prom" \
    FAKE_DIR="$h" FAKE_LOG="$h/log" PATH="$h/bin:$PATH" \
    bash "$TOOL" "$@" >"$h/stdout" 2>&1
  echo $?
}
logged()  { grep -qF -- "$2" "$1/log"; }
pruned()  { grep -q 'docker builder prune' "$1/log"; }
mark()    { HOME="$1" bash "$VM" claim "$2" "試験" >/dev/null 2>&1; }

echo "== 1. 既定（引数なし）は何も消さない"
h=$(newbox); sizes "$h" "194 22.42GB"
rc=$(run "$h")
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
pruned "$h" && ng "★prune を打った（list なのに消している）" || ok "prune を打っていない"
grep -q '^kizashi_build_cache_bytes 22420000000' "$h/out/c.prom" \
  && ok "指標にキャッシュ量が出た（22.42GB をバイトに直せている）" \
  || { ng "指標のキャッシュ量がおかしい"; cat "$h/out/c.prom"; }
rm -rf "$h"

echo "== 2. apply には名乗りが要る"
h=$(newbox); sizes "$h" "194 22.42GB"
rc=$(run "$h" apply)
[ "$rc" = 2 ] && ok "名乗り無しは終了コード 2" || ng "終了コード $rc（期待 2）"
pruned "$h" && ng "★名乗り無しで prune を打った" || ok "prune を打っていない"
rm -rf "$h"

echo "== 3. 印があり上限内なら消さない（指標は書く）"
h=$(newbox); sizes "$h" "40 5GB"; mark "$h" other
rc=$(run "$h" apply me)
[ "$rc" = 3 ] && ok "印があり上限内なら終了コード 3" || ng "終了コード $rc（期待 3）"
pruned "$h" && ng "★印があるのに prune を打った" || ok "prune を打っていない"
grep -q '^kizashi_build_cache_prune_skipped 1' "$h/out/c.prom" \
  && ok "見送りを指標に書いた（EDRBuildCachePruneSkipped が鳴れる）" \
  || { ng "見送りが指標に出ていない。**鳴らせない**"; cat "$h/out/c.prom"; }
grep -q '^kizashi_build_cache_prune_last_run_timestamp_seconds [0-9]' "$h/out/c.prom" \
  && ok "見送りでも時刻を進めた（Stale と見送りを分けている）" \
  || ng "時刻を書いていない"
rm -rf "$h"

echo "== 4. 第 1 段は必ず until を伴う（素の prune を打たない）"
# 第 1 段のあと上限を下回る → 第 2 段は無し
h=$(newbox); sizes "$h" "194 22.42GB" "12 5GB"
rc=$(run "$h" apply me)
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
logged "$h" 'builder prune -f --filter until=48h' \
  && ok "until=48h を伴って打った（既定）" || { ng "★until 無しで打っている"; grep prune "$h/log"; }
grep -c 'docker builder prune' "$h/log" | grep -qx 1 \
  && ok "prune は 1 回だけ（上限を下回ったので第 2 段なし）" \
  || { ng "prune の回数がおかしい"; grep prune "$h/log"; }
grep -q '^kizashi_build_cache_prune_reclaimed_bytes 17420000000' "$h/out/c.prom" \
  && ok "回収量を前後の実測から出した（22.42GB → 5GB）" \
  || { ng "回収量がおかしい"; grep reclaimed "$h/out/c.prom"; }
logged "$h" 'edr-change add' && ok "edr-change に記録した" || ng "記録していない"
rm -rf "$h"

echo "== 5. ★第 2 段は年齢の下限を下げていく（--max-used-space を打たない）"
# 第 1 段のあとも上限超え → 第 2 段が出る。60GB → 45GB → 30GB → 18GB。
#
# ★**上限は明示して渡す。** 2026-12-08 まで、この件と 6b・8 は**暗黙に既定の
# 20GB に依存**していた（18GB が「上限内」なのは既定が 20GB のときだけ）。既定を
# 下げたら、段の止まり方を測っているはずのこれらが**別のことを測り始める**。
# 既定そのものは 6d が測る。
h=$(newbox); sizes "$h" "400 60GB" "300 45GB" "200 30GB" "100 18GB"
rc=$(MAX_USED_SPACE=20GB run "$h" apply me)
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
if grep -q -- '--max-used-space' "$h/log"; then
  ng "★--max-used-space を打った。この旗は上限として機能しない（実測済み）"
  grep prune "$h/log"
else
  ok "--max-used-space を打っていない"
fi
logged "$h" 'builder prune -f --filter until=24h' && ok "24h の段を打った" || { ng "24h の段が無い"; grep prune "$h/log"; }
logged "$h" 'builder prune -f --filter until=12h' && ok "12h の段を打った" || { ng "12h の段が無い"; grep prune "$h/log"; }
grep -q '^kizashi_build_cache_prune_ladder_stopped_at_hours 12' "$h/out/c.prom" \
  && ok "止まった段（12h）を指標に出した" || { ng "止まった段が指標に出ていない"; grep ladder "$h/out/c.prom"; }
grep -q '^kizashi_build_cache_prune_cap_not_met 0' "$h/out/c.prom" \
  && ok "cap_not_met は 0（下回ったので）" || ng "cap_not_met の値がおかしい"
rm -rf "$h"

echo "== 6b. ★上限を下回った段で止める（必要以上に削らない）"
# 24h の段で 18GB（上限 20GB 内）まで落ちる → 12h 以降は打たない
# ★上限は明示（既定に依存させない。理由は 5 の注記）。
h=$(newbox); sizes "$h" "400 60GB" "300 45GB" "100 18GB"
MAX_USED_SPACE=20GB run "$h" apply me >/dev/null
logged "$h" 'builder prune -f --filter until=24h' && ok "24h は打った" || ng "24h を打っていない"
logged "$h" 'until=12h' \
  && { ng "★下回ったのに 12h まで下げた（新しいキャッシュを余計に削る）"; grep prune "$h/log"; } \
  || ok "下回ったので 12h 以降は打っていない"
grep -q '^kizashi_build_cache_prune_ladder_stopped_at_hours 24' "$h/out/c.prom" \
  && ok "止まった段は 24h" || { ng "止まった段がおかしい"; grep ladder "$h/out/c.prom"; }
rm -rf "$h"

echo "== 6c. ★床まで下げても下回らなければ cap_not_met を立てる"
# どの段でも 60GB のまま（焼いている最中でキャッシュが床より新しい）
h=$(newbox); sizes "$h" "400 60GB"
rc=$(run "$h" apply me)
[ "$rc" = 0 ] && ok "終了コード 0（仕事はした）" || ng "終了コード $rc（期待 0）"
logged "$h" 'builder prune -f --filter until=1h' && ok "床（1h）まで下げた" || { ng "床まで下げていない"; grep prune "$h/log"; }
grep -q '^kizashi_build_cache_prune_cap_not_met 1' "$h/out/c.prom" \
  && ok "cap_not_met を立てた（黙って通さない）" \
  || { ng "★下回らなかったのに cap_not_met が 0。**気づけない**"; grep cap_not_met "$h/out/c.prom"; }
grep -q '床' "$h/stdout" && ok "床まで下げても足りないと出力した" || ng "出力に警告が無い"
rm -rf "$h"

echo "== 6d. ★既定の上限が 12GB である（タイマーは unit で渡すが、手打ちは既定）"
# **既定を固定している検査が無かった。** 5・6b・8 は上限を暗黙に既定へ依存して
# いただけで、**既定が何であるかは誰も測っていなかった** —— 20GB に戻しても、
# 7GB に下げても、それらは「段の止まり方」として別の形で緑になりうる。
# （#2336 の 4c と同じ形。検査が在ることと、測れていることは別。）
#
# 仕込み: 第 1 段のあと 12.5GB（12GB をわずかに超える）→ 24h の段で 11.5GB。
#   既定 12GB  → 24h を打ち、下回って止まる          ← 緑
#   既定 20GB  → 12.5GB は上限内なので第 2 段を打たない   → until=24h が無く赤
#   既定 11GB  → 11.5GB でも超えているので 12h まで下げる → until=12h が在り赤
# つまり上限が (11.5GB, 12.5GB] の外に出ると赤になる。
h=$(newbox); sizes "$h" "400 60GB" "300 12.5GB" "200 11.5GB"
rc=$(run "$h" apply me)                        # ★MAX_USED_SPACE を渡さない
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
logged "$h" 'builder prune -f --filter until=24h' \
  && ok "12.5GB で第 2 段に入った（既定は 12.5GB 未満）" \
  || { ng "★12.5GB で第 2 段に入らなかった。**既定の上限が 12.5GB 以上です。**
  タイマーは unit で渡すので、ここが緩むと手打ちだけが緩みます"; grep prune "$h/log"; }
logged "$h" 'until=12h' \
  && { ng "★11.5GB まで落ちたのに 12h の段まで下げた。**既定の上限が 11.5GB 以下です。**
  床（1 時間）に焼きたてが 6.55 GB 載るので、下げすぎると毎回「下回れない」になります"; grep prune "$h/log"; } \
  || ok "11.5GB で止まった（既定は 11.5GB より大きい）"
rm -rf "$h"

echo "== 6e. ★上限と比べるのは共有分を除いた量"
# 2026-12-22 の検証 EC2 の実測そのまま。合計 16.69GB は上限 12GB を超えるが、
# 16.03GB はイメージとの共有分で、until をいくら下げても減らない。
h=$(newbox); sizes "$h" "108 16.69GB 658.1MB"
rc=$(run "$h" apply me)
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
logged "$h" 'until=24h' \
  && { ng "★共有分だけで上限を超えたのに第 2 段を打った（減らないのに新しいキャッシュを削る）"; grep prune "$h/log"; } \
  || ok "共有分だけの超過では第 2 段を打たない"
grep -q '^kizashi_build_cache_prune_cap_not_met 0' "$h/out/c.prom" \
  && ok "cap_not_met は 0（鳴らさない）" || { ng "★共有分で cap_not_met を立てた"; grep cap_not_met "$h/out/c.prom"; }
grep -q '^kizashi_build_cache_reclaimable_bytes 658100000' "$h/out/c.prom" \
  && grep -q '^kizashi_build_cache_bytes 16690000000' "$h/out/c.prom" \
  && ok "合計と共有分を除いた量を別の指標に出した" || { ng "指標の量がおかしい"; cat "$h/out/c.prom"; }
rm -rf "$h"
# 共有分を除いて 20GB → 24h の段で 10GB。合計は 26GB 残るが、そこで止まる。
h=$(newbox); sizes "$h" "400 36GB 20GB" "400 36GB 20GB" "200 26GB 10GB"
run "$h" apply me >/dev/null
grep -q '^kizashi_build_cache_prune_ladder_stopped_at_hours 24' "$h/out/c.prom" \
  && ok "共有分を除いた量が上限を超えれば第 2 段を打ち、下回った段で止める" \
  || { ng "★止まる段がおかしい"; grep prune "$h/log"; grep ladder "$h/out/c.prom"; }
rm -rf "$h"
# 印の下でも同じ量で決める。
h=$(newbox); sizes "$h" "108 16.69GB 658.1MB"; mark "$h" other
rc=$(run "$h" apply me)
[ "$rc" = 3 ] && ! pruned "$h" && ok "印があり、超過が共有分だけなら見送る" \
  || { ng "★印があるのに共有分の超過で剪定した（終了コード $rc）"; grep prune "$h/log"; }
rm -rf "$h"

echo "== 6f. ★共有分を除いた量を読めなければ合計で見る"
h=$(newbox); sizes "$h" "400 60GB N/A"
run "$h" apply me >/dev/null
logged "$h" 'builder prune -f --filter until=1h' \
  && grep -q '^kizashi_build_cache_prune_cap_not_met 1' "$h/out/c.prom" \
  && ok "読めないときは合計で歯止めをかけた" \
  || { ng "★読めない値を 0 と読んで歯止めを外した"; grep prune "$h/log"; cat "$h/out/c.prom"; }
rm -rf "$h"

echo "== 6. 第 2 段は上限を超えているときだけ"
h=$(newbox); sizes "$h" "194 22.42GB" "12 1GB"
run "$h" apply me >/dev/null
logged "$h" 'until=24h' \
  && { ng "★上限を下回ったのに第 2 段を打った（新しいキャッシュを削る）"; grep prune "$h/log"; } \
  || ok "下回ったので第 2 段を打っていない"
rm -rf "$h"

echo "== 7. MIN_AGE_HOURS=0 を受け付けない"
h=$(newbox); sizes "$h" "194 22.42GB"
rc=$(HOME="$h" EDR_REPO="$h/edr-platform" FAKE_DIR="$h" FAKE_LOG="$h/log" \
     MIN_AGE_HOURS=0 PATH="$h/bin:$PATH" bash "$TOOL" apply me >/dev/null 2>&1; echo $?)
[ "$rc" = 2 ] && ok "0 は終了コード 2（走行中の焼きを壊さない）" || ng "終了コード $rc（期待 2）"
pruned "$h" && ng "★MIN_AGE_HOURS=0 で prune を打った" || ok "prune を打っていない"
rm -rf "$h"

echo "== 8. ★印があっても上限超えなら第 2 段だけ打つ"
h=$(newbox); sizes "$h" "400 60GB" "100 18GB"; mark "$h" other
rc=$(MAX_USED_SPACE=20GB run "$h" apply me)   # ★上限は明示（理由は 5 の注記）
[ "$rc" = 0 ] && ok "終了コード 0（仕事をしたので 3 ではない）" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
# ★第 1 段と第 2 段の見分けは until の値で付ける。第 2 段も --filter until= を
# 使うようになったので、旗の有無では見分けられない（2026-11-24 にここで 1 回
# 誤判定した）。第 1 段は MIN_AGE_HOURS（既定 48）、第 2 段は AGE_LADDER。
logged "$h" 'until=48h' \
  && { ng "★印があるのに第 1 段（until=48h）を打った（他人の焼き直しを伸ばす）"; grep prune "$h/log"; } \
  || ok "第 1 段（until=48h）は打っていない"
logged "$h" 'builder prune -f --filter until=24h' \
  && ok "第 2 段（年齢の段）だけ打った（ディスクの歯止めは外さない）" \
  || { ng "★印があり上限超えなのに第 2 段を打っていない。**いちばん危ない時間に歯止めが無い**"; grep prune "$h/log"; }
grep -q '^kizashi_build_cache_prune_capped_under_marker 1' "$h/out/c.prom" \
  && ok "印の下で削ったことを指標に出した（黙って削らない）" \
  || { ng "印の下で削ったのに指標に出していない"; cat "$h/out/c.prom"; }
grep -q '^kizashi_build_cache_prune_skipped 0' "$h/out/c.prom" \
  && ok "見送りとしては数えていない" || ng "skipped の値がおかしい"
rm -rf "$h"

echo "== 8b. ★印あり ＋ MIN_AGE_HOURS が段の床以下でも、第 2 段は打つ"
# 2026-11-30、Codex の指摘。年齢だけ見て「第 1 段で打った段」を飛ばしていたので、
# **印があって第 1 段が走っていないのに飛ばして**いた。MIN_AGE_HOURS=1 ＋ 既定の段
# （24 12 6 3 1）では全 5 段が飛び、prune が 0 回。それでも「床まで下げても上限を
# 下回りませんでした」と出て、60GB が丸ごと残った（打っていないのに打ったと言う形）。
h=$(newbox); sizes "$h" "400 60GB"; mark "$h" other
rc=$(MIN_AGE_HOURS=1 run "$h" apply me)
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/stdout"; }
pruned "$h" \
  && ok "第 2 段を打った（年齢だけで飛ばしていない）" \
  || { ng "★印あり＋MIN_AGE_HOURS=1 で prune を 1 回も打っていない。**いちばん危ない時間に何もしない**"; grep -c prune "$h/log"; }
logged "$h" 'builder prune -f --filter until=24h' \
  && ok "段の頭（until=24h）から打った" \
  || { ng "★段の頭を飛ばした（第 1 段は走っていないので飛ばす根拠が無い）"; grep prune "$h/log"; }
logged "$h" 'until=1h' \
  && ok "床（until=1h）まで下げた" || ng "床まで下げていない"
grep -q '^kizashi_build_cache_prune_cap_not_met 1' "$h/out/c.prom" \
  && ok "下回らなかったことを指標に出した" || { ng "cap_not_met を出していない"; cat "$h/out/c.prom"; }
rm -rf "$h"

echo "== 9. AGE_LADDER の床に 0 を置けない／昇順を受け付けない"
h=$(newbox); sizes "$h" "194 22.42GB"
rc=$(HOME="$h" EDR_REPO="$h/edr-platform" FAKE_DIR="$h" FAKE_LOG="$h/log" \
     AGE_LADDER="24 12 0" PATH="$h/bin:$PATH" bash "$TOOL" apply me >/dev/null 2>&1; echo $?)
[ "$rc" = 2 ] && ok "床に 0 は終了コード 2（走行中の焼きを壊さない）" || ng "終了コード $rc（期待 2）"
rc=$(HOME="$h" EDR_REPO="$h/edr-platform" FAKE_DIR="$h" FAKE_LOG="$h/log" \
     AGE_LADDER="1 6 24" PATH="$h/bin:$PATH" bash "$TOOL" apply me >/dev/null 2>&1; echo $?)
[ "$rc" = 2 ] && ok "昇順は終了コード 2（下げていく形にならない）" || ng "終了コード $rc（期待 2）"
pruned "$h" && ng "★不正な AGE_LADDER で prune を打った" || ok "prune を打っていない"
rm -rf "$h"

echo
total=$((pass + fail))
if [ "$fail" -gt 0 ]; then
  echo "$fail 件が意図と違います（$total 件中）"
  exit 1
fi
echo "$pass 件すべて意図どおりです"
