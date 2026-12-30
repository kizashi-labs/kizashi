#!/usr/bin/env bash
# scripts/drift-textfile.sh が **NG を 1 件ずつ見分けられる**かを測る。
#
# ★**これが本体。** `kizashi_drift_ok` と `kizashi_drift_problems` のラベルは
# `check` だけなので、**同じ check の中で問題が入れ替わっても値が動かない**。
# Alertmanager から見ると同じ警報が鳴り続けているだけで、新しい通知は出ない。
#
# 実測 (2026-12-09、検証 EC2):
#
#	EDRDeployedStateDrift{check="config"} は 12-03 00:00Z から firing し続け、
#	メール通知も出ていた（累計 261 件・失敗 0）。そこへ #2347 の警報ルールが
#	12-09 01:06Z に置かれて未読込になったが、01:07Z の検査で動いたのは
#	**NG の文面の時刻だけ**で、ok も problems も警報も動かなかった。
#	14 時間、その警報は /api/v1/rules に存在しなかった。
#
# だから測りたいのは 2 つで、**向きが逆**である:
#
#	同じ問題で時刻・数・SHA だけが変わった   → **id は変わらない**（騒がない）
#	別の問題に入れ替わった                   → **id が変わる**（新しい通知が出る）
#
# 偽の検査スクリプトを `$here` に置いて `drift-textfile.sh` に読ませるので、
# **本物の docker にも検証 EC2 にも触らない**。
#
# ★指標の判定は行頭固定（`^kizashi_…`）にすること。textfile には `# HELP …` の
# 注記が入るので、固定しないと注記に当たって値を測らずに通る。
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; root="$(cd "$here/../.." && pwd)"

pass=0; fail=0
ok() { pass=$((pass+1)); echo "  ok   $1"; }
ng() { fail=$((fail+1)); echo "  NG   $1"; }

# ── 偽の検査スクリプト 4 本を置いた使い捨ての scripts/ を建てる ─────────────
# drift-textfile.sh は自分の隣の 4 本を呼ぶので、隣ごと作る。
newbox() {
  local h; h=$(mktemp -d)
  cp "$root/scripts/drift-textfile.sh" "$h/"
  for t in config-drift service-build-drift bind-mount-drift agent-rest-auth-drift; do
    cat >"$h/$t.sh" <<'FAKE'
#!/usr/bin/env bash
f="$FAKE_DIR/$(basename "$0" .sh).out"
[ -f "$f" ] || { echo "OK  何も問題はありません"; exit 0; }
cat "$f"
exit "$(cat "$FAKE_DIR/$(basename "$0" .sh).rc" 2>/dev/null || echo 1)"
FAKE
    chmod +x "$h/$t.sh"
  done
  mkdir -p "$h/fake"
  printf '%s' "$h"
}
run() {  # run <box>  → 指標を <box>/out.prom へ
  local h="$1"
  FAKE_DIR="$h/fake" DRIFT_PACE_SEC=0 bash "$h/drift-textfile.sh" "$h/out.prom" >"$h/stdout" 2>&1
}
ids() { grep -oE '^kizashi_drift_problem\{check="[a-z]+",id="[0-9a-f]+"\} 1$' "$1/out.prom" \
          | sed -E 's/.*id="([0-9a-f]+)".*/\1/' | sort; }

echo "scripts/drift-textfile.sh（問題ごとの見分け）"

# ── 1. NG が無ければ系列も出ない ─────────────────────────────────────────
b=$(newbox); run "$b"
grep -q '^kizashi_drift_problem{' "$b/out.prom" && ng "1 問題が無いのに系列を出した" || ok "1 問題が無ければ系列も無い"
grep -q '^kizashi_drift_ok{check="config"} 1$' "$b/out.prom" && ok "1 ok=1 は従来どおり" || ng "1 ok が 1 でない"
rm -rf "$b"

# ── 2. NG 1 件で id が 1 つ出る ──────────────────────────────────────────
b=$(newbox)
printf 'NG  設定ファイルが、Prometheus が最後に読み込んだ後に変わっています（2026-12-08T12:51:00Z に読込、2026-12-09T01:06:00Z に更新）\n' > "$b/fake/config-drift.out"
run "$b"
n=$(ids "$b" | wc -l)
[ "$n" = 1 ] && ok "2 NG 1 件で id が 1 つ" || ng "2 id が $n 件（1 のはず）"
grep -q '^kizashi_drift_problem{check="config",id="[0-9a-f]\{8\}"} 1$' "$b/out.prom" \
  && ok "2 check と id のラベルが付く" || { ng "2 ラベルの形が違う"; grep '^kizashi_drift_problem' "$b/out.prom"; }
grep -q '問題の id=' "$b/stdout" && ok "2 journal にも id と文面を出す" || ng "2 journal に id が出ない"
# ★**journal の行は正しい UTF-8 であること。** 以前は `cut -c1-70` で切り詰めて
# いたが、`cut -c` は（GNU でも）**バイト単位**なので日本語の NG 文が多バイト文字の
# 途中で切れ、journald がその行を `[107B blob data]` と出して**読めなくなっていた**
# （2026-12-10、#2393 を検証 EC2 へ入れた直後に実測）。id は textfile に出ているので
# 壊れて見えず、**文面を引くための行だけが消える**。
if iconv -f UTF-8 -t UTF-8 "$b/stdout" >/dev/null 2>&1; then
  ok "2 journal の行が正しい UTF-8（切り詰めで多バイト文字を割らない）"
else
  ng "2 journal の行が不正な UTF-8（journald が blob data にする）"
fi
# ★照合は **`問題の id=` の行だけ**に絞ること。道具自身の出力も同じ stdout に
# 入るので、全体を grep すると**切り詰められた自分の行ではなく道具の行に当たって
# 通ってしまう**（この検査を書いた直後に 1 回踏んだ）。
grep '問題の id=' "$b/stdout" | grep -q '読み込んだ後に変わっています' \
  && ok "2 journal に NG の文面がそのまま出る" || ng "2 journal の文面が切れている"
id_before=$(ids "$b"); rm -rf "$b"

# ── 3. ★同じ問題で時刻だけ変わっても id は変わらない ──────────────────────
# 2026-12-09 に実際に起きた形。ここが変わると、直っていないのに「直った・新しく
# 壊れた」と読める系列になり、毎時 id が入れ替わって警報が意味を失う。
b=$(newbox)
printf 'NG  設定ファイルが、Prometheus が最後に読み込んだ後に変わっています（2026-12-09T15:51:29Z に読込、2026-12-10T09:03:25Z に更新）\n' > "$b/fake/config-drift.out"
run "$b"
[ "$(ids "$b")" = "$id_before" ] && ok "3 ★時刻が変わっても id は同じ" \
  || ng "3 ★時刻で id が変わった（$id_before → $(ids "$b")）"
rm -rf "$b"

# ── 3b. 数や SHA が変わっても同じ（作業ツリーの遅れの NG がこれ） ───────────
b=$(newbox)
printf 'NG  作業ツリー 713d135ed が main から 209 コミット遅れています\n' > "$b/fake/config-drift.out"
run "$b"; id_lag=$(ids "$b"); rm -rf "$b"
b=$(newbox)
printf 'NG  作業ツリー 56f39e23a が main から 12 コミット遅れています\n' > "$b/fake/config-drift.out"
run "$b"
[ "$(ids "$b")" = "$id_lag" ] && ok "3b SHA と数が変わっても id は同じ" \
  || ng "3b SHA/数で id が変わった（$id_lag → $(ids "$b")）"
rm -rf "$b"

# ── 4. ★別の問題に入れ替われば id が変わる ────────────────────────────────
# これが 12-09 に測れなかったもの。ok も problems も 1 のまま動かないので、
# **id だけが「新しく壊れた」を運ぶ。**
b=$(newbox)
printf 'NG  api が読むルールパックが作業ツリーと違います\n' > "$b/fake/config-drift.out"
run "$b"
[ "$(ids "$b")" != "$id_before" ] && ok "4 ★別の問題なら id が変わる" || ng "4 ★別の問題でも id が同じ"
grep -q '^kizashi_drift_problems{check="config"} 1$' "$b/out.prom" \
  && ok "4 problems は 1 のまま（入れ替わりを出さない）" || ng "4 problems の値が違う"
rm -rf "$b"

# ── 5. NG が 2 件なら id も 2 つ。同じ文面が 2 行なら 1 つ ──────────────────
b=$(newbox)
printf 'NG  ひとつめ\nNG  ふたつめ\n' > "$b/fake/config-drift.out"
run "$b"
[ "$(ids "$b" | wc -l)" = 2 ] && ok "5 NG 2 件で id が 2 つ" || ng "5 id が $(ids "$b" | wc -l) 件"
rm -rf "$b"
b=$(newbox)
printf 'NG  おなじ\nNG  おなじ\n' > "$b/fake/config-drift.out"
run "$b"
[ "$(ids "$b" | wc -l)" = 1 ] && ok "5 同じ文面は 1 系列にまとめる" || ng "5 同じ文面で $(ids "$b" | wc -l) 系列"
rm -rf "$b"

# ── 6. check ごとに別の系列になる ────────────────────────────────────────
b=$(newbox)
printf 'NG  おなじ文面\n' > "$b/fake/config-drift.out"
printf 'NG  おなじ文面\n' > "$b/fake/service-build-drift.out"
run "$b"
c=$(grep -c '^kizashi_drift_problem{check="config"' "$b/out.prom")
d=$(grep -c '^kizashi_drift_problem{check="build"' "$b/out.prom")
{ [ "$c" = 1 ] && [ "$d" = 1 ]; } && ok "6 check ごとに系列が出る" || ng "6 config=$c build=$d（各 1 のはず）"
rm -rf "$b"

# ── 7. 道具が落ちた（NG 行が無いのに終了コードが 0 でない）も 1 件として出す ──
# 黙って 0 件になると、「問題なし」と見分けが付かない。
b=$(newbox)
printf 'とちゅうで落ちました\n' > "$b/fake/config-drift.out"
printf '2\n' > "$b/fake/config-drift.rc"
run "$b"
[ "$(ids "$b" | wc -l)" = 1 ] && ok "7 落ちた道具も 1 件として出す" || ng "7 落ちたのに id が $(ids "$b" | wc -l) 件"
grep -q '^kizashi_drift_ok{check="config"} 0$' "$b/out.prom" && ok "7 ok=0 は従来どおり" || ng "7 ok が 0 でない"
rm -rf "$b"

echo
total=$((pass + fail))
if [ "$fail" -gt 0 ]; then
  echo "$fail 件が意図と違います（$total 件中）"
  exit 1
fi
echo "$pass 件すべて意図どおりです"
