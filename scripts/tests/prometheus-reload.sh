#!/usr/bin/env bash
# scripts/prometheus-reload.sh が、**直せない場合に打たず**、**どの出口でも指標を
# 書く**かを測る。
#
# 偽の docker と edr-change を PATH に置くので、**本物の docker にも検証 EC2 にも
# 触らない**（偽物は呼ばれた引数をそのまま記録するだけ）。使い捨ての作業ツリーを
# 建てて印やファイルを置く。
#
# 固定したい性質:
#   1. 既定（check）は打たない。**それでも指標は書く**
#   2. apply には名乗りが要る
#   3. 印があれば apply を見送る。**それでも指標を書き、skipped を 1 にする**
#   4. 読込がファイルより新しい（揃っている）なら打たない。needed=0
#   5. ファイルが新しければ apply で打ち、据わったら done=1 / needed=0 に戻す
#   6. ★**中身がホストと違えば打たない**（reload では直らない）。restart_required=1
#   7. ★**直近の読み込みが失敗していれば打たない**（同じところで落ちる）。failed=1
#   8. 打ったのに据わらなければ failed=1（done は立てない）
#   9. 据わった後にだけ edr-change に記録を書く
#  10. コンテナが読めなければ unreadable=1
#
# ★**6 と 7 が本体である。** 「ずれている → とにかく reload」にすると、
# ファイル単体 bind mount の古い inode を掴んでいる場合に**同じ古い中身を読み
# 直すだけ**で、直ったように見えて直らない（2026-11-12 実測）。設定が壊れている
# 場合も、毎時打ち続けて journal を埋めるだけになる。
#
# ★**指標の判定は必ず行頭固定（grep -q '^kizashi_…'）にすること。**
# textfile には `# HELP kizashi_prom_reload_skipped 1 if this run stood down…`
# のような注記が入る。固定しないと**注記の方に当たって、値を一度も測らずに通る**
# （2026-11-24 にビルドキャッシュ側で 3 件がこれで空振りした）。
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; root="$(cd "$here/../.." && pwd)"
TOOL="$root/scripts/prometheus-reload.sh"

pass=0; fail=0
ok() { pass=$((pass+1)); echo "  ok   $1"; }
ng() { fail=$((fail+1)); echo "  NG   $1"; }

# ── 偽の docker と edr-change ────────────────────────────────────────────
# 偽 docker が返すものは $FAKE_DIR のファイルで決める:
#   cfg_sha    コンテナの中の prometheus.yml の sha256（ホスト側は本物を測る）
#   rules_sha  コンテナの中の警報ルールの一覧（ホスト側は本物を測る）
#   reload_ok  prometheus_config_last_reload_successful の値
#   reload_ts  読み込みの時刻（/-/reload を打つと after_ts に差し替わる）
#   after_ts   打った後に返す時刻（空なら変わらない = 据わらない）
#   newest     ファイルの mtime（stat の返り）
#   inspect_ok 0 以外なら docker inspect が失敗する
newbox() {
  local h; h=$(mktemp -d)
  mkdir -p "$h/tree/deploy/prometheus/config" "$h/tree/deploy/prometheus/rules" "$h/bin" "$h/out" "$h/fake"
  : >"$h/log"
  printf 'global: {}\n'            > "$h/tree/deploy/prometheus/config/prometheus.yml"
  printf 'groups: []\n'            > "$h/tree/deploy/prometheus/rules/a.yml"
  printf 'x\n'                     > "$h/tree/docker-compose.yml"
  # 既定は「揃っている」: コンテナの中身 = ホストの中身、読込はファイルより新しい
  HOST_CFG=$(sha256sum "$h/tree/deploy/prometheus/config/prometheus.yml" | cut -d' ' -f1)
  HOST_RULES=$(cd "$h/tree/deploy/prometheus/rules" && find . -type f -name '*.yml' | sort | xargs -r sha256sum)
  printf '%s\n' "$HOST_CFG"   > "$h/fake/cfg_sha"
  printf '%s\n' "$HOST_RULES" > "$h/fake/rules_sha"
  printf '1\n'      > "$h/fake/reload_ok"
  printf '2000\n'   > "$h/fake/reload_ts"
  printf '1000\n'   > "$h/fake/newest"
  : >"$h/fake/after_ts"
  printf '0\n'      > "$h/fake/inspect_ok"

  cat >"$h/bin/docker" <<'FAKE'
#!/usr/bin/env bash
printf 'docker %s\n' "$*" >> "$FAKE_LOG"
case "${1:-}" in
  inspect) exit "$(cat "$FAKE_DIR/inspect_ok")" ;;
  exec)
    shift 2   # exec <container>
    all="$*"
    # ★並び順が効く。ルールの一覧を取る呼びは
    #   `cd /etc/prometheus/rules && find . -type f … | xargs sha256sum`
    # なので、**`*sha256sum*` を先に置くと設定側の答えを返してしまう**（最初に
    # 書いたときそうなって、全部の経路が restart_required に落ちた）。
    # 絞りの狭い方から見ること。
    case "$all" in
      *"/-/reload"*)
        a=$(cat "$FAKE_DIR/after_ts")
        [ -n "$a" ] && printf '%s\n' "$a" > "$FAKE_DIR/reload_ts"
        exit 0 ;;
      *"/api/v1/rules"*) echo '{"data":{"groups":[{"interval":15}]}}'; exit 0 ;;
      *"/metrics"*)
        echo "prometheus_config_last_reload_successful $(cat "$FAKE_DIR/reload_ok")"
        # ★reload_ts が空なら**系列そのものを出さない**。値だけ空にすると awk の
        # `printf "%d"` が 0 を作ってしまい、**「空文字列になる経路」を一度も
        # 通らない**（この試験を書いたとき実際にそうなって、守りを外しても緑だった）。
        ts=$(cat "$FAKE_DIR/reload_ts")
        [ -n "$ts" ] && echo "prometheus_config_last_reload_success_timestamp_seconds $ts"
        exit 0 ;;
      *"stat -c"*)        cat "$FAKE_DIR/newest"; exit 0 ;;
      *"for p in"*)       echo /etc/prometheus/config/prometheus.yml; exit 0 ;;
      *"find . -type f"*) cat "$FAKE_DIR/rules_sha"; exit 0 ;;   # sha256sum より先
      *sha256sum*)        cat "$FAKE_DIR/cfg_sha"; exit 0 ;;
    esac
    exit 0 ;;
esac
exit 0
FAKE
  cat >"$h/bin/edr-change" <<'FAKE'
#!/usr/bin/env bash
printf 'edr-change %s\n' "$*" >> "$FAKE_LOG"
FAKE
  chmod +x "$h/bin/docker" "$h/bin/edr-change"
  printf '%s' "$h"
}

run() {  # run <box> <引数…>
  local h="$1"; shift
  FAKE_DIR="$h/fake" FAKE_LOG="$h/log" \
  EDR_REPO="$h/tree" EDR_PROM_RELOAD_OUT="$h/out/m.prom" \
  PATH="$h/bin:$PATH" bash "$TOOL" "$@" >"$h/stdout" 2>"$h/stderr"
  echo $?
}
m()   { grep -q "^kizashi_prom_reload_$1 $2\$" "$3/out/m.prom"; }   # 行頭固定
hit() { grep -q "$1" "$2/log"; }
# ★**値の無い行が 1 行あると、node-exporter はファイルを丸ごと捨てる。** 同じ走行で
# 書いた unreadable=1 も走行時刻も届かない（Codex の指摘、2026-12-10）。
valid() { ! grep -Eq '^kizashi_[a-z_]+[[:space:]]*$' "$1/out/m.prom"; }

echo "scripts/prometheus-reload.sh"

# ── 1. 既定（check）は打たない。それでも指標は書く ──────────────────────
b=$(newbox); printf '5000\n' > "$b/fake/newest"   # ファイルが読込より新しい
rc=$(run "$b")
[ "$rc" = 0 ] && ok "1 check は 0 で終わる" || ng "1 check の終了コードが $rc"
[ -s "$b/out/m.prom" ] && ok "1 check でも指標を書く" || ng "1 check が指標を書かない"
m needed 1 "$b" && ok "1 needed=1 を立てる" || ng "1 needed が 1 でない"
m done 0 "$b" && ok "1 done=0（打っていない）" || ng "1 done が 0 でない"
hit '/-/reload' "$b" && ng "1 check で reload を打った" || ok "1 check では reload を打たない"

# ── 2. apply には名乗りが要る ───────────────────────────────────────────
b=$(newbox); rc=$(run "$b" apply)
[ "$rc" != 0 ] && ok "2 名乗り無しの apply は失敗する" || ng "2 名乗り無しでも通った"

# ── 3. 印があれば見送る。指標は書き、skipped=1 ────────────────────────────
b=$(newbox); printf '5000\n' > "$b/fake/newest"
printf 'someone-else 測定中\n' > "$b/tree/.verify-in-progress"
rc=$(run "$b" apply tester)
[ "$rc" = 3 ] && ok "3 印があれば 3 で抜ける" || ng "3 終了コードが $rc（3 のはず）"
m skipped 1 "$b" && ok "3 skipped=1" || ng "3 skipped が 1 でない"
[ -s "$b/out/m.prom" ] && ok "3 見送りでも指標を書く" || ng "3 見送りで指標が無い"
hit '/-/reload' "$b" && ng "3 印があるのに打った" || ok "3 印があれば打たない"
# ★**ここが本体。** 印の確認を先に置くと、見送った走行が `needed=0` を書いてしまい、
# 印が置き忘れられているあいだ **ConfigStale の pending が毎時解除されて永久に
# 鳴らない**（Codex の指摘、2026-12-10）。測り終えてから見送ること。
m needed 1 "$b" && ok "3 ★見送っても、測った needed は出す" || ng "3 ★見送りが needed を 0 にした（警報が鳴かなくなる）"

# ── 4. 揃っていれば打たない。needed=0 ───────────────────────────────────
b=$(newbox); rc=$(run "$b" apply tester)
[ "$rc" = 0 ] && ok "4 揃っていれば 0" || ng "4 終了コードが $rc"
m needed 0 "$b" && ok "4 needed=0" || ng "4 needed が 0 でない"
hit '/-/reload' "$b" && ng "4 揃っているのに打った" || ok "4 揃っていれば打たない"

# ── 5. ファイルが新しければ打ち、据われば done=1 / needed=0 ────────────────
b=$(newbox); printf '5000\n' > "$b/fake/newest"; printf '6000\n' > "$b/fake/after_ts"
rc=$(run "$b" apply tester)
[ "$rc" = 0 ] && ok "5 打って据われば 0" || ng "5 終了コードが $rc"
hit '/-/reload' "$b" && ok "5 reload を打つ" || ng "5 reload を打っていない"
m done 1 "$b" && ok "5 done=1" || ng "5 done が 1 でない"
m needed 0 "$b" && ok "5 据わったので needed=0 に戻す" || ng "5 needed が 0 に戻らない"

# ── 6. 中身がホストと違えば打たない。restart_required=1 ───────────────────
# ★これが本体。reload は同じ古い中身を読み直すだけなので直らない。
b=$(newbox); printf '5000\n' > "$b/fake/newest"
printf 'deadbeef  /etc/prometheus/config/prometheus.yml\n' > "$b/fake/cfg_sha"
rc=$(run "$b" apply tester)
[ "$rc" = 1 ] && ok "6 中身が違えば 1 で抜ける" || ng "6 終了コードが $rc（1 のはず）"
m restart_required 1 "$b" && ok "6 restart_required=1" || ng "6 restart_required が 1 でない"
hit '/-/reload' "$b" && ng "6 中身が違うのに打った" || ok "6 中身が違えば打たない"
grep -q 'restart' "$b/stdout" && ok "6 再起動の手順を出す" || ng "6 再起動の手順が出ない"

# ── 6b. ルールだけ違う場合も同じ（config だけ見て通さない） ────────────────
b=$(newbox); printf '5000\n' > "$b/fake/newest"
printf 'deadbeef  ./a.yml\n' > "$b/fake/rules_sha"
rc=$(run "$b" apply tester)
m restart_required 1 "$b" && ok "6b ルールだけ違っても restart_required=1" || ng "6b ルールの違いを見ていない"
hit '/-/reload' "$b" && ng "6b ルールが違うのに打った" || ok "6b ルールが違えば打たない"

# ── 7. 直近の読み込みが失敗していれば打たない。failed=1 ───────────────────
b=$(newbox); printf '5000\n' > "$b/fake/newest"; printf '0\n' > "$b/fake/reload_ok"
rc=$(run "$b" apply tester)
[ "$rc" = 1 ] && ok "7 読み込みが失敗していれば 1" || ng "7 終了コードが $rc"
m failed 1 "$b" && ok "7 failed=1" || ng "7 failed が 1 でない"
hit '/-/reload' "$b" && ng "7 壊れた設定にもう一度打った" || ok "7 壊れていれば打たない"

# ── 8. 打ったのに据わらなければ failed=1、done は立てない ─────────────────
b=$(newbox); printf '5000\n' > "$b/fake/newest"; : > "$b/fake/after_ts"   # 時刻が進まない
rc=$(run "$b" apply tester)
[ "$rc" = 1 ] && ok "8 据わらなければ 1" || ng "8 終了コードが $rc"
m failed 1 "$b" && ok "8 failed=1" || ng "8 failed が 1 でない"
m done 0 "$b" && ok "8 done は立てない" || ng "8 据わっていないのに done を立てた"

# ── 9. 据わった後にだけ記録を書く ──────────────────────────────────────
b=$(newbox); printf '5000\n' > "$b/fake/newest"; printf '6000\n' > "$b/fake/after_ts"
run "$b" apply tester >/dev/null
hit 'edr-change add' "$b" && ok "9 据われば記録を書く" || ng "9 記録を書いていない"
grep -q 'edr-change.*by tester' "$b/log" && ok "9 名乗りを記録に残す" || ng "9 名乗りが記録に無い"
b=$(newbox); printf '5000\n' > "$b/fake/newest"; : > "$b/fake/after_ts"
run "$b" apply tester >/dev/null
hit 'edr-change add' "$b" && ng "9 据わっていないのに記録を書いた" || ok "9 据わらなければ記録を書かない"
b=$(newbox); printf '5000\n' > "$b/fake/newest"
printf 'deadbeef  x\n' > "$b/fake/cfg_sha"
run "$b" apply tester >/dev/null
hit 'edr-change add' "$b" && ng "9 打っていないのに記録を書いた" || ok "9 打たなければ記録を書かない"

# ── 10. コンテナが読めなければ unreadable=1 ──────────────────────────────
b=$(newbox); printf '1\n' > "$b/fake/inspect_ok"
rc=$(run "$b" apply tester)
[ "$rc" = 1 ] && ok "10 読めなければ 1" || ng "10 終了コードが $rc"
m unreadable 1 "$b" && ok "10 unreadable=1" || ng "10 unreadable が 1 でない"
[ -s "$b/out/m.prom" ] && ok "10 読めなくても指標を書く" || ng "10 読めないと指標が無い"

# ── 11. 読込の時刻が読めなくても、textfile は有効なまま ────────────────────
# ★`read_state` の awk は系列が無ければ**何も出さない**ので reload_ts が空になる。
# 空のまま書くと `kizashi_prom_reload_config_timestamp_seconds ` という**値の無い
# 行**になり、node-exporter はファイルを丸ごと捨てる —— 同じ走行の unreadable=1 も
# 走行時刻も届かず、「読めなかった」と「走っていない」が区別できなくなる。
b=$(newbox); : > "$b/fake/reload_ts"   # /metrics に読込時刻の系列が無い
rc=$(run "$b" apply tester)
[ "$rc" = 1 ] && ok "11 読込時刻が読めなければ 1" || ng "11 終了コードが $rc"
valid "$b" && ok "11 ★値の無い行を書かない" || { ng "11 ★値の無い行がある（node-exporter が丸ごと捨てる）"; grep -n '^kizashi_' "$b/out/m.prom"; }
m config_timestamp_seconds 0 "$b" && ok "11 読めなければ 0 を出す" || ng "11 config_timestamp_seconds が 0 でない"
m unreadable 1 "$b" && ok "11 unreadable=1 も同じファイルで届く" || ng "11 unreadable が 1 でない"

# ── 12. check は印を見ない（打たないので見送る必要がない） ──────────────────
b=$(newbox); printf '5000\n' > "$b/fake/newest"
printf 'someone-else 測定中\n' > "$b/tree/.verify-in-progress"
rc=$(run "$b")
[ "$rc" = 0 ] && ok "12 check は印があっても 0 で測る" || ng "12 終了コードが $rc"
m skipped 0 "$b" && ok "12 check は見送りを立てない" || ng "12 check で skipped を立てた"
m needed 1 "$b" && ok "12 check は印があっても needed を出す" || ng "12 needed が 1 でない"

echo
total=$((pass + fail))
if [ "$fail" -gt 0 ]; then
  echo "$fail 件が意図と違います（$total 件中）"
  exit 1
fi
echo "$pass 件すべて意図どおりです"
