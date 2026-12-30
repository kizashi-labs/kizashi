#!/usr/bin/env bash
# scripts/release/publish-remote.sh が、終わるときに**自分の印だけ**を外すかを測る。
#
# 使い捨ての HOME（~/edr-platform を git init した箱のまね）を建てるので、
# 本物の検証 EC2 にも手元のリポジトリにも触らない。本体は ~/prep-<版> が無いので
# 早い段階で終了コード 2 で抜ける —— **途中で抜けても印が外れるか**を見るのに
# ちょうどよい（成功の経路は docker と sudo が要るので、ここでは測らない）。
#
# 背景: release.sh publish は手元で印を取って外していたので、手元のプロセスが
# 殺されると印が期限（2 時間）まで残った。外すのを本体（箱の上）の EXIT に移した。
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; root="$(cd "$here/../.." && pwd)"
REMOTE="$root/scripts/release/publish-remote.sh"
VM="$root/scripts/verify-marker.sh"
VM64="$(base64 -w0 "$VM" 2>/dev/null || base64 "$VM" | tr -d '\n')"

pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  ok   $1"; }
ng()  { fail=$((fail+1)); echo "  NG   $1"; }

newbox() {
  local h; h=$(mktemp -d)
  mkdir -p "$h/edr-platform"
  git -C "$h/edr-platform" init -q
  echo "$h"
}
mark() { HOME="$1" bash "$VM" claim "$2" "試験" >/dev/null 2>&1; }
held() { [ -s "$1/edr-platform/.verify-in-progress" ]; }
run() { local h="$1"; shift; HOME="$h" bash "$REMOTE" "$@" >/dev/null 2>&1; echo $?; }

echo "== 1. 自分の印は、本体が途中で抜けても外れる"
h=$(newbox); mark "$h" me
rc=$(run "$h" 9.9.9 me e30= e30= "$VM64")
[ "$rc" = 2 ] && ok "本体は ~/prep-9.9.9 が無いので 2 で抜けた" || ng "終了コード $rc（期待 2）"
held "$h" && ng "印が残っている（EXIT で外していない）" || ok "印は外れた"
rm -rf "$h"

echo "== 2. 他人の印は外さない"
h=$(newbox); mark "$h" other
rc=$(run "$h" 9.9.9 me e30= e30= "$VM64")
[ "$rc" = 2 ] && ok "本体は 2 で抜けた（印の外しに失敗しても終了コードは変えない）" || ng "終了コード $rc（期待 2）"
held "$h" && ok "他人の印は残っている" || ng "他人の印を消した"
rm -rf "$h"

echo "== 3. 5 つ目の引数が無ければ、印には触らない（旧い呼び出し側）"
h=$(newbox); mark "$h" me
rc=$(run "$h" 9.9.9 me e30= e30=)
[ "$rc" = 2 ] && ok "本体は 2 で抜けた" || ng "終了コード $rc（期待 2）"
held "$h" && ok "印は残っている（外すのは呼び出し側）" || ng "引数が無いのに印を外した"
rm -rf "$h"

echo "== 4. 外す道具を /tmp に置いて実行しない（自分の EDR の World-Writable 規則を鳴らす）"
# 道具の代わりに「自分が置かれた場所を書き残す」だけの台本を渡す。
h=$(newbox)
SPY64="$(printf '%s
' '#!/bin/bash' 'echo "$0" > "$HOME/spy-path"' | base64 -w0 2>/dev/null || printf '%s
' '#!/bin/bash' 'echo "$0" > "$HOME/spy-path"' | base64 | tr -d '
')"
rc=$(run "$h" 9.9.9 me e30= e30= "$SPY64")
where=$(cat "$h/spy-path" 2>/dev/null || true)
case "$where" in
  "$h/.ssm-run/"*) ok "道具はホームの .ssm-run に置いて実行した" ;;
  "") ng "道具が実行されていない" ;;
  *) ng "道具を $where で実行した（ホームの .ssm-run ではない）" ;;
esac
left=$(ls -A "$h/.ssm-run" 2>/dev/null | wc -l)
[ "$left" -eq 0 ] && ok "置いた道具は消した" || ng ".ssm-run に $left 件残った"
rm -rf "$h"

echo "== 5. 印が無くても本体の終了コードは変わらない"
h=$(newbox)
rc=$(run "$h" 9.9.9 me e30= e30= "$VM64")
[ "$rc" = 2 ] && ok "終了コード 2 のまま" || ng "終了コード $rc（期待 2）"
rm -rf "$h"

total=$((pass+fail))
if [ "$fail" -eq 0 ]; then
  echo "$total 件すべて意図どおりです"
  exit 0
fi
echo "$fail / $total 件が意図と違います"
exit 1
