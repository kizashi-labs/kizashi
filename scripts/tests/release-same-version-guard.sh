#!/usr/bin/env bash
# 同じ版番号の一式を 2 つのセッションが組んだとき、互いを消さないか・別の中身を
# 配らないかを測る（scripts/release/prepare-remote.sh と publish-remote.sh）。
#
# 使い捨ての HOME（~/edr-platform を、使い捨ての origin から clone した箱のまね）を
# 建て、docker は PATH の偽物に差し替える。**本物の検証 EC2 にも手元のリポジトリにも
# 触らない。** 焼き（docker build）の手前で偽の docker が止めるので、測るのは
# 「焼く前に ~/prep-<版> を取れるか・断るか」と「publish が差し替えの前に止まるか」。
# 成功の経路（焼き・sudo install・api の再起動）は測らない。
#
# 背景: prepare-remote.sh は ~/prep-<版> を rm -rf していたので、同じ版を 2 つの
# セッションが組むと後の方が先の一式を消した。publish は同じ版番号の別の中身を
# 止めなかった（2026-11-20 の 1.4.50。CLAUDE.md「同じ版番号を 2 つのセッションが
# 別々に組める」）。
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; root="$(cd "$here/../.." && pwd)"
PREP="$root/scripts/release/prepare-remote.sh"
PUB="$root/scripts/release/publish-remote.sh"
VM="$root/scripts/verify-marker.sh"
b64() { base64 -w0 "$@" 2>/dev/null || base64 "$@" | tr -d '\n'; }
VM64="$(b64 "$VM")"
VER=9.9.9
ME="me-$$"; OTHER="other-$$"

pass=0; fail=0
ok()  { pass=$((pass+1)); echo "  ok   $1"; }
ng()  { fail=$((fail+1)); echo "  NG   $1"; }

G() { git -c core.autocrlf=false -c user.name=t -c user.email=t@example.invalid -c init.defaultBranch=main "$@"; }

# 箱を建てる。main に server/VERSION=$VER のコミットを 2 つ（SHA1・SHA2）置く。
newbox() {
  local h; h=$(mktemp -d)
  G init -q --bare "$h/origin.git"
  G init -q "$h/seed"
  mkdir -p "$h/seed/server"; echo "$VER" > "$h/seed/server/VERSION"
  G -C "$h/seed" add -A; G -C "$h/seed" commit -qm one
  echo x > "$h/seed/x"; G -C "$h/seed" add -A; G -C "$h/seed" commit -qm two
  G -C "$h/seed" push -q "$h/origin.git" HEAD:refs/heads/main
  G clone -q "$h/origin.git" "$h/edr-platform"
  # 偽の docker: 引数を書き残し、STUB_RC で抜ける（既定 99 = 焼きの手前で止める）
  mkdir -p "$h/bin"
  cat > "$h/bin/docker" <<'EOF'
#!/bin/bash
echo "$*" >> "$HOME/docker.log"
exit "${STUB_RC:-99}"
EOF
  chmod +x "$h/bin/docker"
  echo "$h"
}
sha() { git -C "$1/edr-platform" rev-parse "origin/main$2"; }
prep() { # prep <箱> <名乗り> <SHA> [理由]
  local h="$1"; shift
  HOME="$h" PATH="$h/bin:$PATH" bash "$PREP" "$VER" "$2" "notes" "$1" ${3:+"$3"} > "$h/out" 2>&1; echo $?
}
P() { echo "$1/prep-$VER"; }
owner() { cat "$(P "$1")/.prepared-by" 2>/dev/null; }

echo "== 1. 何も無ければ取る（持ち主を記録してから焼きへ進む）"
h=$(newbox); s1=$(sha "$h" "~1")
rc=$(prep "$h" "$ME" "$s1")
[ "$rc" = 99 ] && ok "焼き（偽の docker）まで進んだ" || { ng "終了コード $rc（期待 99）"; cat "$h/out"; }
case "$(owner "$h")" in "by=$ME sha=$s1 at="*) ok "持ち主を記録した" ;; *) ng "持ち主の記録: '$(owner "$h")'" ;; esac
grep -q '^build' "$h/docker.log" && ok "docker build が呼ばれた" || ng "docker build が呼ばれていない"

echo "== 2. 別のセッションが同じ版を組みに来たら断る。先の一式は消さない"
echo "先の一式" > "$(P "$h")/edr-agent-linux-amd64"
rc=$(prep "$h" "$OTHER" "$s1")
[ "$rc" = 3 ] && ok "終了コード 3 で断った" || ng "終了コード $rc（期待 3）"
[ -f "$(P "$h")/edr-agent-linux-amd64" ] && ok "先の一式は残っている" || ng "先の一式を消した"
grep -q "$ME" "$h/out" && ok "前の持ち主を名指しした" || ng "前の持ち主が出ていない"
[ "$(wc -l < "$h/docker.log")" = 1 ] && ok "焼かずに断った" || ng "断る前に docker を呼んだ"

echo "== 3. 自分が同じ SHA で組みかけたものなら流し直せる（消さずに脇へ退ける）"
rc=$(prep "$h" "$ME" "$s1")
[ "$rc" = 99 ] && ok "焼きまで進んだ" || { ng "終了コード $rc（期待 99）"; cat "$h/out"; }
aside=$(ls -d "$h"/prep-$VER.aside-* 2>/dev/null | head -1)
[ -n "$aside" ] && [ -f "$aside/edr-agent-linux-amd64" ] && ok "前の一式は $(basename "$aside") に残した" || ng "前の一式が残っていない"

echo "== 4. 同じ名乗りでも別の SHA なら断る（名乗りは使い回されうる）"
s2=$(sha "$h" "")
rc=$(prep "$h" "$ME" "$s2")
[ "$rc" = 3 ] && ok "終了コード 3 で断った" || ng "終了コード $rc（期待 3）"

echo "== 5. 理由を渡せば置き換える（それでも消さない）"
n0=$(ls -d "$h"/prep-$VER.aside-* | wc -l)
sleep 1   # 退け先の名前は秒の時刻。3. と同じ秒に当てない
rc=$(prep "$h" "$OTHER" "$s2" "持ち主に確認済み")
[ "$rc" = 99 ] && ok "焼きまで進んだ" || { ng "終了コード $rc（期待 99）"; cat "$h/out"; }
n1=$(ls -d "$h"/prep-$VER.aside-* | wc -l)
[ "$n1" -gt "$n0" ] && ok "前の一式を脇へ退けた" || ng "退けた一式が増えていない（$n0 → $n1）"
case "$(owner "$h")" in "by=$OTHER sha=$s2 at="*) ok "持ち主が書き換わった" ;; *) ng "持ち主の記録: '$(owner "$h")'" ;; esac
grep -q "持ち主に確認済み" "$h/out" && ok "理由を出した" || ng "理由が出ていない"
rm -rf "$h"

echo "== 6. この仕組みより前の一式（持ち主の記録なし）も消さない"
h=$(newbox); s1=$(sha "$h" "~1")
mkdir -p "$(P "$h")"; echo old > "$(P "$h")/edr-agent-linux-amd64"
rc=$(prep "$h" "$ME" "$s1")
[ "$rc" = 3 ] && ok "終了コード 3 で断った" || ng "終了コード $rc（期待 3）"
[ -f "$(P "$h")/edr-agent-linux-amd64" ] && ok "前の一式は残っている" || ng "前の一式を消した"
rm -rf "$h"

# ─── publish ──────────────────────────────────────────────────────────
pub() { # pub <箱> <一覧> <署名> [STUB_RC]
  local h="$1"
  HOME="$h" PATH="$h/bin:$PATH" RELEASE_DIST_DIR="$h/dist" STUB_RC="${4:-99}" \
    bash "$PUB" "$VER" "$ME" "$(printf '%s' "$2" | b64)" "$(printf '%s' "$3" | b64)" "$VM64" > "$h/out" 2>&1
  echo $?
}
pubbox() {
  local h; h=$(newbox)
  mkdir -p "$(P "$h")" "$h/dist"
  printf '%s' '{"version":"9.9.9","dist":1}' > "$h/dist/release.json"
  printf '%s' 'sig-1' > "$h/dist/release.json.sig"
  echo "配布中" > "$h/dist/edr-agent-linux-amd64"
  HOME="$h" bash "$VM" claim "$ME" "試験" >/dev/null 2>&1
  echo "$h"
}
dist_sum() { (cd "$1/dist" && cat release.json release.json.sig edr-agent-linux-amd64 | sha256sum); }

echo "== 7. 配布中と 1 バイトも違わず、前回が再起動まで終えた印があれば、何もしない（1.4.48 の 3 回の publish）"
h=$(pubbox); before=$(dist_sum "$h")
(cd "$h/dist" && cat release.json release.json.sig | sha256sum | cut -c1-64) > "$(P "$h")/.published"
rc=$(pub "$h" '{"version":"9.9.9","dist":1}' 'sig-1')
[ "$rc" = 0 ] && ok "終了コード 0" || { ng "終了コード $rc（期待 0）"; cat "$h/out"; }
[ ! -s "$h/docker.log" ] && ok "検査も差し替えも呼ばなかった" || ng "docker を呼んだ: $(cat "$h/docker.log")"
[ "$(dist_sum "$h")" = "$before" ] && ok "配布ディレクトリは変わらない" || ng "配布ディレクトリが変わった"
[ -s "$h/edr-platform/.verify-in-progress" ] && ng "印が残っている" || ok "印は外れた"
rm -rf "$h"

echo "== 7b. 同じ一覧でも、再起動まで終えた印が無ければ流し直す（差し替えの後で止まった publish）"
for marker in none stale; do
  h=$(pubbox)
  [ "$marker" = stale ] && echo "0000" > "$(P "$h")/.published"
  rc=$(pub "$h" '{"version":"9.9.9","dist":1}' 'sig-1')
  grep -q -- '--check /downloads' "$h/docker.log" 2>/dev/null \
    && ok "印が $marker: 空振りせず検査へ進んだ" || ng "印が $marker: 空振りした（終了コード $rc）"
  grep -q '再起動まで流し直します' "$h/out" && ok "印が $marker: 流し直す理由を出した" || ng "印が $marker: 理由が出ていない"
  rm -rf "$h"
done

echo "== 8. 同じ版番号で中身が違えば（releasegen が 5）、差し替えずに 5 で抜ける"
h=$(pubbox); before=$(dist_sum "$h")
rc=$(pub "$h" '{"version":"9.9.9","dist":2}' 'sig-2' 5)
[ "$rc" = 5 ] && ok "終了コード 5" || { ng "終了コード $rc（期待 5）"; cat "$h/out"; }
grep -q -- "--check /downloads --version $VER --current /current" "$h/docker.log" \
  && ok "releasegen に --current を渡した" || ng "--current を渡していない: $(cat "$h/docker.log")"
grep -q -- "$h/dist:/current:ro" "$h/docker.log" && ok "配布中を読み取り専用で渡した" || ng "配布中のマウントが違う"
# go run は終了コードを 1 に潰す（`go help run`）。偽の docker は 5 を直に返すので、
# ここでは「go run で起こしていない」ことを引数で見る。5 が実際に返ることは
# server/cmd/releasegen の TestSameVersionGuardExitsFiveThroughMain が実物で見る。
grep -q 'go run ./cmd/releasegen' "$h/docker.log" && ng "releasegen を go run で起こしている（5 が 1 に化ける）" \
  || ok "releasegen を go run で起こしていない"
grep -q 'exec /root/releasegen' "$h/docker.log" && ok "建てたバイナリを直に走らせた" || ng "直に走らせていない: $(cat "$h/docker.log")"
[ "$(dist_sum "$h")" = "$before" ] && ok "配布ディレクトリは変わらない" || ng "配布ディレクトリが変わった"
ls -d "$h"/dist-bak-* >/dev/null 2>&1 && ng "控えを作った（差し替えへ進んだ）" || ok "控えも作っていない"
[ -s "$h/edr-platform/.verify-in-progress" ] && ng "印が残っている" || ok "印は外れた"
rm -rf "$h"

echo "== 9. 検査そのものに落ちたら（releasegen が 1）、4 で抜ける（以前と同じ）"
h=$(pubbox); before=$(dist_sum "$h")
rc=$(pub "$h" '{"version":"9.9.9","dist":3}' 'sig-3' 1)
[ "$rc" = 4 ] && ok "終了コード 4" || { ng "終了コード $rc（期待 4）"; cat "$h/out"; }
[ "$(dist_sum "$h")" = "$before" ] && ok "配布ディレクトリは変わらない" || ng "配布ディレクトリが変わった"
rm -rf "$h"

total=$((pass+fail))
if [ "$fail" -eq 0 ]; then
  echo "$total 件すべて意図どおりです"
  exit 0
fi
echo "$fail / $total 件が意図と違います"
exit 1
