#!/usr/bin/env bash
# エージェント配布の一式を、署名の前後だけ機械に任せる（署名は人が鍵のある機械でする）。
#
#   SSM_COMMENT="<名乗り> <目的>" scripts/release.sh prepare <版> "<リリースノート>" [main の SHA]
#     → 検証 EC2 で一式を ~/prep-<版> に組み、署名前の release.json を
#       .claude/handoff/sign-<版>/ に置く。最後に署名のコマンドを出す
#       release.json の notes の末尾に「組んだコミットと名乗り」が 1 行入り、署名の対象になる
#       ★~/prep-<版> が既に別の組み立て（別の名乗り・別の SHA）なら断る（終了コード 3）。
#         確かめた上で置き換えるなら RELEASE_REPLACE_PREP='理由' を付ける（消さずに脇へ退ける）
#
#   （人が署名する。releasegen --sign .claude/handoff/sign-<版> --priv … --by "<名前>"）
#
#   SSM_COMMENT="<名乗り> <目的>" scripts/release.sh publish <版>
#     → 署名済みの一覧を送り、releasegen --check が通ったときだけ /srv/downloads を
#       差し替えて api を再起動する。前後で検証 EC2 の印を取って外す
#       ★配布中と同じ版番号で中身が違えば断る（終了コード 5）。配布中と 1 バイトも
#         違わない一覧なら、何も差し替えず api も再起動しない（流し直しの空振り）
#
# **秘密鍵には一切触らない。** 鍵を CI や配布サーバに置くと、そこを取られたことが
# そのまま正規署名の偽造になる（docs/ops/リリース署名手順.md）。
# 手順の背景は docs/ops/リリース一式の組み立て.md。
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"; root="$(cd "$here/.." && pwd)"
: "${SSM_COMMENT:?SSM_COMMENT を付けてください（例: SSM_COMMENT=\"claude-abc 1.4.38 の配布\"）}"
by="${SSM_COMMENT%% *}"
cmd="${1:-}"; ver="${2:-}"
[[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "usage: $0 prepare <版> \"<ノート>\" [SHA] | publish <版>" >&2; exit 2; }
handoff="$root/.claude/handoff/sign-$ver"
ec2() { VERIFY_EC2_TIMEOUT="${VERIFY_EC2_TIMEOUT:-2400}" "$root/scripts/verify-ec2.sh" "$@"; }

case "$cmd" in
prepare)
  notes="${3:?リリースノートを渡してください}"
  sha="${4:-}"
  if [ -z "$sha" ]; then git -C "$root" fetch -q origin main; sha=$(git -C "$root" rev-parse origin/main); fi
  out=$(mktemp); trap 'rm -f "$out"' EXIT
  ec2 --script "$here/release/prepare-remote.sh" "$ver" "$sha" "$notes" "$by" "${RELEASE_REPLACE_PREP:-}" | tee "$out" | sed '/^BEGIN64$/,/^END64$/d'
  b64=$(sed -n '/^BEGIN64$/,/^END64$/p' "$out" | sed '1d;$d' | tr -d '\r\n')
  [ -n "$b64" ] || { echo "署名前の release.json を受け取れませんでした" >&2; exit 1; }
  mkdir -p "$handoff"; rm -f "$handoff/release.json.sig"
  printf '%s' "$b64" | base64 -d > "$handoff/release.json"
  echo
  echo "署名前の一覧: $handoff/release.json"
  echo "鍵のある機械で署名してください（--by は必須）:"
  echo "  cd server && go run ./cmd/releasegen --sign \"$handoff\" --priv <priv.enc.pem> --by \"<名前>\""
  echo "署名したら: SSM_COMMENT=\"$SSM_COMMENT\" scripts/release.sh publish $ver"
  ;;
publish)
  [ -f "$handoff/release.json" ] && [ -f "$handoff/release.json.sig" ] \
    || { echo "$handoff に release.json と release.json.sig がありません（署名は済みましたか）" >&2; exit 2; }
  M() { "$root/scripts/verify-ec2.sh" --script "$root/scripts/verify-marker.sh" "$@"; }
  M claim "$by" "$ver の配布（/srv/downloads の差し替えと api の再起動）"
  rc=0
  # ★印は本体（箱の上）も終わるときに外す（5 つ目の引数。publish-remote.sh の注記）。
  # 手元でここが殺されても、本体が終われば印は残らない。**手元で trap して外さない**
  # —— 手元が死んでも本体は箱の上で走り続ける。
  ec2 --script "$here/release/publish-remote.sh" "$ver" "$by" \
    "$(base64 -w0 "$handoff/release.json")" "$(base64 -w0 "$handoff/release.json.sig")" \
    "$(base64 -w0 "$root/scripts/verify-marker.sh")" || rc=$?
  # 本体が外していれば「印はありません」で 0 を返す。本体が SSM の時間切れで
  # 殺された（trap が走らない）ときのための二重の外し。
  M release "$by" || echo "::warning:: 印を外せませんでした。scripts/verify-marker.sh show で確かめてください" >&2
  exit $rc
  ;;
*)
  echo "usage: $0 prepare <版> \"<ノート>\" [SHA] | publish <版>" >&2; exit 2;;
esac
