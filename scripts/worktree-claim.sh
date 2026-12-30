#!/usr/bin/env bash
# worktree の印。**「これから触る」を宣言して、他のセッションに消させない。**
#
# 使い方:
#   W() { scripts/worktree-claim.sh "$@"; }
#   W show                       # 全部の印を見る（期限の状態つき）
#   W show <worktree>            # 1 つ見る
#   W claim <worktree> '理由'    # 取る。他人の印があれば中身を出して失敗（終了コード 3）
#   W note  <worktree> '追記'    # 追記するだけ（既存の行は消さない）＋期限を延ばす
#   W renew <worktree>           # 期限だけ延ばす（持ち主のみ）
#   W release <worktree>         # 自分の印だけを消す。他人の印は断る
#   W expire                     # **期限切れの印だけ**を消す。有効な印は断る
#
# 期限は既定 120 分。`W --ttl 240 claim …` で変えられる（命令の前に置く）。
#
# ## なぜ要るのか（2026-11-10 の実測）
#
# worktree の持ち主は、**推定では分かりません。** 棚卸し（#1849）は
# `~/.claude/sessions/<pid>.json` の `cwd` で持ち主を引けるようになりましたが、
# **worktree を絶対パスで操作して cwd をリポジトリのルートに置いたままのセッション
# は引けません。** 同じ日に 3 例出ており、うち 1 つ（`p119`）は別のセッションが
# `--force` を回している最中に消えました。
#
# シェルから読める代わりの手がかりを探しましたが、ありませんでした:
#
#   ~/.claude/sessions/<pid>.json   cwd しか無い。branch 欄が無い
#   ~/.claude/file-history/<id>/    ファイルの**内容**だけ。パスの索引ではない
#   list_sessions の branch 欄      MCP ツールなのでシェルから呼べない
#
# **推定では埋まらないので、使う側が宣言します。** 検証 EC2 の
# `.verify-in-progress` と同じ考え方で、作法もそれに揃えてあります
# （`scripts/verify-marker.sh`。あちらで痛い目に遭って決まった約束を、
# ここで作り直さない）。
#
# ## 名乗りは自動です。手で書かせません
#
# 持ち主は `CLAUDE_CODE_HOST_SESSION_ID` から取ります。これは
# `list_sessions` とメッセージのヘッダが使う名前と同じ値で、
# `~/.claude/sessions/<pid>.json` の `hostSessionId` に対応します。
#
# ★**自分の名乗りは、自分からは見えませんでした。** `list_sessions` は自分の行を
# 除くので、あるセッションは自分が一覧でどう呼ばれるかを知り得ず、別の
# セッションに教えられて初めて分かりました（2026-11-10）。だから手で書かせると、
# **書いた本人が後から自分の印だと示せません。** 環境変数から取れば一致します。
#
# `$$` は bash の pid で、これとは別物です（混同すると持ち主の判定が外れます）。
#
# ## 終了コード
#   0  成功
#   2  使い方の誤り（名乗りが取れない、worktree 名が無い、など）
#   3  他人の印がある（claim）／自分の印ではない（release）／有効な印がある（expire）
set -uo pipefail

usage() {
  sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

git rev-parse --git-dir >/dev/null 2>&1 || { echo "リポジトリの中で実行してください" >&2; exit 2; }

# 印は**本体（主）worktree の下**に置く。`--show-toplevel` はこのスクリプトを
# 動かしている worktree を指すので、worktree ごとに別の場所に印ができてしまう
# （実測: 棚卸しが同じ取り違えをしていた）。
# ★**worktree のパスを `awk '{print $2}'` で取らないこと。** パスに空白が
# 含まれると最初の 1 語しか取れず、この後の `cd` や突き合わせが静かに外れる
# （Codex の指摘。`repo with spaces` で `.../sp` に切れて `cd` 失敗を実測）。
MAIN=$(git worktree list --porcelain | sed -n 's/^worktree //p' | head -1)
[ -n "$MAIN" ] || { echo "本体の worktree を特定できません" >&2; exit 2; }
CLAIM_DIR="${WORKTREE_CLAIM_DIR:-$MAIN/.claude/worktrees/.claims}"

# 名乗り。**無いまま書かせません。**「不明」で書くと、誰の印か永久に分からず、
# release も expire も効きません。
ME="${CLAUDE_CODE_HOST_SESSION_ID:-}"

TTL_MIN="${WORKTREE_CLAIM_TTL_MIN:-120}"
if [ "${1:-}" = "--ttl" ]; then
  case "${2:-}" in (""|*[!0-9]*) echo "--ttl には分を数字で指定してください" >&2; exit 2 ;; esac
  TTL_MIN="$2"; shift 2
fi

CMD="${1:-show}"
[ $# -gt 0 ] && shift

marker_of() { printf '%s/%s' "$CLAIM_DIR" "$1"; }
shadow_of() { printf '%s/%s.shadow' "$CLAIM_DIR" "$1"; }

held()       { [ -s "$1" ]; }
owner_of()   { head -n1 "$1" 2>/dev/null | awk '{print $1}'; }

# 期限は「期限 <ISO8601>」で書く。**最後に書かれたものが効く** —— renew と note は
# 1 行目を書き換えずに追記する（書き換えは上書きの入口）ので、後ろ勝ちにする。
#
# ★**期限を grep で読まないこと。** 延長のたびに行が足されるので、古い期限の
# 文字列は印に残り続けます。verify-marker.sh 側で、消す直前に古い期限を grep して
# 「延びていない」と確かめ、**4 分前に renew された有効な印を消した**事故が
# 起きています（2026-10-12）。読めるのは道具だけです。
expiry_of() {
  grep -oE '期限 [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}Z' "$1" 2>/dev/null |
    tail -n1 | awk '{print $2}'
}
plus_min() { date -u -d "+$1 minutes" +%FT%H:%MZ 2>/dev/null; }

# 状態を 1 語＋秒で返す: valid <残り> / expired <超過> / unknown <最終更新からの秒>
marker_state() {
  local f="$1" exp now_s exp_s mt
  exp="$(expiry_of "$f")"
  now_s="$(date -u +%s)"
  if [ -n "$exp" ] && exp_s="$(date -u -d "$exp" +%s 2>/dev/null)" && [ -n "$exp_s" ]; then
    if [ "$now_s" -lt "$exp_s" ]; then echo "valid $((exp_s - now_s))"
    else echo "expired $((now_s - exp_s))"; fi
    return
  fi
  # ★**期限の記載が無い印を、勝手な閾値で切りません。** 宣言が無いものに
  # 当て推量を当てるのは、この仕組みが無くそうとしているものそのものです。
  mt="$(date -u -r "$f" +%s 2>/dev/null || echo "$now_s")"
  echo "unknown $((now_s - mt))"
}

human() { # 秒 → 「N 分」「N 時間 M 分」
  local s="$1"
  if [ "$s" -lt 3600 ]; then echo "$((s / 60)) 分"
  else echo "$((s / 3600)) 時間 $(((s % 3600) / 60)) 分"; fi
}

state_line() { # 印 → 人が読む 1 行
  local f="$1" st n
  st="$(marker_state "$f")"; n="${st#* }"
  case "$st" in
    valid*)   echo "状態: 有効（残り $(human "$n")）" ;;
    expired*) echo "状態: **期限切れ**（$(human "$n") 前に切れました）…… → expire で消せます" ;;
    *)        echo "状態: 不明（期限の記載がありません。最終更新から $(human "$n")）" ;;
  esac
}

# 見える印が道具を通さずに消されても、影（同じ inode へのハードリンク）が
# 中身と期限を持ち続ける。**`rm` では錠が外れません。**
# これも verify-marker.sh の実績をそのまま持ってきたもの（2026-10-12 の事故）。
shadow_note() { # 印・影 → 不整合があれば 1 行
  local f="$1" s="$2"
  if [ ! -s "$f" ] && [ -s "$s" ]; then
    echo "★有効な印が道具を通さずに消されています（影が残っています）。持ち主の renew / note で戻ります"
  fi
}

need_name() { [ -n "${1:-}" ] || { echo "worktree の名前が要ります" >&2; exit 2; }; }
need_me()   { [ -n "$ME" ] || { echo "CLAUDE_CODE_HOST_SESSION_ID が設定されていません。名乗れないので印は書きません" >&2; exit 2; }; }

case "$CMD" in
  show)
    mkdir -p "$CLAIM_DIR" 2>/dev/null || true
    if [ -n "${1:-}" ]; then
      f="$(marker_of "$1")"; s="$(shadow_of "$1")"
      note="$(shadow_note "$f" "$s")"; [ -n "$note" ] && echo "$note"
      if held "$f"; then echo "=== $1"; cat "$f"; state_line "$f"
      elif [ -s "$s" ]; then echo "=== $1（影のみ）"; cat "$s"; state_line "$s"
      else echo "$1: 印なし"; fi
      exit 0
    fi
    n=0
    for f in "$CLAIM_DIR"/*; do
      [ -f "$f" ] || continue
      case "$f" in *.shadow) continue ;; esac
      held "$f" || continue
      echo "=== $(basename "$f")"; cat "$f"; state_line "$f"; echo
      n=$((n + 1))
    done
    # 印が消されて影だけ残っているものも出す（**黙らせない**）
    for s in "$CLAIM_DIR"/*.shadow; do
      [ -f "$s" ] || continue
      f="${s%.shadow}"
      [ -s "$f" ] && continue
      [ -s "$s" ] || continue
      echo "=== $(basename "$f")（★印が道具を通さずに消されています。影の中身）"
      cat "$s"; state_line "$s"; echo
      n=$((n + 1))
    done
    [ "$n" -eq 0 ] && echo "印なし"
    exit 0
    ;;

  claim)
    need_name "${1:-}"; need_me
    name="$1"; shift
    reason="${*:-（理由なし）}"
    mkdir -p "$CLAIM_DIR" || { echo "印を置く場所を作れません: $CLAIM_DIR" >&2; exit 2; }
    f="$(marker_of "$name")"; s="$(shadow_of "$name")"
    # ★**見てから書く、にしません。** 確かめる行と書く行が別だと、その隙間で
    # 他のセッションが書けます（2026-10-05、検証 EC2 側で 2 回踏んだ形）。
    # noclobber = O_CREAT|O_EXCL なので、同時に取りに来ても通るのは 1 つだけ。
    if [ -s "$s" ] && [ ! -s "$f" ]; then
      # ★**状態を見ずに「有効」と言いません。** 期限切れなのに「有効な印が
      # あります」と出すと、読む側は持ち主を探しに行きます。出口も案内する
      # こと —— 最初の実装は「expire で消せます」と書きながら expire が
      # 影を見ておらず、**詰みでした**（Codex の指摘で再現）。
      case "$(marker_state "$s")" in
        expired*) echo "★印が道具を通さずに消されています（影が残っています）。**期限は切れています**:" >&2 ;;
        *)        echo "★印が道具を通さずに消されています（影が残っています）。持ち主に確認してください:" >&2 ;;
      esac
      cat "$s" >&2; state_line "$s" >&2
      echo "（持ち主なら release、期限切れなら expire で外せます）" >&2
      exit 3
    fi
    exp="$(plus_min "$TTL_MIN")"
    if ! ( set -o noclobber
           printf '%s %s %s\n期限 %s\n' \
             "$ME" "$(date -u +%FT%H:%MZ)" "$reason" "$exp" > "$f" ) 2>/dev/null; then
      echo "すでに印があります:" >&2
      cat "$f" >&2; state_line "$f" >&2
      exit 3
    fi
    ln -f "$f" "$s" 2>/dev/null || cp "$f" "$s" 2>/dev/null || true
    echo "$name の印を取りました（期限 $exp）"
    exit 0
    ;;

  note|renew)
    need_name "${1:-}"; need_me
    name="$1"; shift
    f="$(marker_of "$name")"; s="$(shadow_of "$name")"
    # ★**印が `rm` で消されていたら、影から戻します。** show はそう案内するので、
    # 戻らなければ案内が嘘になります（実測: 最初の実装が「印がありません」で
    # 終わっていた。**自分の出力が約束したことを、実装がしていなかった**）。
    # 持ち主の確認は影に対して行う（消えた方ではなく、残っている方を見る）。
    if ! held "$f" && [ -s "$s" ]; then
      [ "$(owner_of "$s")" = "$ME" ] || {
        echo "$name の印（影）は自分のものではありません。持ち主に確認してください:" >&2
        cat "$s" >&2; exit 3; }
      cp "$s" "$f" 2>/dev/null && ln -f "$f" "$s" 2>/dev/null
      echo "$name の印を影から戻しました"
    fi
    held "$f" || { echo "$name: 印がありません" >&2; exit 2; }
    [ "$(owner_of "$f")" = "$ME" ] || {
      echo "$name の印は自分のものではありません。持ち主に確認してください:" >&2
      cat "$f" >&2; exit 3; }
    exp="$(plus_min "$TTL_MIN")"
    # **追記だけ。1 行目は書き換えません**（書き換えは上書きの入口）。
    if [ "$CMD" = "note" ]; then
      printf '%s %s %s\n' "$ME" "$(date -u +%FT%H:%MZ)" "${*:-（追記なし）}" >> "$f"
    fi
    printf '期限 %s\n' "$exp" >> "$f"
    [ -e "$s" ] && [ ! "$f" -ef "$s" ] && cp "$f" "$s" 2>/dev/null
    echo "$name の期限を $exp まで延ばしました"
    exit 0
    ;;

  release)
    need_name "${1:-}"; need_me
    name="$1"
    f="$(marker_of "$name")"; s="$(shadow_of "$name")"
    # ★**影だけ残っている状態も外せること。** 見える印が `rm` された後、
    # 最初の実装は「印がありません」と言って成功で返り、影を残していました。
    # claim はその影を見て断るので、**持ち主自身が詰みます**（Codex の指摘）。
    # 持ち主の確認は、残っている方（影）に対して行う。
    if ! held "$f" && [ -s "$s" ]; then
      [ "$(owner_of "$s")" = "$ME" ] || {
        echo "$name の印（影）は自分のものではありません。消しません:" >&2
        cat "$s" >&2; exit 3; }
      rm -f "$s"
      echo "$name の印（影のみ残っていたもの）を外しました"
      exit 0
    fi
    held "$f" || { echo "$name: 印がありません"; exit 0; }
    [ "$(owner_of "$f")" = "$ME" ] || {
      echo "$name の印は自分のものではありません。消しません:" >&2
      cat "$f" >&2; exit 3; }
    rm -f "$f" "$s"
    echo "$name の印を外しました"
    exit 0
    ;;

  expire)
    mkdir -p "$CLAIM_DIR" 2>/dev/null || true
    # 期限を宣言していない印は、ここでは消しません（閾値を当てるなら
    # --older-than を明示する。その判断は利用者に確認してから）
    older=""
    if [ "${1:-}" = "--older-than" ]; then
      case "${2:-}" in (""|*[!0-9]*) echo "--older-than には時間を数字で" >&2; exit 2 ;; esac
      older="$2"
    fi
    removed=0; kept=0
    # ★**影だけ残っているものも見ます。** 見える印が `rm` された後、最初の
    # 実装はここで `*.shadow` を飛ばしていたので、期限切れでも消えず、
    # claim が永久に断る状態になりました（Codex の指摘で再現）。
    # 判定の規則は見える印と同じ（期限切れだけ・宣言が無ければ閾値を明示）。
    for s_only in "$CLAIM_DIR"/*.shadow; do
      [ -f "$s_only" ] || continue
      vis="${s_only%.shadow}"
      [ -s "$vis" ] && continue      # 見える印があるなら下のループで扱う
      [ -s "$s_only" ] || continue
      st="$(marker_state "$s_only")"; n="${st#* }"
      case "$st" in
        expired*) rm -f "$s_only"; echo "$(basename "$vis"): 期限切れ（影のみ）を消しました"; removed=$((removed + 1)) ;;
        unknown*)
          if [ -n "$older" ] && [ "$n" -gt $((older * 3600)) ]; then
            rm -f "$s_only"
            echo "$(basename "$vis"): 期限の記載なし・${older} 時間超（影のみ）なので消しました"; removed=$((removed + 1))
          else
            echo "$(basename "$vis"): 期限の記載がありません（影のみ）。消しません（--older-than <時間> で明示すれば消せます）"
            kept=$((kept + 1))
          fi ;;
        *) echo "$(basename "$vis"): まだ有効です（影のみ）。消しません"; kept=$((kept + 1)) ;;
      esac
    done
    for f in "$CLAIM_DIR"/*; do
      [ -f "$f" ] || continue
      case "$f" in *.shadow) continue ;; esac
      held "$f" || continue
      st="$(marker_state "$f")"; n="${st#* }"
      case "$st" in
        expired*) rm -f "$f" "$f.shadow"; echo "$(basename "$f"): 期限切れを消しました"; removed=$((removed + 1)) ;;
        unknown*)
          if [ -n "$older" ] && [ "$n" -gt $((older * 3600)) ]; then
            rm -f "$f" "$f.shadow"
            echo "$(basename "$f"): 期限の記載なし・${older} 時間超なので消しました"; removed=$((removed + 1))
          else
            echo "$(basename "$f"): 期限の記載がありません。消しません（--older-than <時間> で明示すれば消せます）"
            kept=$((kept + 1))
          fi ;;
        *) echo "$(basename "$f"): まだ有効です。消しません"; kept=$((kept + 1)) ;;
      esac
    done
    echo "消した $removed / 残した $kept"
    exit 0
    ;;

  -h|--help|help) usage ;;
  *) echo "不明な命令: $CMD" >&2; usage ;;
esac
