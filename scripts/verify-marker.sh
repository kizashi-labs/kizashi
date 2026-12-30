#!/usr/bin/env bash
# verify-marker.sh — 検証サーバの「実機確認中」の印（~/edr-platform/.verify-in-progress）を、
# **他人の印を上書きせずに**取る・足す・消す。
#
# サーバの作業ツリーは古いブランチのまま置かれていることがあるので、手元から流す:
#
#   M() { SSM_COMMENT="<セッション名> 印" scripts/verify-ec2.sh --script scripts/verify-marker.sh "$@"; }
#   M show                                    # 見る（無ければ「なし」）＋期限の状態
#   M claim '#1229' 'api=local-3337b71b を固定'  # 取る。誰かの印があれば中身を出して失敗する
#   M note  '#1229' '再署名まで済み'            # 追記する（消さない）＋期限を延ばす（持ち主のみ）
#   M renew '#1229'                           # 期限だけ延ばす（持ち主のみ）
#   M release '#1229'                         # 自分の印だけを消す
#   M expire                                  # **期限切れの印だけ**を消す（有効な印は消さない）
#
# 期限は既定 120 分。`M --ttl 240 claim …` で変えられる（claim / note / renew の前に置く）。
# 環境変数 VERIFY_TTL_MIN も効くが、**verify-ec2.sh（SSM）は手元の環境変数を送らない**ので、
# 手元から流すときは --ttl を使うこと（2026-10-11、VERIFY_TTL_MIN=180 が届かず 120 分になった）。
#
# 終了コード: 0 = 成功 / 3 = 他人の印がある・自分の印ではない / 2 = 使い方の誤り
#
# ── なぜ要るか ──
#
# 印の決まり（CLAUDE.md「検証サーバ: 入れ替える前に .verify-in-progress を見る」）は
# 長く `echo "…" > ~/edr-platform/.verify-in-progress` を手本にしていた。**手本そのものが
# 上書きの書き方**で、確かめる手順と書く手順が別の行にあった。2026-10-05 に 2 回踏んだ:
#
#   20:20Z  別セッションが「mTLS 一斉切り替え」の印（19:28Z〜）を自分の印で上書きした
#           （気づいて復元したが、その間は印が消えていた）
#   21:10Z  同じセッションが SSM でまとめて送ったコマンドの先頭で、確かめずに `>` で書いた
#           （たまたま印が無かったので害は無かった）
#
# 書く前に見る、では足りない。見てから書くまでの間に別のセッションが書けるし、見る行を
# 落とした手順は何も言わずに上書きする。ここでは**作成そのものを排他にする**
# （noclobber = O_CREAT|O_EXCL）。同時に 2 つ取りに来ても、通るのは 1 つだけ。
#
# ── もう 1 つの壊れ方: 持ち主が消えても印は残る ──
#
# 排他は取れても、**印を外す前にセッションが終わると、印だけが残り続ける**。
# 2026-10-05 と 10-06 に 2 日続けて起きた:
#
#   10-05 19:28Z  「mTLS 一斉切り替え（全端末切断あり）」
#                 36 時間後に照会。**ローカルのどのセッションにも書いた形跡が無く**
#                 （クラウド側が書いた）、持ち主は名乗り出なかった
#   10-06 08:48Z  「#1430後 1.4.25 を配布 api=local-8ad21dc6 へ入れ替え」
#                 18 時間後に照会。持ち主の候補 2 つはどちらも既に終了していた
#                 （api は 12 秒後から起動したまま、配布物も不変＝作業は完了済み）
#
# どちらも**作業は終わっていて、消す人がいなかった**だけ。だが読む側からは
# 「いま誰かが触っている」と見分けがつかず、別のセッションが待たされる。
# CLAUDE.md は「終わったら消す」と書いているが、**セッションが落ちれば誰も消さない**。
#
# なので印に**期限**を持たせる。claim した人が自分の作業の長さを宣言し、長引けば
# renew で延ばす。読む側は show で「有効（残り N 分）」か「期限切れ（N 時間前）」
# かを見られる。**閾値を読む側が推測しなくてよくなる**のが要点で、
# 「18 時間なら古いだろう」という当て推量を、宣言した期限との比較に置き換える。
#
# expire は**期限切れの印だけ**を消す。有効な印は消さない（release の
# 「持ち主しか消せない」は保ったまま、期限切れという客観的な条件だけを足す）。
# **期限の記載が無い古い形式の印は、expire では消さない** —— 期限を宣言して
# いないものに勝手な閾値を当てるのは、この道具が無くそうとしている当て推量その
# ものだから。そういう印は `--older-than <時間>` を明示したときだけ消せる。
#
# ── 3 つ目の壊れ方: 道具を通さずに消される ──
#
# 2026-10-12 11:55:50Z、別のセッションが**期限内の印を `rm -f` で消した**。
# そのセッションは前日に印を見て「期限切れ」と判断し、消す直前に
# `grep -q "期限 2026-10-11T20:58Z"` で「期限が延びていないこと」を確かめていた。
# だが 4 分前に持ち主が renew していた（期限 10-12T13:51Z）。renew は行を書き換えず
# 期限の行を**足す**ので、古い期限の文字列は印に残り続け、grep は当たる。
# 「延びていない」と誤って判断して消した（持ち主の作業は終盤で、実害は無かった）。
#
# 道具の expire を使えば「まだ有効です」と断っていた。**道具の外で判断する手順は、
# 道具の約束（最後の期限が効く）を知らない。** 人に「rm するな」と言うだけでは
# 同じことが起きるので、ここでは**消しても錠が外れない**ようにする:
#
#   - claim は印と同じ inode に**影**（$MARKER.shadow、ハードリンク）を張る。
#     `rm` は名前を 1 つ消すだけなので、影が中身と期限を持ち続ける
#   - claim は「見える印が無くても、影が有効なら」断る。消しても次の人は取れない
#   - show は「有効な印が道具を通さずに消されています」「道具を通さずに作り直され
#     ています」と言う。持ち主が renew / note すると、影から印を戻す
#   - release / expire は影も一緒に片付ける
#
# 影も `rm` で消せる。防げるのは「うっかり」と「思い込み」で、悪意ではない。
set -uo pipefail

MARKER="${VERIFY_MARKER:-$HOME/edr-platform/.verify-in-progress}"
# 影（claim が張るハードリンク）。見える印が道具を通さずに消されても、中身と期限を持ち続ける。
SHADOW="$MARKER.shadow"

now() { date -u +%FT%H:%MZ; }

usage() {
  sed -n '2,13p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' >&2 || true
  echo "使い方: verify-marker.sh show | claim <名乗り> <固定しているもの> | note <名乗り> <内容> | release <名乗り>" >&2
  exit 2
}

# 中身のある印があるか。空のファイルは「無い」と同じに扱う（CLAUDE.md の確認も -s で見ている）。
held() { [ -s "$MARKER" ]; }

# 印の持ち主 = 1 行目の最初の語。claim がそう書く。
owner_of() { head -n1 "${1:-$MARKER}" 2>/dev/null | awk '{print $1}'; }

# 影があるか / 見える印と同じものか（同じ inode）。
shadow_held() { [ -s "$SHADOW" ]; }
same_as_shadow() { [ "$MARKER" -ef "$SHADOW" ]; }

TTL_MIN="${VERIFY_TTL_MIN:-120}"
# --ttl <分> は引数で渡す（SSM 越しでも届く）。
if [ "${1:-}" = "--ttl" ]; then
  case "${2:-}" in (""|*[!0-9]*) echo "--ttl には分を数字で指定してください" >&2; exit 2 ;; esac
  TTL_MIN="$2"; shift 2
fi

# 期限は「期限 <ISO8601>」で書く。**最後に書かれたものが効く** —— renew と note は
# 1 行目を書き換えずに追記するので（書き換えは上書きの入口）、後ろ勝ちにする。
expiry_of() {
  grep -oE '期限 [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}Z' "${1:-$MARKER}" 2>/dev/null |
    tail -n1 | awk '{print $2}'
}

epoch_of() { date -u -d "$1" +%s 2>/dev/null; }

# 期限から N 分後の時刻。
plus_min() { date -u -d "+$1 minutes" +%FT%H:%MZ; }

# 状態を 1 行で返す。stdout に出すのは show と expire の判断材料。
#   valid <残り秒>   / expired <超過秒> / unknown <最終更新からの秒>
marker_state() {
  local f="${1:-$MARKER}" exp now_s exp_s mtime
  exp="$(expiry_of "$f")"
  now_s="$(date -u +%s)"
  if [ -n "$exp" ] && exp_s="$(epoch_of "$exp")" && [ -n "$exp_s" ]; then
    if [ "$now_s" -lt "$exp_s" ]; then
      echo "valid $((exp_s - now_s))"
    else
      echo "expired $((now_s - exp_s))"
    fi
    return
  fi
  # 期限の記載が無い（この道具より前に置かれた印）。**勝手な閾値は当てない。**
  mtime="$(date -u -r "$f" +%s 2>/dev/null || echo "$now_s")"
  echo "unknown $((now_s - mtime))"
}

human() {
  local sec="$1"
  if [ "$sec" -lt 3600 ]; then echo "$((sec / 60)) 分"
  else echo "$((sec / 3600)) 時間 $(((sec % 3600) / 60)) 分"; fi
}

# SSM（root）から流したときも、ubuntu のセッションが消せるようにしておく。
# 影は同じ inode なので、印の持ち主を変えれば影も変わる。
fix_owner() {
  if [ "$(id -u)" = 0 ] && id ubuntu >/dev/null 2>&1; then
    chown ubuntu:ubuntu "$MARKER" 2>/dev/null || true
  fi
}

# 状態を人の言葉で 1 行。
state_line() {
  set -- $(marker_state "$1")
  case "$1" in
    valid)   echo "状態: 有効（残り $(human "$2")）" ;;
    expired) echo "状態: **期限切れ**（$(human "$2") 前に切れました）。持ち主が消えた印かもしれません —— expire で消せます" ;;
    unknown) echo "状態: 不明（期限の記載がありません。最終更新から $(human "$2")）。**この形式は expire では消しません**" ;;
  esac
}

# 持ち主が renew / note するとき、見える印が道具を通さずに消されていたら影から戻す。
restore_for() {
  if ! held && shadow_held && [ "$(owner_of "$SHADOW")" = "$1" ]; then
    if ln "$SHADOW" "$MARKER" 2>/dev/null; then
      echo "印が道具を通さずに消されていたので、控え（影）から戻しました" >&2
    fi
  fi
}

cmd="${1:-}"
[ $# -gt 0 ] && shift

case "$cmd" in
  show)
    if held; then
      cat "$MARKER"
      state_line "$MARKER"
      if shadow_held && ! same_as_shadow; then
        echo "**注意: 印が道具を通さずに作り直されています。** 道具で取った前の印:"
        cat "$SHADOW"
        state_line "$SHADOW"
      fi
    elif shadow_held; then
      set -- $(marker_state "$SHADOW")
      if [ "$1" = valid ]; then
        echo "**有効な印が道具を通さずに消されています**（rm など）。消された印:"
        cat "$SHADOW"
        state_line "$SHADOW"
        echo "持ち主に確認してください。claim はこの印の期限まで断ります（持ち主が renew / note すると戻ります）"
      else
        echo なし
        echo "（道具を通さずに消された印の控えが残っていますが、期限は過ぎています。次の claim か expire で片付きます）"
      fi
    else
      echo なし
    fi
    ;;

  claim)
    [ $# -ge 2 ] || usage
    who="$1"; shift
    [ -n "$who" ] && [ "${who#* }" = "$who" ] || { echo "名乗りは空白を含まない 1 語にしてください（例: #1229）" >&2; exit 2; }
    what="$*"
    # 空のファイルだけは片付けてよい（中身の無い印は誰の作業も守っていない）。
    if [ -e "$MARKER" ] && ! held; then
      rm -f "$MARKER"
    fi
    # **見える印が無くても、影が有効なら取らない。** 道具を通さずに消された印は、
    # 消した側から見ると「無い」が、持ち主はまだ作業している（2026-10-12）。
    if ! held && shadow_held; then
      if [ "$(marker_state "$SHADOW" | awk '{print $1}')" = valid ]; then
        echo "有効な印が道具を通さずに消されています。触らずに持ち主へ確認してください:" >&2
        cat "$SHADOW" >&2
        state_line "$SHADOW" >&2
        exit 3
      fi
      rm -f "$SHADOW"   # 期限の過ぎた控えは片付ける
    fi
    # **ここが本体。** noclobber の `>` は既にあるファイルを開かない（O_EXCL）。
    # 確かめてから書くのではなく、書けたかどうかで判定する。
    if ( set -o noclobber; printf '%s %s 開始 %s 期限 %s\n' "$who" "$what" "$(now)" "$(plus_min "$TTL_MIN")" > "$MARKER" ) 2>/dev/null; then
      fix_owner
      ln -f "$MARKER" "$SHADOW" 2>/dev/null || echo "（影を張れませんでした。印そのものは取れています）" >&2
      echo "印を取りました:"
      cat "$MARKER"
    else
      echo "印があります。触らずに持ち主へ確認してください:" >&2
      cat "$MARKER" >&2 2>/dev/null || true
      exit 3
    fi
    ;;

  note)
    [ $# -ge 2 ] || usage
    who="$1"; shift
    restore_for "$who"
    if ! held; then
      echo "印がありません。追記する先がありません（先に claim してください）" >&2
      exit 3
    fi
    # ★**他人の印には追記しない。** `renew` / `release` と同じ検査。
    #
    # **実測 (2026-11-19)**: あるセッションが自分の印（#2008、期限 08:22Z）が
    # 切れていたことに気づかず `note` を打ち、**別のセッションの印（#2007、
    # 08:38Z 取得）に追記して期限を 10:38Z → 10:51Z へ延ばした**。害は
    # 「紛れ込んだ 1 行」と「13 分の延長」で済んだが、`note` が期限を延ばす
    # 以上、**これは他人の錠を延ばす操作**である。`renew` は持ち主だけに
    # 許しているのに、同じことをする `note` が誰にでも開いていた。
    #
    # 第三者が持ち主へ伝えたいことは、印ではなく `SendMessage` と
    # `edr-change` に書く（印は錠であって掲示板ではない）。
    owner="$(owner_of)"
    if [ "$owner" != "$who" ]; then
      echo "これは $who の印ではありません（持ち主: ${owner:-不明}）。追記しません" >&2
      echo "（note は期限も延ばすので、他人の錠を延ばす操作になります）:" >&2
      cat "$MARKER" >&2
      exit 3
    fi
    # 追記だけ。**既存の行は 1 文字も消さない**（20:20Z の上書きは、追記のつもりの `>` だった）。
    # **追記は生きている証拠**なので、期限も一緒に延ばします。進捗を書いている
    # セッションを「期限切れ」として消されるのは、この道具の目的に反します。
    printf '[追記 %s %s] %s\n' "$(now)" "$who" "$*" >> "$MARKER"
    printf '[期限延長 %s %s] 期限 %s\n' "$(now)" "$who" "$(plus_min "$TTL_MIN")" >> "$MARKER"
    cat "$MARKER"
    ;;

  release)
    [ $# -eq 1 ] || usage
    who="$1"
    if ! held; then
      if shadow_held && [ "$(owner_of "$SHADOW")" = "$who" ]; then
        rm -f "$SHADOW"
        echo "印を消しました（$who）。見える印は道具を通さずに既に消されていました"
        exit 0
      fi
      echo "印はありません（既に消えています）"
      exit 0
    fi
    owner="$(owner_of)"
    if [ "$owner" != "$who" ]; then
      echo "これは $who の印ではありません（持ち主: ${owner:-不明}）。消しません:" >&2
      cat "$MARKER" >&2
      exit 3
    fi
    if same_as_shadow || [ "$(owner_of "$SHADOW")" = "$who" ]; then
      rm -f "$SHADOW"
    fi
    rm -f "$MARKER"
    echo "印を消しました（$who）"
    ;;

  renew)
    [ $# -eq 1 ] || usage
    who="$1"
    restore_for "$who"
    if ! held; then
      echo "印がありません（延ばす先がありません）" >&2
      exit 3
    fi
    owner="$(owner_of)"
    if [ "$owner" != "$who" ]; then
      echo "これは $who の印ではありません（持ち主: ${owner:-不明}）。延ばしません:" >&2
      cat "$MARKER" >&2
      exit 3
    fi
    printf '[期限延長 %s %s] 期限 %s\n' "$(now)" "$who" "$(plus_min "$TTL_MIN")" >> "$MARKER"
    cat "$MARKER"
    ;;

  expire)
    # **期限切れの印だけ**を消します。有効な印には触りません。
    older_than_h=""
    if [ "${1:-}" = "--older-than" ]; then
      [ $# -eq 2 ] || usage
      older_than_h="$2"
      case "$older_than_h" in (*[!0-9]*|"") usage ;; esac
    elif [ $# -ne 0 ]; then
      usage
    fi
    # 見える印が無くても、道具を通さずに消された印の影が残っていればそれを判定する。
    target="$MARKER"
    if ! held; then
      if ! shadow_held; then
        echo "印はありません"
        exit 0
      fi
      target="$SHADOW"
    fi
    remove_target() {
      if [ "$target" = "$MARKER" ] && same_as_shadow; then rm -f "$SHADOW"; fi
      rm -f "$target"
    }
    set -- $(marker_state "$target")
    state="$1"; secs="$2"
    case "$state" in
      valid)
        echo "まだ有効です（残り $(human "$secs")）。消しません:" >&2
        cat "$target" >&2
        exit 3
        ;;
      expired)
        echo "期限切れの印を消します（$(human "$secs") 前に期限）:"
        cat "$target"
        remove_target
        ;;
      unknown)
        # 期限を宣言していない印に勝手な閾値を当てない。**当て推量こそが
        # この道具の無くしたいもの**なので、閾値は呼ぶ人が明示する。
        if [ -z "$older_than_h" ]; then
          echo "期限の記載がありません（最終更新から $(human "$secs")）。" >&2
          echo "古い形式の印です。消すなら閾値を明示してください: expire --older-than <時間>" >&2
          cat "$target" >&2
          exit 3
        fi
        if [ "$secs" -lt "$((older_than_h * 3600))" ]; then
          echo "最終更新から $(human "$secs") で、指定の ${older_than_h} 時間に達していません。消しません:" >&2
          cat "$target" >&2
          exit 3
        fi
        echo "期限の記載が無く、最終更新から $(human "$secs") 経った印を消します（閾値 ${older_than_h} 時間）:"
        cat "$target"
        remove_target
        ;;
    esac
    ;;

  *)
    usage
    ;;
esac
