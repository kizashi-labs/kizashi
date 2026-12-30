#!/usr/bin/env bash
# worktree の棚卸し。**報告だけします。削除はしません。**
#
# 削除を自動化していないのは、2026-09-08 の棚卸しで「未マージか」の判定を
# **4 回外した**からです。原因は毎回違いました:
#
#   件数（origin/main..HEAD）    squash マージで SHA が変わる。件数は残る
#   触ったファイルを main と比較   main が後から同じファイルを変えると差が出る
#   追加行を main で grep         **Revert は追加行が元の削除行**なので必ず外れる
#   ファイル名を決め打ちで確認     ★**移設で場所が変わる**
#
# 4 つ目が一番わかりにくい形でした。`backup_scheduler.go` を見て「main に無い＝
# 未マージ」と判断しかけましたが、実物は `backup/runner.go` に移設済みでした。
# **危うくマージ済みの修正を PR に出し直すところでした。**
#
# なのでこのスクリプトは、**独立した合図を並べて出すだけ**にしてあります。
# 「削除可」と言い切るのは、2 つ以上の合図が揃ったときだけです。
#
# 終了コードの約束:
#   0  走り切った（削除候補の有無は問わない）
#   1  走査そのものが失敗した（リポジトリでない、gh が無い、など）
#
# 使い方:
#   scripts/worktree-audit.sh              人が読む形で出す
#   scripts/worktree-audit.sh --tsv        1 行 1 worktree の TSV
#   scripts/worktree-audit.sh --only <語>  名前に <語> を含むものだけ見る
#
# `--only` は**壊し試験のためにあります。** 全部を回すと実測で 30 分以上
# かかるので、判定を直したときに「直したい 1 本」で確かめられないと、
# 壊れる条件を通さないまま通した気になります（2026-11-10 に踏みました:
# メタ文字を含まない無害な名前で対照を取り、`grep -qx` の穴をそのまま
# 出荷した）。棚卸しそのものは引数なしで回してください。
set -uo pipefail

TSV=0
ONLY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --tsv)  TSV=1 ;;
    --only) ONLY="${2:-}"; [ -n "$ONLY" ] || { echo "--only には語が要ります" >&2; exit 1; }; shift ;;
    *)      echo "不明な引数: $1（--tsv / --only <語>）" >&2; exit 1 ;;
  esac
  shift
done

git rev-parse --git-dir >/dev/null 2>&1 || { echo "リポジトリの中で実行してください" >&2; exit 1; }
SELF=$(git rev-parse --show-toplevel)
# **本体（主）worktree は git worktree list の先頭です。**
# `--show-toplevel` はこのスクリプトを動かしている worktree を指すので、
# 本体を除くつもりで自分だけを除いてしまいます（実際に踏みました）。
# ★**worktree のパスを `awk '{print $2}'` で取らないこと。** パスに空白が
# 含まれると最初の 1 語しか取れず、この後の `cd` や突き合わせが静かに外れる
# （Codex の指摘。`repo with spaces` で `.../sp` に切れて `cd` 失敗を実測）。
MAIN=$(git worktree list --porcelain | sed -n 's/^worktree //p' | head -1)
[ -n "$MAIN" ] || { echo "本体の worktree を特定できません" >&2; exit 2; }
cd "$SELF" || exit 1

# gh は無くても走ります（PR の列が「不明」になるだけ）。
GH=""
for c in gh "/c/Program Files/GitHub CLI/gh.exe"; do command -v "$c" >/dev/null 2>&1 && GH="$c" && break; done

git fetch -q origin main 2>/dev/null || echo "警告: origin/main を取得できません。判定は古い main に対するものです" >&2

# ── セッション一覧（パスの UUID から所有者を引くため）────────────────────
#
# **scratchpad の worktree はパスにセッション UUID を含みます。**
#   .../claude/<プロジェクト>/<セッションUUID>/scratchpad/wt-xxx
# その UUID のセッションログが無ければ、**作った本人が消えた孤児**です。
# CLAUDE.md にある「作った本人がいなくなった後も残り続けていた」がこれです。
SESSION_DIR="$HOME/.claude/projects"
session_exists() {
  local uuid="$1"
  [ -n "$uuid" ] || return 1
  find "$SESSION_DIR" -name "${uuid}.jsonl" -print -quit 2>/dev/null | grep -q . && return 0
  return 1
}

# ── マージ判定: 内容の特徴文字列を origin/main で探す ─────────────────────
#
# ★**ファイルではなく内容を的にします。** 移設されていても引っかかります。
# この repo は変更理由を長文コメントで書くので、特徴語が取りやすい。
#
# 万能ではありません（**改名されると外れます**）。だからこのスクリプトは
# PR 状態と併せて出し、片方だけでは「削除可」と言いません。
commit_in_main() {
  local wt="$1" sha="$2" line
  # 十分に長く、定型でない追加行を 1 本選ぶ
  line=$(git -C "$wt" show "$sha" 2>/dev/null \
    | grep '^+' | grep -v '^+++' | sed 's/^+//' \
    | grep -vE '^\s*$|^\s*//|^\s*#|^\s*\*|^import |^\s*"|^\s*\}|^\s*\)' \
    | awk 'length($0) > 45' | head -1)
  # ★**選べなければ緩めて選び直します。** 上の絞りは Go / TS 向けで、
  # **Markdown と日本語に弱い**: 太字（**…**）を落とす絞りがあり、
  # length > 45 は日本語だと 45 *文字* に届かず落ちます。実際、CLAUDE.md に
  # 3 行足しただけのコミットが「判定不能」になりました。
  if [ -z "$line" ]; then
    line=$(git -C "$wt" show "$sha" 2>/dev/null \
      | grep '^+' | grep -v '^+++' | sed 's/^+//' \
      | grep -vE '^[[:space:]]*$' | awk 'length($0) > 20' | head -1)
  fi
  [ -z "$line" ] && { echo "判定不能"; return; }
  if git grep -qF -- "$line" origin/main 2>/dev/null; then echo "あり"; else echo "無し"; fi
}

# ── 削除だけの差分は「作業」ではありません ────────────────────────────────
#
# CLAUDE.md は「`git status` の件数は作業量ではない。**必ず種類まで見る**」と
# 戒めていますが、**この道具自身がその罠に落ちていました。**
#
# 実測 (2026-11-10) `.claude/worktrees/hopeful-hugle-e7f10a`:
#
#     git diff HEAD --shortstat → 4133 files changed, 1011616 deletions(-)
#
# 挿入は 1 行もありません。`git ls-files` が 3 件（HEAD は 4136 件）で、
# **index が空にされている**だけでした。ディスク上の 4136 ファイルは
# 全て HEAD と同一で、作業は 1 文字もありません。それでも結論は
# 「★残す（作業あり）」と出ていました。
#
# なので **挿入の有無で分け**、挿入が 0 のときだけ中身を照合します。
# 実測で 4136 ファイル 12 秒。挿入がある worktree では走りません。
#
# （この worktree は直した当日に別のセッションが消したので、もう在りません。
#   前後比較は、同じ HEAD で worktree を作り `git rm -r --cached .` で index を
#   空にした再現用 worktree で取りました: 4136 files changed, 1012046 deletions(-)）

# HEAD の blob OID と、ディスク上の実ファイルのハッシュを突き合わせる。
# **オブジェクトは書きません**（`git hash-object` に `-w` を付けない）。
# パスごとに .gitattributes の変換が効くので、`text eol=lf` のファイルは
# 作業ツリーが CRLF でも「同一」になります（`--ignore-cr-at-eol` と向きが
# 揃う）。属性の無いファイルの CRLF は「相違」に倒れますが、**倒れる向きは
# 安全側**です —— 作業ありとして残ります。
content_vs_head() { # wt → "同一 n/n" / "相違 k/n" / "照合不可"
  local wt="$1" tmp n cnt
  tmp=$(mktemp -d 2>/dev/null) || { echo "照合不可"; return; }
  if ! git -C "$wt" -c core.quotepath=false ls-tree -r HEAD \
        --format='%(objectname) %(path)' > "$tmp/head" 2>/dev/null; then
    rm -rf "$tmp"; echo "照合不可"; return
  fi
  n=$(wc -l < "$tmp/head"); n=${n// /}
  if [ "${n:-0}" -eq 0 ]; then rm -rf "$tmp"; echo "照合不可"; return; fi
  cut -d' ' -f2- "$tmp/head" > "$tmp/paths"
  # ★**1 本でも読めなければ `hash-object` はそこで止まります。** 行数が
  # 合わなければ照合不可として扱う（「同一」と言わない）。
  if ! (cd "$wt" && git hash-object --stdin-paths < "$tmp/paths") > "$tmp/disk" 2>/dev/null; then
    rm -rf "$tmp"; echo "照合不可"; return
  fi
  cnt=$(wc -l < "$tmp/disk"); cnt=${cnt// /}
  if [ "${cnt:-0}" -ne "$n" ]; then rm -rf "$tmp"; echo "照合不可"; return; fi
  local differ
  differ=$(paste -d' ' "$tmp/disk" <(cut -d' ' -f1 "$tmp/head") | awk '$1!=$2{c++} END{print c+0}')
  rm -rf "$tmp"
  if [ "${differ:-1}" -eq 0 ]; then echo "同一 ${n}/${n}"; else echo "相違 ${differ}/${n}"; fi
}

# HEAD に無い未追跡ファイルの数。**`git status --porcelain` では数えられません** ——
# 未追跡のディレクトリは 1 行にまとめられるので、実測の worktree では
# 4115 ファイルが 37 行に見えていました。
untracked_new() { # wt → 件数
  local wt="$1" c
  c=$(comm -23 \
        <(git -C "$wt" -c core.quotepath=false ls-files --others --exclude-standard 2>/dev/null | sort) \
        <(git -C "$wt" -c core.quotepath=false ls-tree -r HEAD --name-only 2>/dev/null | sort) \
      | wc -l)
  echo "${c// /}"
}

emit() { # path branch owner pr merged real shape untracked verdict
  if [ "$TSV" = "1" ]; then
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$@"
  fi
}

# ── 稼働中のセッションを ~/.claude/sessions から読む ──────────────────────
#
# **worktree の持ち主を測れる唯一のファイルです。** `<pid>.json` が
# `pid` / `sessionId` / `cwd` を持ち、**セッションが終わると消えます**
# （実測 2026-11-10: 生きている 5 セッションに対しファイル 5 本）。
#
# これが要るのは、所有の判定が今まで scratchpad 配下しか見ていなかったから
# です。`.claude/worktrees/` 直下の worktree は**全部「所有 —」**になり、
# 実測で 3 件の持ち主を取りこぼしました（#1842 の棚卸しで「要確認」に
# 残った 7 件のうち 3 件に、停止中の持ち主セッションが実在した）。
#
# ★**所有はファイルの存在で決めます。pid の生存は上積みです。**
# 生存確認が使えない環境でも「持ち主なし」に倒れないようにするためです。
# 実測でこれを踏みました:
#
#   kill -0 <pid>     MINGW の bash は Windows のネイティブプロセスを見ない。
#                     **生きている 5 セッション全部を「死んでいる」と答えた**
#   tasklist          この bash からは 0 件しか返らない（総プロセス数 0）
#   powershell.exe    Get-Process -Id で正しく答える。これだけが使えた
#
# **前の 2 つを信じると、稼働中の worktree を「持ち主なし」と報告します。**
# 失敗した探り方が「不在」と同じ答えを返す形だったので、採る前に対照
# （自分のセッションの pid）で確かめました。
#
# `WORKTREE_AUDIT_SESS_DIR` は**壊し試験のためだけ**にあります。所有の判定を
# 変えたときに、偽の登録を 1 本置いて「持ち主が居れば削除候補にしない」を
# 確かめられないと、**通していない試験を通した気になります**（2026-11-10 に
# 2 回踏みました: メタ文字を含まない名前で対照を取って `grep -qx` の穴を
# 出荷し、バックスラッシュ 1 個の入力で 2 個の場合の正規化を確かめた気に
# なった）。運用では設定しないこと。
SESS_DIR="${WORKTREE_AUDIT_SESS_DIR:-$HOME/.claude/sessions}"
# ★**所有を測れなかったことを、所有者が居ないことと混ぜない。** 登録が読めない
# ときは `session_in` が何も返さないので、以前は所有「—」のまま他の合図 2 つで
# 「削除候補」と出せた。**棚卸しは報告だけだが、それを読んで消す人が居る**
# （2026-11-10 の `p119`）。
#
# #1870 が初回走行で直したのと同じ形 —— 状態が無いときに黙って素通りする。
SESS_READABLE=0
[ -d "$SESS_DIR" ] && SESS_READABLE=1
SESS_CWD=(); SESS_PID=(); SESS_ID=()
if [ -d "$SESS_DIR" ]; then
  for f in "$SESS_DIR"/*.json; do
    [ -f "$f" ] || continue
    sc=$(grep -o '"cwd":"[^"]*"' "$f" 2>/dev/null | head -1 | cut -d'"' -f4)
    si=$(grep -o '"sessionId":"[^"]*"' "$f" 2>/dev/null | head -1 | cut -d'"' -f4)
    [ -n "$sc" ] || continue
    # JSON の `\` を `/` に直す（git worktree list と突き合わせるため）。
    # ★**置換の数を当てにしません。** `sed 's|\\|/|g'` は実測で
    # `C://Users//user//...` を作りました（1 つずつ当たる）。全部スラッシュに
    # してから重なりを畳むので、エスケープが 1 個でも 2 個でも同じ答えに
    # なります。UNC（`//server/share`）は畳まれますが、`git worktree list`
    # はそれを返しません。
    sc=$(printf '%s' "$sc" | sed 's|[\]\+|/|g')
    SESS_CWD+=("$sc"); SESS_PID+=("$(basename "$f" .json)"); SESS_ID+=("$si")
  done
fi

# pid の生存。**答えが得られなければ「不明」にします。**
# 空の出力を「全部死んでいる」と読むと、上の kill -0 と同じ罠になるので、
# 合図（PROBE_OK）を先に出させて、それが無ければ探り自体の失敗とします。
ALIVE_PIDS=""
PROBE="不明"
if [ ${#SESS_PID[@]} -gt 0 ] && command -v powershell.exe >/dev/null 2>&1; then
  _ids=$(printf '%s,' "${SESS_PID[@]}"); _ids=${_ids%,}
  _out=$(powershell.exe -NoProfile -Command \
      "'PROBE_OK'; Get-Process -Id ${_ids} -ErrorAction SilentlyContinue | ForEach-Object { \$_.Id }" \
      2>/dev/null | tr -d '\r')
  if printf '%s\n' "$_out" | grep -qx 'PROBE_OK'; then
    ALIVE_PIDS=$(printf '%s\n' "$_out" | grep -E '^[0-9]+$')
    PROBE="可"
  fi
fi

# ── 印（scripts/worktree-claim.sh）を読む ────────────────────────────────
#
# ★**これが、推定では埋まらない分を埋めます。** 上の cwd による判定は、
# worktree を絶対パスで操作して cwd をリポジトリのルートに置いたままの
# セッションを引けません（実測 2026-11-10 に 3 例、うち 1 件は別セッションが
# `--force` を回している最中に消えた）。**宣言だけが残る手段です。**
#
# 期限の読み方は印の道具に合わせる: **最後に書かれた期限が効く**（延長は
# 行を足すので、古い期限の文字列は残り続ける）。ここで grep して「延びて
# いない」と判断すると、有効な印を期限切れと読みます（2026-10-12 の事故）。
CLAIM_DIR="${WORKTREE_CLAIM_DIR:-$MAIN/.claude/worktrees/.claims}"

claim_of() { # 名前 → "★印 <持ち主の短縮> 残りN分" / "★印 … 期限切れ" / ""
  local name="$1" f="$CLAIM_DIR/$name" src exp now_s exp_s own
  src=""
  [ -s "$f" ] && src="$f"
  # 印が道具を通さずに消されていても、影が中身と期限を持っている。
  [ -z "$src" ] && [ -s "$f.shadow" ] && src="$f.shadow"
  [ -n "$src" ] || return
  own=$(head -n1 "$src" 2>/dev/null | awk '{print $1}')
  own=${own#local_}; own=${own%%-*}
  exp=$(grep -oE '期限 [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}Z' "$src" 2>/dev/null |
          tail -n1 | awk '{print $2}')
  now_s=$(date -u +%s)
  if [ -n "$exp" ] && exp_s=$(date -u -d "$exp" +%s 2>/dev/null) && [ -n "$exp_s" ]; then
    if [ "$now_s" -lt "$exp_s" ]; then
      echo "★印 ${own} 残り$(( (exp_s - now_s) / 60 ))分"
    else
      # **期限切れでも「無い」とは言いません。** 持ち主が消し忘れただけの
      # ことも、まだ作業中で延ばし忘れたこともあります。読む人に出します。
      echo "★印 ${own} 期限切れ"
    fi
  else
    echo "★印 ${own} 期限の記載なし"
  fi
}

# wt を cwd に持つセッションを返す
session_in() { # wt → "稼働中 pid=... id=..." / "記録あり pid=..." / ""
  local wt="$1" i n
  n=${#SESS_CWD[@]}
  i=0
  while [ "$i" -lt "$n" ]; do
    case "${SESS_CWD[$i]}" in
      "$wt"|"$wt"/*)
        if [ "$PROBE" = "可" ] && printf '%s\n' "$ALIVE_PIDS" | grep -qx "${SESS_PID[$i]}"; then
          echo "★稼働中 pid=${SESS_PID[$i]}"
        else
          # **「死んでいる」と言いません。** 生存を確かめられていないので、
          # 分かっているのは「このセッションがここを cwd にしている」だけ。
          echo "★記録あり pid=${SESS_PID[$i]}"
        fi
        return
        ;;
    esac
    i=$((i + 1))
  done
}

CAND=0
TOTAL=0

while IFS=$'\t' read -r wt br; do
  # 本体と、このスクリプトを動かしている worktree は対象外
  [ "$wt" = "$MAIN" ] && continue
  [ "$wt" = "$SELF" ] && continue
  name=${wt##*/}
  # ★**絞り込みは TOTAL を数える前に。** 後ろに置くと「27 個のうち 1 個」
  # ではなく「1 個のうち 1 個」と出るべき件数が狂います。
  if [ -n "$ONLY" ]; then
    case "$name" in *"$ONLY"*) ;; *) continue ;; esac
  fi
  TOTAL=$((TOTAL + 1))

  # 所有セッション（scratchpad 配下のみ判定できる）
  owner="—"
  case "$wt" in
    */claude/*/scratchpad/*)
      uuid=$(echo "$wt" | sed -nE 's#.*/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/scratchpad/.*#\1#p')
      if [ -n "$uuid" ]; then
        if session_exists "$uuid"; then owner="あり"; else owner="★孤児"; fi
      fi
      ;;
  esac
  # ★**セッション登録の方が強い合図なので、後から上書きします。**
  # scratchpad の判定（パスの UUID）は `.claude/worktrees/` 直下では
  # 何も言えないので、そこを埋めます。
  _si=$(session_in "$wt")
  [ -n "$_si" ] && owner="$_si"
  # ★**印はセッション登録より優先します。** 登録は「いまどこに居るか」しか
  # 言えませんが、印は「これから触る」という宣言なので、居場所が動いても残ります。
  _cl=$(claim_of "$name")
  [ -n "$_cl" ] && owner="$_cl"

  # PR 状態。**「取得失敗」と「該当なし」を区別します。**
  # 区別しないと、gh が転んだだけで「PR なし＝放置」と読んでしまいます
  # （2026-09-08 に実際やりました。#1066 がマージ済なのに「PR なし」と報告）。
  pr="不明"
  # ★**毎周で消します。** 持ち越すと、PR の無い worktree が前の周の
  # squash commit で「マージ済」と判定されます。
  prhead=""; prmerge=""
  # ★**`refs/heads/` を剥がしてから照会します。** `git worktree list --porcelain`
  # は `refs/heads/fix/x` を返し、`gh pr list --head refs/heads/fix/x` は**何も
  # 返しません**。表示のときだけ剥がしていたので、全ブランチが「該当なし」に
  # なっていました —— しかも「取得失敗」ではなく「該当なし」と出るので、
  # **合図が 1 つ静かに減るだけで、壊れていることが分かりません。**
  brname=${br#refs/heads/}
  if [ -n "$GH" ] && [ "$br" != "(detached)" ]; then
    if out=$("$GH" pr list --head "$brname" --state all                --json number,state,headRefOid,mergeCommit                --jq '.[0] | "\(.number) \(.state) \(.headRefOid // "-") \(.mergeCommit.oid // "-")"' 2>/dev/null); then
      # 実測: PR が無いときは `null null - -`（`.[0]` が null でも
      # `// "-"` が効くので、欄の数は変わらない）。
      if [ -z "$out" ] || [ "${out%% *}" = "null" ]; then
        pr="該当なし"
      else
        read -r prnum prstate prhead prmerge <<<"$out"
        pr="$prnum $prstate"
      fi
    else
      pr="取得失敗"
    fi
  fi

  # ── 先行コミットの内容が main にあるか ──────────────────────────────
  #
  # ★**squash マージを「未マージ」と読まないこと。** この repo の PR は
  # squash で入るので、**枝のコミットは 1 本も main に現れません**。
  # `commit_in_main` は追加行を 1 本選んで main を grep しますが、
  # **レビューで直した中間コミットの行は main に残りません**。冒頭の
  # 「Revert は追加行が元の削除行なので必ず外れる」と同じ外れ方で、
  # 向きが「マージ済を未マージと言う」側に倒れます。
  #
  # 実測 (2026-11-10): PR #1837（マージ済）の 1 本目が `grep -qx` を足し、
  # 2 本目でそれを `grep -qxF` に直した。main にあるのは後者だけなので
  # 「★未マージ 1/2」と出て「★残す（未マージ）」になった。同じ日の棚卸しでは
  # **「残す（未マージ）」13 件のうち 11 件が「マージ済 PR・作業なし」**
  # だった（#1731 2/8・#1684 4/6・#1632 4/9・#1683 5/8 …）。
  # **レビューで直した PR ほど残り続ける** —— 残骸を減らす道具として逆です。
  #
  # マージ済の PR なら、**squash commit が main の祖先かどうかで決着します**
  # （どの行を選ぶかに依存しません）。枝の HEAD が PR の head と同じか、
  # その祖先なら、枝の中身は漏れなく main にあります。
  #
  # ★**HEAD が PR の head を越えていたら、この決着は使いません。** PR に
  # 無いコミットが枝に残っているので、「漏れなく main にある」と言えません。
  #
  # ただし **そこで行の照合に戻すと「未マージ」と嘘をつきます。** PR は
  # マージ済だと分かっているのに、照合は PR のコミットを数え直して
  # 「★未マージ 2/4」と出すからです（実測 2026-11-10: `keen-tharp-c9635a`
  # は PR #1602 がマージされた後に origin/main を取り込んでいて、HEAD が
  # その merge commit だった）。
  #
  # 言えるのは「**PR の中身は main にある。その後の先行は読んでいない**」
  # までなので、そう書きます。削除候補にはしません（安全側は変えない）。
  squashed=0
  mergedpr=0
  extra=0
  case "$pr" in *MERGED*)
    wthead=$(git -C "$wt" rev-parse HEAD 2>/dev/null)
    if [ -n "$prmerge" ] && [ "$prmerge" != "-" ] && [ -n "$wthead" ] \
       && git -C "$wt" merge-base --is-ancestor "$prmerge" origin/main 2>/dev/null; then
      mergedpr=1
      if [ "$wthead" = "$prhead" ]; then
        squashed=1
      elif [ -n "$prhead" ] && [ "$prhead" != "-" ] \
           && git -C "$wt" cat-file -e "$prhead" 2>/dev/null; then
        if git -C "$wt" merge-base --is-ancestor "$wthead" "$prhead" 2>/dev/null; then
          squashed=1
        else
          # PR の head より先がある。**本数を数えて出します** ——
          # 「いくつ読めばいいか」が分からないと、読む気になりません。
          #
          # ★**main に既にあるコミットは数えません**（`--not origin/main`）。
          # 素で数えると、main を取り込んだ merge がその分を全部連れてきます。
          # 実測 (2026-11-10): `keen-tharp-c9635a` は「その後 342 件」と出た
          # が、**読む必要があるのは merge commit 1 件だけ**で、341 件は
          # main 自身のコミットだった。**読む気を失わせる数は、読ませない。**
          extra=$(git -C "$wt" rev-list --count "$prhead..$wthead" --not origin/main 2>/dev/null || echo 0)
          # 全部 main にあるなら、枝は何も足していない。
          [ "${extra:-0}" -eq 0 ] && squashed=1
        fi
      fi
    fi
  ;; esac

  ahead=$(git -C "$wt" rev-list --count origin/main..HEAD 2>/dev/null || echo 0)
  merged="—"
  if [ "$squashed" -eq 1 ]; then
    merged="全て main（squash）"
  elif [ "$mergedpr" -eq 1 ]; then
    merged="PR は main（その後 ${extra} 件）"
  elif [ "${ahead:-0}" -gt 0 ]; then
    miss=0; unk=0
    while read -r sha; do
      [ -z "$sha" ] && continue
      case "$(commit_in_main "$wt" "$sha")" in
        無し) miss=$((miss + 1)) ;;
        判定不能) unk=$((unk + 1)) ;;
      esac
    done < <(git -C "$wt" rev-list origin/main..HEAD 2>/dev/null)
    if [ "$miss" -eq 0 ] && [ "$unk" -eq 0 ]; then merged="全て main"
    elif [ "$miss" -eq 0 ]; then merged="main（判定不能 ${unk}）"
    else merged="★未マージ ${miss}/${ahead}"; fi
  else
    merged="全て main"
  fi

  # **CRLF を作業と誤認しない。** 生の差分ではなく実差分を見ます。
  # 実測: 8,318 行の「変更」が、改行を除くとゼロでした。
  real=$(git -C "$wt" diff HEAD --ignore-cr-at-eol -w --shortstat 2>/dev/null | sed 's/^ *//')
  [ -z "$real" ] && real="なし"
  unt=$(git -C "$wt" status --porcelain 2>/dev/null | grep -c '^??')

  # ★**種類まで見る。** 挿入が 1 行も無い差分は「書かれたもの」ではありません。
  ins=$(printf '%s' "$real" | sed -nE 's/.*[^0-9]([0-9]+) insertions?\(\+\).*/\1/p'); ins=${ins:-0}
  shape="—"; nowork=0; gone=0
  if [ ! -d "$wt" ]; then
    # **ディレクトリが消えていても `git worktree list` には残ります。**
    # `git -C` が転ぶと差分は空文字で返るので、黙って「差分なし」に見えます
    # （2026-11-10、別のセッションが作業中に 1 つ消したときに踏みました）。
    # **測れなかったことを、測った結果として出さない。**
    shape="★作業ツリーが無い（測れていない）"; gone=1
  elif [ "$real" = "なし" ] && [ "$unt" -eq 0 ]; then
    shape="差分なし"; nowork=1
  elif [ "$ins" -gt 0 ]; then
    shape="挿入 ${ins} 行"
  else
    newf=$(untracked_new "$wt")
    if [ "${newf:-0}" -gt 0 ]; then
      shape="HEAD に無い未追跡 ${newf} 件"
    else
      lsf=$(git -C "$wt" ls-files 2>/dev/null | wc -l); lsf=${lsf// /}
      headn=$(git -C "$wt" ls-tree -r HEAD --name-only 2>/dev/null | wc -l); headn=${headn// /}
      cmp=$(content_vs_head "$wt")
      case "$cmp" in
        同一*)
          # **「作業が無い」と言い切るので、根拠を出力に書きます。**
          shape="削除のみ・内容は HEAD と${cmp}照合・index ${lsf}/${headn}"
          nowork=1 ;;
        *) shape="削除のみ・内容は HEAD と${cmp}" ;;
      esac
    fi
  fi

  # 削除可と言うのは、独立した合図が 2 つ以上揃ったときだけ
  verdict="要確認"
  signals=0
  [ "$merged" = "全て main" ] && signals=$((signals + 1))
  case "$pr" in *MERGED*) signals=$((signals + 1)) ;; esac
  [ "$owner" = "★孤児" ] && signals=$((signals + 1))
  # ★ここで見るのは差分の**有無ではなく種類**です（$nowork）。削除しか無く、
  # ディスクの中身が HEAD と同一なら、作業はありません。
  if [ "${owner#★印}" != "$owner" ]; then
    # ★**印があるなら、期限切れでも削除候補と言いません。** 期限切れは
    # 「持ち主に確認する理由」であって「消してよい」ではありません。
    # 消すなら印を外してから（scripts/worktree-claim.sh release / expire）。
    verdict="★残す（${owner#★}）"
  elif [ "${owner#★稼働中}" != "$owner" ] || [ "${owner#★記録あり}" != "$owner" ]; then
    # ★**持ち主が居るなら、他の合図がいくつ揃っても削除候補と言いません。**
    # マージ済みでも作業が無くても、そこを cwd にしているセッションが
    # あるなら、消せば足元が消えます。実測 2026-11-10: `cranky-chaplygin`
    # と `wizardly-pascal` がこれに当たり、どちらも稼働中でした。
    verdict="★残す（${owner#★}）"
  elif [ "$gone" -eq 1 ]; then
    verdict="★不在（ディレクトリが無い・git worktree prune）"
  elif [ "$SESS_READABLE" != "1" ]; then
    # ★**所有を測れていないので、削除候補と言いません。** 「分からない」を
    # 「居ない」と読み替えると、稼働中の worktree を消してよいと報告します。
    #
    # ★**`owner = "—"` に限定しないこと。** scratchpad 配下の worktree は、
    # パスの UUID と会話記録（`~/.claude/projects/*.jsonl`）という**別の経路**で
    # `★孤児` / `あり` が付く。登録が読めないと `session_in` がその分類を
    # 上書きできないので、**`★孤児` は「他のセッションが使っている」可能性を
    # 排除できていない**。`★孤児` は合図を 1 つ足すため、限定していた間は
    # **footer が「削除候補は出しません」と言いながら出していた**
    # （Codex の指摘。隔離した repo で再現された）。
    #
    # この分岐に来る時点で `★印` と `★稼働中` / `★記録あり` は上で処理済み。
    verdict="★要確認（所有を測れていません・セッションの登録が読めません）"
  elif [ "$nowork" -eq 1 ] && [ "$squashed" -eq 1 ]; then
    # ★**ここだけ合図 1 つで言い切ります。** 2 つ要求しているのは、どの
    # 合図も推定だからです（行を選ぶ照合は改名・移設・Revert で外れる）。
    # squash commit が main の祖先で、枝の HEAD がその PR の head を
    # 越えていない —— これは推定ではなく、枝の中身が main にあることの
    # 証明なので、数で補う必要がありません。**$signals には足しません**
    # （同じ 1 つの事実を 2 回数えることになります）。
    verdict="削除候補"; CAND=$((CAND + 1))
  elif [ "$nowork" -eq 1 ] && [ "$signals" -ge 2 ]; then
    verdict="削除候補"; CAND=$((CAND + 1))
  elif [ "${merged#★未マージ}" != "$merged" ]; then
    verdict="★残す（未マージ）"
  elif [ "${merged#main（判定不能}" != "$merged" ]; then
    # **判定不能は「未マージ」ではありません。** ここを一緒にすると、
    # 特徴行が選べなかっただけの worktree が「未マージ」として残り続けます
    # （実際、このスクリプト自身の worktree がそうなりました）。
    verdict="★要確認（判定不能あり・差分を読むこと）"
  elif [ "$nowork" -ne 1 ]; then
    verdict="★残す（作業あり）"
  elif [ "$mergedpr" -eq 1 ]; then
    # **「未マージ」とは言いません。** PR の中身が main にあることは
    # 確かめてあり、読んでいないのは PR の head より後の ${extra} 件だけ。
    # 「未マージ」と書くと、読む側は PR ごと未着手だと思います。
    #
    # ★**ここは「作業あり」より後ろに置くこと。** 前に置くと、未コミットの
    # 作業がある worktree でも「要確認」になり、消す人が警告を見ません。
    verdict="★要確認（PR はマージ済・その後 ${extra} 件を読むこと）"
  fi

  if [ "$TSV" = "1" ]; then
    emit "$wt" "$br" "$owner" "$pr" "$merged" "$real" "$shape" "$unt" "$verdict"
  else
    printf '%s  [%s]\n' "$name" "${br#refs/heads/}"
    printf '    所有  %-8s  PR %-18s  先行 %s件 → %s\n' "$owner" "$pr" "${ahead:-0}" "$merged"
    printf '    実差分 %-28s 未追跡 %s件\n' "$real" "$unt"
    printf '    種類   %s\n' "$shape"
    printf '    → %s\n\n' "$verdict"
  fi
done < <(git worktree list --porcelain | awk '
  # ★`$2` ではなく接頭辞の後ろ全部（空白を含むパスのため）
  /^worktree /{w=substr($0, 10)}
  /^branch /{b=$2}
  /^detached/{b="(detached)"}
  /^$/{if(w!=""){print w"\t"b; w="";b=""}}
  END{if(w!="")print w"\t"b}')

# ─── git の登録に無い「殻」も数える ──────────────────────────────────
#
# **ここまでの一覧は `git worktree list` だけを見ている。** ディスク上に
# あって git が知らないディレクトリは、1 件も報告されない。
#
# 実測 (2026-11-10): 登録 24 個に対し、**殻が 22 個**あった。いずれも
# `.` と `..` だけの空ディレクトリで `.git` も無い —— `git worktree remove`
# を通さずに中身を消したか、`prune` 済みのもの。`b64-aptkey`・`ebpfseed`
# のように**作業名だけが残る**ので、何が生きているのか読めなくなる。
#
# 空なのでディスクは食わない。害は「読めなくなること」の方。
# **`MAIN` は本体のディレクトリそのもの。** `dirname` を付けると 1 つ上に
# 行き、`.claude/worktrees` が存在しなくなって **静かに 1 件も報告しない**
# （最初そう書いて、検出 0 件のまま「構文は通った」で済ませかけた）。
SHELL_DIR="$MAIN/.claude/worktrees"
SHELLS=()
if [ -d "$SHELL_DIR" ]; then
  for d in "$SHELL_DIR"/*/; do
    [ -d "$d" ] || continue
    name=$(basename "$d")
    # 登録されているものは上で報告済み。
    #
    # **`-F` を外さない。** 無いとパスが正規表現として解釈され、
    # **両方向に壊れる**（実測。この repo には `redact;C` のように
    # メタ文字を含む名前が実在する）:
    #
    #	偽陰性  未登録の `fix.1` が、登録済みの `fixx1` に一致して
    #	        見落とされる（`.` が任意の 1 文字）
    #	偽陽性  登録済みの `[active]` が自分自身に一致せず、
    #	        **生きている worktree を「消してよい」と報告する**
    #
    # 後者の方が危険。`-x` は行全体、`-F` は文字列そのもの。両方要る。
    if git worktree list --porcelain | grep -qxF "worktree ${d%/}"; then
      continue
    fi
    # **空かどうかで扱いが変わるので、件数まで出す。**
    # 中身があるものを「殻」と呼んで消させてはいけない。
    n=$(find "$d" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l | tr -d ' ')
    SHELLS+=("$name	$n")
  done
fi

# ── 記録に無い消失を突き合わせる ────────────────────────────────────────
#
# ★**記録が 0 行でも「消えていない」とは読みません。** `git worktree remove` を
# 直に叩けば `scripts/worktree-remove.sh` の記録は残らないので、**走行ごとに
# 名前の一覧を控え、次の走行で消えたものを突き合わせます。**
#
# CLAUDE.md が検証 EC2 の変更記録で戒めているのと同じ形: 痕跡に対応する行が
# 無ければ、それは書き忘れた変更です。
#
# 実測 (2026-11-10): 排他が無いことの実演が 1 日で 3 回出て、3 回とも
# 「人が気づいて訊いた」で止まった。うち 1 件（`p119`）は消えた後に
# **どちらが先に動いていたかを誰も辿れなかった**。
# `WORKTREE_SEEN` は**壊し試験のため**にある（運用では設定しない）。
# 「前回の走行から消えた」を試すには前回の控えを作る必要があり、それが
# できないと**この検出だけ一度も走らせずに出荷する**ことになる。
# 2026-11-10 にその型を 2 回踏んでいる（`grep -qx` の穴、バックスラッシュの正規化）。
SEEN="${WORKTREE_SEEN:-$MAIN/.claude/worktrees/.seen}"
REMOVED_LOG="${WORKTREE_REMOVE_LOG:-$MAIN/.claude/worktrees/.removed.log}"
if [ "$TSV" != "1" ] && [ -z "$ONLY" ]; then
  now_list=$(git worktree list --porcelain | sed -n 's/^worktree //p' |
               sed "s#^${MAIN}/.claude/worktrees/##" | grep -vxF "$MAIN" | sort -u)
  had_seen=0; [ -s "$SEEN" ] && had_seen=1
  if [ -s "$SEEN" ]; then
    gone_names=$(comm -23 <(sort -u "$SEEN") <(printf '%s
' "$now_list"))
    unlogged=""
    logged=0
    # ★**控えより新しい記録だけを見ます。** 行のどこかに名前が現れたら
    # 「記録あり」とすると、2 つの外れ方をします（Codex の指摘）:
    #
    #   名前を使い回すと、**昔の削除の記録が以後の未記録削除を永久に隠す**
    #   他の削除の「理由」に名前が出ただけで、記録ありと読める
    #
    # なので (1) 専用の欄 `name=` で照合し、(2) 控えの更新時刻より後に
    # 書かれた行だけを見る。控えは走行ごとに書き直すので、その時刻が
    # 「前回の観測」の境目になります。
    seen_mtime=$(date -u -r "$SEEN" +%s 2>/dev/null || echo 0)
    for g in $gone_names; do
      [ -n "$g" ] || continue
      found=0
      if [ -s "$REMOVED_LOG" ]; then
        while IFS= read -r ln; do
          case "$ln" in *"name=$g "*|*"name=$g") ;; *) continue ;; esac
          ts=${ln%% *}
          ts_s=$(date -u -d "$ts" +%s 2>/dev/null || echo 0)
          # 控えより後に書かれた記録だけを数える
          if [ "${ts_s:-0}" -ge "${seen_mtime:-0}" ]; then found=1; break; fi
        done < "$REMOVED_LOG"
      fi
      if [ "$found" = "1" ]; then logged=$((logged+1)); continue; fi
      unlogged="$unlogged $g"
    done
    # ★**消失が無いときも黙らない。** 以前はこの節が `unlogged` が空なら
    # **1 行も出さなかった**。読む人には「突き合わせた結果 0 件」と
    # 「突き合わせていない」が区別できません。#1870 が初回走行の沈黙を
    # 直したのと同じ形が、**定常状態に残っていた**。
    #
    # 実測 (2026-11-11): 同じ日に 2 回走らせ、1 回目は「初回です」と正しく
    # 言い、**2 回目は何も言わなかった**。控えは 13 件あり照合は走っていたが、
    # 出力からはそれが読めない。
    unlogged_n=0
    for g in $unlogged; do unlogged_n=$((unlogged_n+1)); done
    gone_n=$((logged + unlogged_n))
    seen_n=$(sort -u "$SEEN" | grep -c . || true)
    seen_ts=$(date -u -d "@${seen_mtime:-0}" +%FT%H:%MZ 2>/dev/null || echo 不明)
    echo
    echo "記録を通さない削除の突き合わせ: 控え ${seen_n} 件（${seen_ts}）と比べました"
    echo "  消えた ${gone_n} 件 … 記録あり ${logged} / ★記録なし ${unlogged_n}"
    if [ -n "$unlogged" ]; then
      echo "★前回の走行から消えたのに、記録に無いもの:"
      echo "  （scripts/worktree-remove.sh を通さずに消された。誰が消したかは辿れません）"
      for g in $unlogged; do printf '    %s\n' "$g"; done
    fi
  else
    # ★**控えが無いときに黙らない。** 以前はここで照合ブロックを飛ばし、
    # 無言で控えを書いていた。**出力は「消失なし」と読めるが、実際には
    # 見ていない。** この節のコメント自身が「記録が 0 行でも『消えていない』
    # とは読みません」と書いているのに、初回走行だけがその形だった。
    #
    # 実測 (2026-11-11): #1859 で消失の検出が入った当日、`.seen` が無い
    # まま `.removed.log` だけが育っていた（道具は使われていた）。同日
    # `decide4` が `git worktree remove` を直に叩いて消されたが、**初回の
    # 控えが現在の集合を記録するので、その消失は永久に報告されない。**
    :  # 表示は控えを書いた後（下）で出す —— 書けたかどうかで文言が変わる
  fi

  # ★**控えの書き込みの失敗を飲まない。** 以前は `|| true` で捨てていたので、
  # 「控えを作りました」と言いながら作れていない、が起きうる（Codex の指摘、#1870）。
  # 親ディレクトリが無い新しいチェックアウトや、書けない場所を指したときに起きる。
  # **作れていないと次の走行でも検出できず、同じ表示を永久に繰り返す。**
  if printf '%s
' "$now_list" > "$SEEN" 2>/dev/null; then wrote_seen=1; else wrote_seen=0; fi
  if [ "$had_seen" = "0" ]; then
    echo
    echo "★消えたものは検出できません（前回の控えが無い。初回の走行です）"
    if [ "$wrote_seen" = "1" ]; then
      echo "  控えを作りました。**次の走行から**、記録を通さない削除を突き合わせます。"
    else
      echo "  ★**控えを作れませんでした。** このままでは次の走行でも検出できません"
      echo "  （毎回この表示になります。親ディレクトリの有無と書き込み権限を見てください）"
    fi
    echo "  控え: $SEEN"
  elif [ "$wrote_seen" = "0" ]; then
    echo
    echo "★控えを更新できませんでした（次の走行は古い控えと比べます）"
    echo "  控え: $SEEN"
  fi
fi

# ── 共有ツリーが遅れていないか ──────────────────────────────────────────
#
# ★**遅れていること自体は誰も教えてくれません。** 2026-11-10 に 209 コミット
# 遅れているのが分かったのは、**そこに置いたはずの道具が無かったから**でした。
# 道具（`scripts/shared-tree-sync.sh`）と対にして、ここで出します。
#
# 共有ツリーは全セッションの入口なので、遅れていると:
#   入れたばかりの道具が無い（#1851 の印・#1859 の削除の記録で実際にそうなった）
#   古い世代で測って、気づかなければそのまま報告になる（別セッションが 2 回踏んだ）
if [ "$TSV" != "1" ] && [ -z "$ONLY" ]; then
  behind=$(git -C "$MAIN" rev-list --count HEAD..origin/main 2>/dev/null || echo "")
  if [ -n "$behind" ] && [ "$behind" -gt 0 ] 2>/dev/null; then
    echo
    echo "共有ツリー: ${behind} コミット遅れ（$(git -C "$MAIN" rev-parse --short HEAD 2>/dev/null)）"
    # **何が無いかまで出す。** 件数だけでは「困るのか」が分からない。
    missing=""
    for t in worktree-claim.sh worktree-remove.sh shared-tree-sync.sh; do
      [ -f "$MAIN/scripts/$t" ] || missing="$missing $t"
    done
    [ -n "$missing" ] && echo "  この世代に無い道具:${missing}"
    echo "  → scripts/shared-tree-sync.sh で追従できます（他セッションが居れば断ります）"
  fi
fi

# 直近の削除の記録を出す（**どこを見ればよいかを 1 か所にする**）
if [ "$TSV" != "1" ] && [ -s "$REMOVED_LOG" ]; then
  echo
  echo "直近の削除の記録（$REMOVED_LOG）:"
  tail -5 "$REMOVED_LOG" | sed 's/^/    /'
fi

if [ "$TSV" != "1" ] && [ ${#SHELLS[@]} -gt 0 ]; then
  echo
  echo "git の登録に無いディレクトリ: ${#SHELLS[@]} 個"
  echo "  （git worktree remove を通さずに消された残骸）"
  echo "  ★**空でも消せるとは限りません。** Windows は、そのディレクトリを cwd に"
  echo "    しているプロセスが 1 つでもあると削除を拒みます（中身が空でも）。"
  for e in "${SHELLS[@]}"; do
    nm=${e%%	*}; ct=${e##*	}
    if [ "$ct" = "0" ]; then
      # ★**「消せる」と言わない。** 消せるかどうかは**試さないと分かりません**が、
      # 試す＝消すことなので、**報告だけの道具にはできません**。数えられるのは
      # 中身だけです。
      #
      # 実測 (2026-11-11): 空の殻 6 個に `rmdir` を流して **3 個が通り、3 個が
      # `Device or resource busy` で拒まれた**。中身は隠しファイルを含めて 0 件、
      # PowerShell の `Remove-Item` も「別のプロセスが使用中」で同じく拒否。
      # **握っている相手は特定できません** —— cwd はコマンドラインに出ないので、
      # `Win32_Process` を全走査しても名前は 1 つも現れませんでした。
      # それまでこの行は 6 個すべてを「rmdir で消せる」と断定していた。
      printf '    %-40s 空（削除は試していません）\n' "$nm"
    else
      printf '    %-40s ★%s 項目 → **中身を読むこと**\n' "$nm" "$ct"
    fi
  done
  echo "  消すなら: rmdir .claude/worktrees/<名前>"
  echo "    「Device or resource busy」なら、そこを cwd にしているプロセスが居ます。"
  echo "    そのプロセスが終われば消せます（殻は空なので、残っていても害はありません）。"
fi

if [ "$TSV" != "1" ]; then
  echo "worktree ${TOTAL} 個（本体を除く） / 削除候補 ${CAND} 個"
  echo
  if [ "$SESS_READABLE" != "1" ]; then
    echo "★所有を測れていません（セッションの登録が読めません: $SESS_DIR）"
    echo "   この走行は**削除候補を出しません**（所有の分類が当てにならないため）。"
    echo "   scratchpad 配下は会話記録から「★孤児」「あり」が付くことがありますが、"
    echo "   登録が読めないと**それを上書きできない**ので、やはり当てにしません。"
    echo
  fi
  echo "★このスクリプトは消しません。消す前に:"
  echo "   1. 所有セッションが生きているなら一声かける（停止は終了ではありません）"
  echo "      自分が触るなら先に印を取る: scripts/worktree-claim.sh claim <名前> '理由'"
  echo "      （cwd をルートに置いて絶対パスで触る使い方は、印が無いと検出できません）"
  echo "   2. 未追跡ファイルは中身を見る。捨てるなら退避してから"
  echo "   3. 「判定不能」が残るものは、その差分を自分で開いて読む"
fi
exit 0
