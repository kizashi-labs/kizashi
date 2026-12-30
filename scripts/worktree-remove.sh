#!/usr/bin/env bash
# worktree を**記録を残して**消す。印・持ち主・中身を確かめてから消す。
#
# 使い方:
#   scripts/worktree-remove.sh <名前> '理由'
#   scripts/worktree-remove.sh --dry-run <名前> '理由'    # 判定だけ出して消さない
#
# ## なぜ要るのか
#
# 印（`scripts/worktree-claim.sh`、#1851）は「**これからやる**」の宣言で、
# 検証 EC2 の `.verify-in-progress` に対応する。**足りないのは「済んだ削除」の
# 履歴**で、あちらの `edr-change`（`scripts/ec2-change-log.sh`）に当たるものが
# worktree 側には無かった。
#
# **実測 (2026-11-10)**: 排他が無いことの実演が 1 日で 3 回出て、**3 回とも
# 「人が気づいて訊いた」で止まった**。そのうち 1 件（`p119`）では、消えた後に
# 「どちらが先に動いていたか」を誰も辿れなかった —— 消した側の記録が無く、
# 消された側は自分の worktree が無くなったことしか分からなかった。
#
# ★**止めることと同じくらい、後から辿れることが効く。** worktree は作り直せるが、
# **未コミットの作業は戻らない**（同日、ある worktree に 71 行あった）。
#
# ## 記録を通さない削除は検出する
#
# `git worktree remove` を直に叩けばこの記録は残らない。**それを「消えていない」
# と読まないために、棚卸しが走るたびに名前の一覧を控え、次の走行で消えたものを
# 突き合わせる**（`.claude/worktrees/.seen`）。記録に無い消失は棚卸しが出す。
#
# CLAUDE.md が EC2 の変更記録で戒めているのと同じ形: **記録が 0 行でも
# 「変わっていない」とは読まない。**
#
# ## 終了コード
#   0  消した（または --dry-run で判定を出した）
#   2  使い方の誤り・対象が無い
#   3  消さなかった（他人の印がある／未コミットの作業がある）
set -uo pipefail

git rev-parse --git-dir >/dev/null 2>&1 || { echo "リポジトリの中で実行してください" >&2; exit 2; }

# ★**worktree のパスを `awk '{print $2}'` で取らないこと。** パスに空白が
# 含まれると最初の 1 語しか取れず、この後の `cd` や突き合わせが静かに外れる
# （Codex の指摘。`repo with spaces` で `.../sp` に切れて `cd` 失敗を実測）。
MAIN=$(git worktree list --porcelain | sed -n 's/^worktree //p' | head -1)
[ -n "$MAIN" ] || { echo "本体の worktree を特定できません" >&2; exit 2; }
WT_DIR="$MAIN/.claude/worktrees"
LOG="${WORKTREE_REMOVE_LOG:-$WT_DIR/.removed.log}"
CLAIM_DIR="${WORKTREE_CLAIM_DIR:-$WT_DIR/.claims}"
ME="${CLAUDE_CODE_HOST_SESSION_ID:-}"

DRY=0
[ "${1:-}" = "--dry-run" ] && { DRY=1; shift; }

name="${1:-}"
[ -n "$name" ] || { echo "使い方: scripts/worktree-remove.sh [--dry-run] <名前> '理由'" >&2; exit 2; }
shift
reason="${*:-}"
[ -n "$reason" ] || { echo "理由が要ります（記録に残します）" >&2; exit 2; }

WT="$WT_DIR/$name"
[ -d "$WT" ] || { echo "$name: ディレクトリがありません" >&2; exit 2; }

# ── 印を**自分で取ってから**検査する ──────────────────────────────────────
#
# ★**見るだけでは足りません。** 印が無いのを確かめてから検査して消す形だと、
# **その隙間で他のセッションが印を取れます** —— とくに下の `gh` の照会は
# ネットワーク往復が入るので隙間が広い。取った側は「取れた」と言われたのに
# worktree を消される（Codex の指摘で、照会を止めて再現された）。
#
# 検証 EC2 側の `verify-marker.sh` が「見てから書く、にしない」と書いているのと
# 同じ理由です（2026-10-05 に 2 回踏んだ形）。**取得そのものを排他にします。**
#
# すでに自分の印があるなら、それを持ったまま進みます（作業前に claim して
# から消す、という普通の順番を壊さないため）。
f="$CLAIM_DIR/$name"; sh="$f.shadow"
CLAIMER="$(dirname "$0")/worktree-claim.sh"
claimed_here=0
if [ -x "$CLAIMER" ] || [ -f "$CLAIMER" ]; then
  if out=$(bash "$CLAIMER" claim "$name" "worktree-remove.sh: ${reason}" 2>&1); then
    claimed_here=1
  else
    # 取れなかった。**自分の印なら進み、他人の印なら消しません。**
    src=""; [ -s "$f" ] && src="$f"; [ -z "$src" ] && [ -s "$sh" ] && src="$sh"
    own=$(head -n1 "${src:-/dev/null}" 2>/dev/null | awk '{print $1}')
    if [ -z "$src" ] || [ "$own" != "$ME" ]; then
      echo "$name の印を取れませんでした。消しません:" >&2
      printf '%s\n' "$out" >&2
      echo "（持ち主に確認してください。期限切れなら scripts/worktree-claim.sh expire）" >&2
      exit 3
    fi
  fi
else
  echo "scripts/worktree-claim.sh が見つかりません。印を取れないので消しません" >&2
  exit 2
fi

# 失敗して抜けるときは、**自分がこの実行で取った印だけ**を外す
# （もとから持っていた印は残す）。
release_if_ours() { [ "$claimed_here" = "1" ] && bash "$CLAIMER" release "$name" >/dev/null 2>&1; }

# ── 中身を測る。**未コミットの作業があれば消さない** ──────────────────────
#
# ★**`-w` を使いません。** CRLF を無視するのに全部の空白を無視する必要は
# ありません。`-w` は**文字列の中や字下げの空白の変更も消す**ので、
# `print("a b")` → `print("ab")` が「作業なし」になります（Codex の指摘。
# 手元で再現: `-w` 付きは空、無しは 1 file changed）。
# **棚卸しは報告だけなので `-w` でよいが、消す側は厳しい方に倒します。**
#
# ★**index を別に見ます。** ステージした後に作業ファイルを HEAD の内容へ
# 戻すと、`git diff HEAD` は空になるのに index には作業が残ります（同再現:
# `git diff HEAD` 空 / `git diff --cached HEAD` は 1 file changed）。
# CLAUDE.md は逆向きの罠（`git diff` だけではステージ済みを見ない）を
# 戒めていますが、**`HEAD` を付けても index は見えません。**
br=$(git -C "$WT" rev-parse --abbrev-ref HEAD 2>/dev/null)
head_sha=$(git -C "$WT" rev-parse HEAD 2>/dev/null)
# 作業ツリー vs HEAD（CRLF だけは無視する）
real=$(git -C "$WT" diff HEAD --ignore-cr-at-eol --shortstat 2>/dev/null | sed 's/^ *//')
# index vs HEAD（ステージ済みだけが残っている場合を拾う）
staged=$(git -C "$WT" diff --cached HEAD --ignore-cr-at-eol --shortstat 2>/dev/null | sed 's/^ *//')
unt=$(git -C "$WT" ls-files --others --exclude-standard 2>/dev/null | wc -l); unt=${unt// /}
[ -z "$real" ] && real="なし"
[ -z "$staged" ] && staged="なし"

if [ "$real" != "なし" ] || [ "$staged" != "なし" ] || [ "${unt:-0}" -gt 0 ]; then
  echo "$name には未コミットの作業があります。消しません:" >&2
  echo "  作業ツリー $real" >&2
  echo "  index      $staged" >&2
  echo "  未追跡     ${unt} 件" >&2
  echo "（退避してから消すこと。棚卸しの注意書き 2 番）" >&2
  release_if_ours
  exit 3
fi

# PR の状態（取れなければ「不明」。**「該当なし」と区別する**）
pr="不明"
if command -v gh >/dev/null 2>&1 && [ "$br" != "HEAD" ]; then
  if out=$(gh pr list --head "${br#refs/heads/}" --state all --json number,state \
             --jq '.[0] | "#\(.number) \(.state)"' 2>/dev/null); then
    case "$out" in ""|"#null null"|null) pr="該当なし" ;; *) pr="$out" ;; esac
  else
    pr="取得失敗"
  fi
fi

# ★**名前は専用の欄に書きます**（`name=`）。最初は裸の名前だったので、
# **他の削除の「理由」に名前が出ただけで記録ありと読めました**（Codex の指摘）。
line="$(date -u +%FT%H:%MZ) ${ME:-名乗りなし} name=$name br=${br} head=${head_sha:0:9} pr=${pr} 理由=${reason}"

if [ "$DRY" = "1" ]; then
  echo "消せます。記録する行:"
  echo "  $line"
  release_if_ours
  exit 0
fi

# ★**記録を先に書く。** 消してから書くと、消した直後に落ちた場合に
# 「誰も消していない worktree が消えている」状態が残る（EC2 側の
# 「痕跡に対応する行が無い＝書き忘れた変更」と同じ形）。
mkdir -p "$(dirname "$LOG")" 2>/dev/null || true
printf '%s\n' "$line" >> "$LOG" || { echo "記録を書けません: $LOG" >&2; exit 2; }

git worktree remove --force "$WT" >/dev/null 2>&1
rc=$?
# 登録が外れてもディレクトリが残ることがある（Windows のファイルロック）。
# **残っても「消えていない」とは言わない** —— 棚卸しが殻として出す（#1837）。
if [ -d "$WT" ]; then
  rmdir "$WT" 2>/dev/null
fi

reg=$(git worktree list --porcelain | grep -cxF "worktree ${WT}")
if [ "$reg" -ne 0 ]; then
  printf '%s %s name=%s ★削除に失敗（登録が残っています。exit=%s）\n' \
    "$(date -u +%FT%H:%MZ)" "${ME:-名乗りなし}" "$name" "$rc" >> "$LOG"
  echo "$name: 削除に失敗しました（登録が残っています）" >&2
  release_if_ours
  exit 2
fi

# 消し終えたら自分の印を外す（他人の印は上で弾いている）。
# ここは `release` を通す —— `rm` しないのが印の約束。
bash "$CLAIMER" release "$name" >/dev/null 2>&1

if [ -d "$WT" ]; then
  echo "$name: 登録は外しました。ディレクトリが残っています（空の殻。棚卸しが出します）"
else
  echo "$name: 消しました"
fi
echo "記録: $LOG"
exit 0
