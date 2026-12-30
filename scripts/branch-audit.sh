#!/usr/bin/env bash
#
# ローカル枝の棚卸し。**報告だけで、削除はしない。**
#
# ★**worktree の棚卸し（scripts/worktree-audit.sh）の枝版です。** 2026-11-12 の
# 時点で worktree は 7 個なのに**ローカル枝は 308 本**あり、300 本以上が
# worktree を持たない枝でした。worktree 側と同じ精度で測れる道具が無かったので、
# 誰も棚卸しできませんでした。
#
# ★**squash マージでは、祖先関係も `git cherry` も判定に使えません。**
# 2026-11-11 に 3 本の枝で確かめています:
#
#   git cherry origin/main <枝>      main に入っている内容でも `+` を返す（patch-id が別）
#   git rev-list origin/main..<枝>   squash なので必ず 1 件以上残る
#   git diff origin/main <枝>        main が進んだ分まで出る（210 ファイルと出た）
#   git diff $(merge-base) <枝>      ★枝が持ち込んだ分だけ。これが正しい
#
# なので主判定は **PR の状態**にしています（worktree 側の #1842 で検証した形と
# 同じ）。PR が引けない枝だけ、内容で測ります。
#
# ★**「PR が無い」と「PR を引けていない」を混同しないこと。** gh が無い・失敗した
# ときに「PR なし」と出すと、**マージ済みの枝を「内容あり」として残し続け、
# 未マージの枝を消してよいと読める**両方向の誤りになります。引けなければ
# そう言って、削除候補を 1 件も出しません（#1877・#1882 と同じ方針）。
set -u

usage() {
  cat >&2 <<'USAGE'
使い方: scripts/branch-audit.sh [--only <語>]

  --only <語>   名前に <語> を含む枝だけを見る（壊し試験と部分確認のため）

このスクリプトは**消しません**。削除は人が判断して `git branch -D` を打つこと。
USAGE
}

ONLY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --only) ONLY="${2:-}"; shift 2 || { usage; exit 2; } ;;
    -h|--help) usage; exit 0 ;;
    *) echo "不明な引数: $1" >&2; usage; exit 2 ;;
  esac
done

git rev-parse --git-dir >/dev/null 2>&1 || { echo "リポジトリの中で実行してください" >&2; exit 2; }

# ★**`awk '{print $2}'` で取らないこと。** パスに空白が含まれると最初の
# 1 語しか取れず、この直後の `cd` が落ちる（または別のディレクトリに入る）。
# Codex の指摘。`repo with spaces` という名前のチェックアウトで再現した
# （`repo` に入ろうとして exit 1）。
MAIN=$(git worktree list --porcelain | sed -n 's/^worktree //p' | head -1)
[ -n "$MAIN" ] || { echo "本体の worktree を特定できません" >&2; exit 2; }
cd "$MAIN" || exit 1

git fetch -q origin main 2>/dev/null || echo "警告: origin/main を取得できません。判定は古い main に対するものです" >&2
MAIN_TREE=$(git rev-parse "origin/main^{tree}" 2>/dev/null || echo "")

# ★**このクローンは浅いことがあります。** そのときローカルの祖先関係は
# **境界より古いものを辿れません** —— `git merge-base` が空を返し、マージ済みの
# 枝でも「マージ先が main に見えません」になります。
#
# 実測 (2026-11-12): 309 本の初回走行で 93 本が要確認になり、その多くがこれ。
# main のローカル履歴は 1,246 commit なのに、`backup/gates-work-20260901` は
# 2,711・`claude/busy-brahmagupta-8f132e` は 3,067 commit 先まで届いていた。
# **曖昧だったのではなく、手元に履歴が無かった。**
#
# なので**マージ済みの判定は GitHub 側の `baseRefName` で行い**、ローカルの
# 祖先関係は「取れたときの裏づけ」に落とします。浅いことは出力に書きます
# （黙って判定できないのが一番悪い）。
SHALLOW=$(git rev-parse --is-shallow-repository 2>/dev/null || echo unknown)

# ── PR の一覧を 1 回で引く ──────────────────────────────────────────────
#
# 枝ごとに `gh` を呼ぶと 300 往復になるので、まとめて引いて手元で突き合わせる。
# 実測 (2026-11-12): 1,867 件を 18 秒で 1 回。
PR_JSON="${BRANCH_AUDIT_PR_JSON:-}"
PR_OK=0
TMP=""
if [ -n "$PR_JSON" ]; then
  [ -s "$PR_JSON" ] && PR_OK=1 || echo "警告: BRANCH_AUDIT_PR_JSON が空です: $PR_JSON" >&2
else
  GH=""
  for c in gh "/c/Program Files/GitHub CLI/gh.exe"; do command -v "$c" >/dev/null 2>&1 && GH="$c" && break; done
  if [ -n "$GH" ]; then
    TMP=$(mktemp) || TMP=""
    if [ -n "$TMP" ] && "$GH" pr list --state all --limit 3000 \
         --json number,state,headRefName,headRefOid,mergeCommit,baseRefName > "$TMP" 2>/dev/null && [ -s "$TMP" ]; then
      PR_JSON="$TMP"; PR_OK=1
    fi
  fi
fi
cleanup() { [ -n "${TMP:-}" ] && rm -f "$TMP"; [ -n "${PR_TSV:-}" ] && rm -f "$PR_TSV"; }
trap cleanup EXIT

# 枝名 → 「番号 状態 頭 マージコミット」（同名が複数あれば番号が大きいもの）
declare -A PR_NUM PR_STATE PR_HEAD PR_MERGE PR_BASE
# ★**解析の終了コードを見ること。** プロセス置換（`< <(python3 …)`）の失敗は
# 呼び出し側に伝わらないので、`python3` が無い・JSON が壊れていると**表は空の
# まま `PR_OK=1` が残り**、全部の枝が「PR なし」として内容判定に落ちます。
# その結果**PR の状態を読めていないのに削除候補を出します** —— この道具が
# 避けようとしている誤りそのもの（Codex の指摘。壊れた JSON で削除候補 1 本と
# 終了コード 0 を再現）。一度ファイルに書き出して、成功したときだけ読みます。
PR_TSV=""
if [ "$PR_OK" = "1" ]; then
  PR_TSV=$(mktemp 2>/dev/null) || PR_TSV=""
  if [ -z "$PR_TSV" ]; then
    PR_OK=0
    echo "警告: 一時ファイルを作れないので PR の一覧を読めません" >&2
  elif ! python3 - "$PR_JSON" > "$PR_TSV" 2>/dev/null <<'PY'
import json, io, sys
rows = json.load(io.open(sys.argv[1], encoding='utf-8'))
out = []
for p in rows:
    mc = p.get('mergeCommit') or {}
    out.append(u'\t'.join([
        p.get('headRefName') or '', str(p.get('number') or 0),
        p.get('state') or '', p.get('headRefOid') or '', mc.get('oid') or '',
        p.get('baseRefName') or '',
    ]))
sys.stdout.buffer.write((u'\n'.join(out) + u'\n').encode('utf-8'))
PY
  then
    PR_OK=0
    echo "警告: PR の一覧を読めません（python3 が無いか JSON が壊れています）: $PR_JSON" >&2
  else
    while IFS=$'\t' read -r nm num st hd mc bs; do
      [ -n "$nm" ] || continue
      cur="${PR_NUM[$nm]:-0}"
      if [ "$num" -gt "$cur" ] 2>/dev/null; then
        PR_NUM[$nm]=$num; PR_STATE[$nm]=$st; PR_HEAD[$nm]=$hd; PR_MERGE[$nm]=$mc; PR_BASE[$nm]=$bs
      fi
    done < "$PR_TSV"
  fi
fi

# ── worktree が使っている枝は触らない ──────────────────────────────────
declare -A IN_WT
while IFS= read -r line; do
  case "$line" in
    "branch refs/heads/"*) IN_WT["${line#branch refs/heads/}"]=1 ;;
  esac
done < <(git worktree list --porcelain)

CAND=0; KEEP=0; CHECK=0; WT=0
declare -a CAND_LINES=() KEEP_LINES=() CHECK_LINES=() WT_LINES=()

while IFS= read -r b; do
  [ -n "$b" ] || continue
  [ -n "$ONLY" ] && case "$b" in *"$ONLY"*) ;; *) continue ;; esac
  head_sha=$(git rev-parse "$b" 2>/dev/null)

  if [ -n "${IN_WT[$b]:-}" ]; then
    WT=$((WT+1)); WT_LINES+=("$(printf '%-52s %s  worktree が使用中' "$b" "${head_sha:0:9}")"); continue
  fi

  num="${PR_NUM[$b]:-}"; st="${PR_STATE[$b]:-}"; phead="${PR_HEAD[$b]:-}"; pmerge="${PR_MERGE[$b]:-}"
  pbase="${PR_BASE[$b]:-}"
  verdict=""; detail=""

  if [ "$PR_OK" != "1" ]; then
    # ★引けていないので「PR なし」と言わない
    verdict="CHECK"; detail="PR を引けていません（gh が無いか失敗）"
  elif [ -n "$num" ] && [ "$st" = "MERGED" ]; then
    if [ -n "$pbase" ] && [ "$pbase" != "main" ]; then
      # main 以外へ入った PR。main に在るとは限らない
      verdict="CHECK"; detail="PR #$num は MERGED だが入り先が **$pbase**（main ではありません）"
    elif [ -z "$pbase" ]; then
      verdict="CHECK"; detail="PR #$num の入り先を引けていません"
    else
      # ★入り先が main で MERGED。**これは GitHub 側の事実**なので、手元の
      # 祖先関係が辿れなくても「マージ済み」と言える。
      local_ok=0
      [ -n "$pmerge" ] && git merge-base --is-ancestor "$pmerge" origin/main 2>/dev/null && local_ok=1
      if [ "$head_sha" = "$phead" ]; then
        extra=0
      elif git cat-file -e "${phead}^{commit}" 2>/dev/null; then
        if git merge-base --is-ancestor "$head_sha" "$phead" 2>/dev/null; then extra=0
        # ★**`--not origin/main` を落とさないこと。** 枝が main を取り込んで
        # いると、main 自身のコミットまで「その後 N 件」に数える。
        # 実測 (2026-11-12): fix/mutate-windows-check で **71 件と出たが、
        # 枝の固有は 1 件**だった（この退行は自分で入れて、出力を読んで気づいた）。
        else extra=$(git rev-list --count "$phead..$head_sha" --not origin/main 2>/dev/null || echo 1)
        fi
      else
        extra=""   # PR の頭が手元に無い → 先行の有無を測れない
      fi
      if [ -z "$extra" ]; then
        verdict="CHECK"; detail="PR #$num マージ済み・**PR の頭が手元に無く先行を測れません**"
      elif [ "$extra" -eq 0 ] 2>/dev/null; then
        verdict="CAND"
        if [ "$local_ok" = "1" ]; then detail="PR #$num マージ済み（頭も PR の範囲内）"
        else detail="PR #$num マージ済み（GitHub 側。浅いので手元では辿れません）"
        fi
      else
        verdict="KEEP"; detail="PR #$num は main・**その後 ${extra} 件**"
      fi
    fi
  elif [ -n "$num" ] && [ "$st" = "OPEN" ]; then
    verdict="KEEP"; detail="PR #$num が開いています"
  elif [ -n "$num" ]; then
    verdict="CHECK"; detail="PR #$num は $st（マージされていません）"
  else
    # PR が無い枝 —— 内容で測る
    base=$(git merge-base origin/main "$b" 2>/dev/null || echo "")
    if [ -z "$base" ]; then
      if [ "$SHALLOW" = "true" ]; then
        verdict="CHECK"; detail="**浅いクローンのため判定できません**（枝の履歴が境界の外）"
      else
        verdict="CHECK"; detail="main と共通の祖先がありません（無関係な履歴）"
      fi
    elif git diff --quiet "$base" "$b" -- 2>/dev/null; then
      verdict="CAND"; detail="PR なし・枝が持ち込む差分なし"
    else
      t=$(git merge-tree --write-tree origin/main "$b" 2>/dev/null)
      if [ -n "$MAIN_TREE" ] && [ "$t" = "$MAIN_TREE" ]; then
        verdict="CAND"; detail="PR なし・合流しても main が変わらない（内容は main にある）"
      else
        ss=$(git diff "$base" "$b" --ignore-cr-at-eol --shortstat -- 2>/dev/null | sed 's/^ *//')
        verdict="KEEP"; detail="PR なし・**内容あり**（${ss:-不明}）"
      fi
    fi
  fi

  line="$(printf '%-52s %s  %s' "$b" "${head_sha:0:9}" "$detail")"
  case "$verdict" in
    CAND) CAND=$((CAND+1)); CAND_LINES+=("$line") ;;
    KEEP) KEEP=$((KEEP+1)); KEEP_LINES+=("$line") ;;
    *)    CHECK=$((CHECK+1)); CHECK_LINES+=("$line") ;;
  esac
done < <(git for-each-ref --format='%(refname:short)' refs/heads/ | sort)

pr() { printf '%s\n' "$@"; }

if [ ${#CAND_LINES[@]} -gt 0 ]; then
  echo
  echo "削除候補（${CAND} 本）"
  pr "${CAND_LINES[@]}" | sed 's/^/  /'
fi
if [ ${#CHECK_LINES[@]} -gt 0 ]; then
  echo
  echo "★要確認（${CHECK} 本）—— 自分で中身を見ること"
  pr "${CHECK_LINES[@]}" | sed 's/^/  /'
fi
if [ ${#KEEP_LINES[@]} -gt 0 ]; then
  echo
  echo "残す（${KEEP} 本）"
  pr "${KEEP_LINES[@]}" | sed 's/^/  /'
fi
if [ ${#WT_LINES[@]} -gt 0 ]; then
  echo
  echo "worktree が使用中（${WT} 本）—— 枝を消すと worktree が壊れます"
  pr "${WT_LINES[@]}" | sed 's/^/  /'
fi

echo
echo "枝 $((CAND+KEEP+CHECK+WT)) 本 / 削除候補 ${CAND} 本"
if [ "$SHALLOW" = "true" ]; then
  echo
  echo "★**このクローンは浅い**ので、境界より古い枝は手元で祖先関係を辿れません。"
  echo "   マージ済みの判定は GitHub 側の PR（入り先が main で MERGED）で行っています。"
  echo "   手元でも確かめたいなら git fetch --unshallow（全セッション共有のクローンを"
  echo "   太らせるので、独断で打たないこと）。"
fi
if [ "$PR_OK" != "1" ]; then
  echo
  echo "★**PR の一覧を引けていません。** この走行は削除候補を出しません"
  echo "   （「PR が無い」と「PR を引けていない」は別です。gh の認証を見てください）"
fi
cat <<'TAIL'

★このスクリプトは消しません。消す前に、**場合ごとに違う確かめ方**をすること:

   1. PR があるもの —— **枝の頭が PR の頭と一致（または PR の頭の祖先）**で、
      PR のマージコミットが origin/main の祖先であることを見る
        gh pr view <番号> --json headRefOid,mergeCommit
        git merge-base --is-ancestor <マージコミット> origin/main
      ★**ファイルを main と比べても判定できません。** マージ後に main が進むと
        差分が出ます（実測: chore/release-1.4.28 は CHANGELOG が 415 行違う。
        中身はマージ済みで、main が後から 415 行増えただけ）。

   2. PR が無いもの —— 枝が持ち込んだ分を見る（main との差ではない）
        base=$(git merge-base origin/main <枝>); git diff $base <枝> --stat

   3. どちらでも、次の 3 つは **squash 相手には使えません**（いずれも実測）
        git cherry origin/main <枝>      main にある内容でも + を返す
        git rev-list origin/main..<枝>   squash なので必ず残る
        git diff origin/main <枝>        main が進んだ分まで出る

   4. worktree が使っている枝は消さない（上の節に出ます）
   5. 消すときは `git branch -D`（`-d` は squash マージ済みの枝を拒みます）
TAIL
