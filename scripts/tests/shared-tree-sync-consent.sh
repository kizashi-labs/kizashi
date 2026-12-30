#!/usr/bin/env bash
# shared-tree-sync.sh の「同意」と「印の順序」を、使い捨てのリポジトリで測る。
#
# **本物の共有ツリーには一切触らない。** 上流（bare）と作業ツリーを一時ディレクトリ
# に建て、セッションの登録も偽物を渡す（`SHARED_TREE_SESS_DIR`）。
#
# ## なぜ形のゲートでは足りないのか
#
# 守りたいのは「同意を取っていない当事者が居たら断る」という**挙動**で、
# 書き方ではない。正規表現で `--allow-others=*` の有無を見る検査は、解釈を
# 1 行変えただけで通ってしまう（[[reference_shape_gate_blind_spots]] の形）。
#
# ## 何を測るか（8 件）
#
#   1. 同意なし              断る（3）／そのまま渡せる一覧を出す
#   2. 真偽値の --allow-others  受けない（2）
#   3. 片方だけ同意          残りを名指しで断る（3）
#   4. 全員の同意            通る（--dry-run なので HEAD は動かない）
#   5. 余計な同意が混ざる    通る／当事者でないことを見せる
#   6. 空の一覧              使い方の誤り（2）
#   7. 当事者が居ない        同意なしで通る／実際に入れ替わる／記録が残る／印が外れる
#   8 ★他人の印がある         **測る前に**断る（世代の行を出さない・HEAD を動かさない）
#
# 8 が B の中身。印を測った後に取っていた旧実装では、2 つの syncer が同時に測って
# 両方通る隙間が残っていた（2026-11-18、#1972 の後に指摘された）。
set -uo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
TOOLS=${TOOLS:-$(cd "$HERE/.." && pwd)}
[ -f "$TOOLS/shared-tree-sync.sh" ] || { echo "道具が見つかりません: $TOOLS" >&2; exit 2; }

command -v git >/dev/null 2>&1 || { echo "git がありません" >&2; exit 2; }

TMP=$(mktemp -d)
trap 'rm -rf "$TMP" 2>/dev/null || true' EXIT
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com
export GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
export GIT_CONFIG_NOSYSTEM=1

fails=0
ok()   { printf '  ok   %s\n' "$*"; }
bad()  { printf '  ★NG  %s\n' "$*" >&2; fails=$((fails + 1)); }

# ── 使い捨ての共有ツリー（1 コミット遅れた detached）────────────────────
git init -q --bare -b main "$TMP/up.git"
git clone -q "$TMP/up.git" "$TMP/shared" 2>/dev/null
cd "$TMP/shared" || exit 2
printf '.claude/\n' > .gitignore          # 本物と同じく .claude は無視する
printf 'one\n' > f.txt
git add -A >/dev/null && git commit -qm one && git push -q origin main
FIRST=$(git rev-parse HEAD)
git clone -q "$TMP/up.git" "$TMP/other" 2>/dev/null
( cd "$TMP/other" && printf 'two\n' > f.txt && git add -A >/dev/null \
    && git commit -qm two && git push -q origin main )
cd "$TMP/shared" || exit 2
git fetch -q origin main
git checkout -q --detach "$FIRST"
TGT=$(git rev-parse origin/main)

SESS="$TMP/sessions"; mkdir -p "$SESS"
mk() { # pid host 名前
  printf '{"cwd":"%s","hostSessionId":"%s","sessionId":"abcdef12-0000","name":"%s","status":"idle"}\n' \
    "$TMP/shared" "$2" "$3" > "$SESS/$1.json"
}
reset_tree() { git -C "$TMP/shared" checkout -q --detach "$FIRST"; }

# 名乗り（hostSessionId）が空の登録。**壊れた登録を模す**ので mk とは別にする。
mk_nameless() { # pid
  printf '{"cwd":"%s","hostSessionId":"","sessionId":"abcdef12-0000","name":"名乗りの無いセッション","status":"idle"}\n' \
    "$TMP/shared" > "$SESS/$1.json"
}

OUT=""; RC=0
# 印の置き場は**件ごとに分ける。** 1 つを共有すると、前の件が残した影
# （`<名前>.shadow`。道具を通さない `rm` でも錠が外れないための仕掛け）が
# 次の件の `claim` を黙って失敗させ、**検査台の都合で NG が出る**
# （実際にこれで 1 件外した）。
CLAIMS="$TMP/claims-default"
# 宣言（常時同意）の置き場も件ごとに分ける。前の件の宣言が残ると、
# **次の件が「聞かずに通った」理由を取り違える。**
CDIR="$TMP/consent-default"
run() { # 引数… ：cwd は使い捨てツリーの中（git rev-parse は cwd に対して打たれる）
  OUT=$(cd "$TMP/shared" && SHARED_TREE_SESS_DIR="$SESS" \
          CLAUDE_CODE_HOST_SESSION_ID=local_me \
          SHARED_TREE_SYNC_LOG="$TMP/sync.log" \
          WORKTREE_CLAIM_DIR="$CLAIMS" \
          SHARED_TREE_CONSENT_DIR="$CDIR" \
          bash "$TOOLS/shared-tree-sync.sh" "$@" 2>&1)
  RC=$?
}

# 他のセッションが自分で書いた宣言を模す。**道具を通さずに書く**のは、
# 他人の host id の分を道具からは書けないため（それがこの仕組みの要）。
decl() { # host [期限]
  mkdir -p "$CDIR"
  {
    printf 'host %s\n' "$1"
    printf 'name 宣言したセッション\n'
    printf '出した 2026-01-01T00:00Z\n'
    [ -n "${2:-}" ] && printf '期限 %s\n' "$2"
    printf '理由 cwd にしているだけ（試験）\n'
  } > "$CDIR/$1"
}
future() { date -u -d '+90 minutes' +%FT%H:%MZ; }
past()   { date -u -d '-90 minutes' +%FT%H:%MZ; }
head_is() { [ "$(git -C "$TMP/shared" rev-parse HEAD)" = "$1" ]; }

mk 1001 local_aaaa1111 'セッション A'
mk 1002 local_bbbb2222 'セッション B'

echo "== 1. 同意なし"
run --dry-run
[ "$RC" = "3" ] && ok "断った（3）" || bad "終了コードが 3 ではありません: $RC"
case "$OUT" in
  *"--allow-others=local_aaaa1111,local_bbbb2222"*)
    ok "そのまま渡せる一覧を出した" ;;
  *) bad "渡せる一覧を出していません（手で写させることになります）"$'\n'"$OUT" ;;
esac

echo "== 2. 真偽値の --allow-others"
run --allow-others
[ "$RC" = "2" ] && ok "受けなかった（2）" || bad "真偽値の形を受けています: $RC"
head_is "$FIRST" && ok "HEAD は動いていない" || bad "HEAD が動きました"

echo "== 3. 片方だけ同意"
run --dry-run --allow-others=local_aaaa1111
[ "$RC" = "3" ] && ok "断った（3）" || bad "終了コードが 3 ではありません: $RC"
case "$OUT" in
  *local_bbbb2222*) ok "同意していない相手を名指しした" ;;
  *) bad "誰の同意が無いのかを出していません"$'\n'"$OUT" ;;
esac

echo "== 4. 全員の同意（--dry-run）"
run --dry-run --allow-others=local_aaaa1111,local_bbbb2222
[ "$RC" = "0" ] && ok "通った（0）" || bad "通りません: $RC"$'\n'"$OUT"
head_is "$FIRST" && ok "--dry-run なので HEAD は動いていない" || bad "--dry-run で HEAD が動きました"

echo "== 5. 余計な同意が混ざる"
run --dry-run --allow-others=local_aaaa1111,local_bbbb2222,local_cccc3333
[ "$RC" = "0" ] && ok "通った（0）" || bad "通りません: $RC"
case "$OUT" in
  *local_cccc3333*) ok "当事者でない同意を見せた" ;;
  *) bad "集合が動いたことを見せていません（聞いた相手と居る相手は同じではありません）" ;;
esac

echo "== 6. 空の一覧"
run --allow-others=
[ "$RC" = "2" ] && ok "使い方の誤りとして断った（2）" || bad "空の一覧を受けています: $RC"
head_is "$FIRST" && ok "HEAD は動いていない" || bad "HEAD が動きました"

echo "== 7. 当事者が居ない（実際に入れ替わる）"
rm -f "$SESS"/*.json
run
[ "$RC" = "0" ] && ok "通った（0）" || bad "通りません: $RC"$'\n'"$OUT"
head_is "$TGT" && ok "入れ替わった" || bad "入れ替わっていません"
if [ -s "$TMP/sync.log" ]; then ok "記録が残った"; else bad "記録が残っていません"; fi
left=$(ls -A "$CLAIMS" 2>/dev/null | grep -c . || true)
[ "${left:-0}" = "0" ] && ok "印が外れた" || bad "印が残っています（$left 件）"

echo "== 8. 他人の印がある（測る前に断ること）"
reset_tree
mk 1001 local_aaaa1111 'セッション A'
CLAIMS="$TMP/claims-8"
# **立ったことを確かめてから測る。** 立っていないのに「断った」を見ると、
# 断った理由が別（同意不足など）でも通ってしまう。
( cd "$TMP/shared" && CLAUDE_CODE_HOST_SESSION_ID=local_someone_else \
    WORKTREE_CLAIM_DIR="$CLAIMS" \
    bash "$TOOLS/worktree-claim.sh" claim __shared-tree__ '別のセッションが入れ替え中' ) >/dev/null 2>&1
if [ -f "$CLAIMS/__shared-tree__" ]; then
  ok "他人の印が立っている（この件の前提）"
else
  bad "他人の印を立てられませんでした。**この件は何も測れていません**"
fi
run --allow-others=local_aaaa1111
[ "$RC" = "3" ] && ok "断った（3）" || bad "終了コードが 3 ではありません: $RC"
case "$OUT" in
  *"コミット遅れ"*) bad "**測ってから断っています。** 印は測る前に取ること（syncer 同士の隙間が残ります）"$'\n'"$OUT" ;;
  *) ok "測る前に断った（世代の行を出していない）" ;;
esac
head_is "$FIRST" && ok "HEAD は動いていない" || bad "HEAD が動きました"
# ★**`show | grep` で判定しないこと。** `set -o pipefail` のもとでは
# `show` の終了コードがパイプ全体の判定を奪い、**grep が一致していても
# NG になる**（実際にこれで 1 件外した。[[feedback_pipeline_exit_code_is_not_the_verdict]]）。
# 出力を変数に取ってから見る。
shown=$(cd "$TMP/shared" && CLAUDE_CODE_HOST_SESSION_ID=local_me \
          WORKTREE_CLAIM_DIR="$CLAIMS" \
          bash "$TOOLS/worktree-claim.sh" show 2>&1 || true)
case "$shown" in
  *local_someone_else*) ok "他人の印に触っていない" ;;
  *) bad "他人の印が消えています（release は自分の印だけのはず）"$'\n'"$shown" ;;
esac

# ── 9. 有効な宣言がある当事者は、引数なしでも通る ───────────────────────
# これが C の本体。**聞くのが高すぎて測りに行かなくなる**のを避けるため、
# 相手が自分で「入れ替わって構わない」と言えるようにした。
echo "9. 当事者 2 名がどちらも宣言済み（引数なし）→ 通る"
rm -f "$SESS"/*.json
mk 1001 local_aaaa1111 'セッション A'
mk 1002 local_bbbb2222 'セッション B'
CDIR="$TMP/consent-9"; rm -rf "$CDIR"
decl local_aaaa1111 "$(future)"
decl local_bbbb2222 "$(future)"
run --dry-run
[ "$RC" = "0" ] && ok "通った（0）" || bad "終了コードが 0 ではありません: $RC"$'\n'"$OUT"
case "$OUT" in
  *"宣言された常時同意"*) ok "宣言を同意として見せた" ;;
  *) bad "宣言を同意として見せていません"$'\n'"$OUT" ;;
esac
case "$OUT" in
  *"引数 0 名 / 宣言 2 名"*) ok "出どころの人数を分けて出した" ;;
  *) bad "引数と宣言の内訳が出ていません"$'\n'"$OUT" ;;
esac

# ── 10. 期限切れの宣言は同意に数えない ──────────────────────────────────
# ★**黙って無効にしない。** 宣言した本人は「同意済み」と思っているので、
# 数えないことを出さないと、聞き直す相手が分からない。
echo "10. 宣言が期限切れ → 断る＋数えないことを見せる"
CDIR="$TMP/consent-10"; rm -rf "$CDIR"
decl local_aaaa1111 "$(past)"
decl local_bbbb2222 "$(future)"
run --dry-run
[ "$RC" = "3" ] && ok "断った（3）" || bad "終了コードが 3 ではありません: $RC"$'\n'"$OUT"
case "$OUT" in
  *"期限切れ"*) ok "期限切れを見せた" ;;
  *) bad "期限切れであることを出していません"$'\n'"$OUT" ;;
esac
case "$OUT" in
  *local_aaaa1111*) ok "聞き直す相手を名指しした" ;;
  *) bad "断ったのに相手の host id を出していません"$'\n'"$OUT" ;;
esac

# ── 11. 期限の記載が無い宣言も数えない ──────────────────────────────────
# 期限の無い宣言を「ずっと有効」と読むと、宣言の意味が消える
# （検証 EC2 の印で「宣言の無いものに勝手な閾値を当てない」と決めたのと同じ筋）。
echo "11. 宣言に期限が無い → 数えない"
CDIR="$TMP/consent-11"; rm -rf "$CDIR"
decl local_aaaa1111
decl local_bbbb2222 "$(future)"
run --dry-run
[ "$RC" = "3" ] && ok "断った（3）" || bad "終了コードが 3 ではありません: $RC"$'\n'"$OUT"
case "$OUT" in
  *"unknown"*|*"期限の記載なし"*) ok "期限なしを数えないと見せた" ;;
  *) bad "期限の記載が無いことを出していません"$'\n'"$OUT" ;;
esac

# ── 12. 宣言できるのは自分の分だけ ──────────────────────────────────────
# ★ここが破れると、運用者が他人の分を書けてしまい、**`--allow-others` を
# 素で付けるのと同じ**になる（#1981 で塞いだ穴）。
echo "12. 名乗りが無いと宣言できない／他人の host id は引数で受けない"
CDIR="$TMP/consent-12"; rm -rf "$CDIR"
out=$(cd "$TMP/shared" && CLAUDE_CODE_HOST_SESSION_ID= \
        SHARED_TREE_CONSENT_DIR="$CDIR" \
        bash "$TOOLS/shared-tree-sync.sh" consent '理由' 2>&1)
rc=$?
[ "$rc" = "2" ] && ok "名乗りが無ければ断った（2）" || bad "終了コードが 2 ではありません: $rc"$'\n'"$out"
[ ! -d "$CDIR" ] || [ "$(ls -A "$CDIR" | grep -c . || true)" = "0" ] \
  && ok "宣言は書かれていない" || bad "名乗りが無いのに宣言が書かれました"
out=$(cd "$TMP/shared" && CLAUDE_CODE_HOST_SESSION_ID=local_me \
        SHARED_TREE_CONSENT_DIR="$CDIR" \
        bash "$TOOLS/shared-tree-sync.sh" consent --host local_aaaa1111 '代筆' 2>&1)
rc=$?
[ "$rc" = "2" ] && ok "--host のような指定は受けない（2）" || bad "他人の分を指定できました: rc=$rc"$'\n'"$out"
[ ! -f "$CDIR/local_aaaa1111" ] && ok "他人の分は書かれていない" \
  || bad "★他人の host id の宣言が書かれました（代筆できてしまいます）"

# ── 13. revoke は自分の分だけ消す ───────────────────────────────────────
echo "13. revoke は自分の分だけ"
CDIR="$TMP/consent-13"; rm -rf "$CDIR"
decl local_aaaa1111 "$(future)"
( cd "$TMP/shared" && CLAUDE_CODE_HOST_SESSION_ID=local_me \
    SHARED_TREE_CONSENT_DIR="$CDIR" \
    bash "$TOOLS/shared-tree-sync.sh" consent '自分の分' >/dev/null 2>&1 )
( cd "$TMP/shared" && CLAUDE_CODE_HOST_SESSION_ID=local_me \
    SHARED_TREE_CONSENT_DIR="$CDIR" \
    bash "$TOOLS/shared-tree-sync.sh" consent --revoke >/dev/null 2>&1 )
[ ! -f "$CDIR/local_me" ] && ok "自分の宣言は消えた" || bad "自分の宣言が残っています"
[ -f "$CDIR/local_aaaa1111" ] && ok "他人の宣言は残っている" \
  || bad "★他人の宣言が消えました（revoke は自分の分だけのはず）"

# ── 14. 実際に追従したとき、記録に同意の出どころが残る ──────────────────
# 「引数で渡した」と「相手が自分で宣言した」は、後から区別できないと
# 誰に聞いたのかを辿れない。
echo "14. 記録に 同意=引数N/宣言M が入る"
reset_tree
rm -f "$SESS"/*.json
mk 1001 local_aaaa1111 'セッション A'
mk 1002 local_bbbb2222 'セッション B'
CDIR="$TMP/consent-14"; rm -rf "$CDIR"
CLAIMS="$TMP/claims-14"
decl local_bbbb2222 "$(future)"
: > "$TMP/sync.log"
run --allow-others=local_aaaa1111
[ "$RC" = "0" ] && ok "通った（0）" || bad "終了コードが 0 ではありません: $RC"$'\n'"$OUT"
head_is "$TGT" && ok "HEAD が目標へ動いた" || bad "HEAD が動いていません"
logline=$(cat "$TMP/sync.log" 2>/dev/null)
case "$logline" in
  *"同意=引数1/宣言1"*) ok "記録に出どころが残った" ;;
  *) bad "記録に 同意=引数1/宣言1 がありません"$'\n'"$logline" ;;
esac
reset_tree

# ── 15. 名乗りが読めない当事者は閉じる側に倒す ──────────────────────────
# ★**空の host id は「同意済み」に化ける。** 突き合わせの文字列が `",,"` に
# なり、空の同意集合に空の名前が当たる（Codex の指摘。引数 0 名・宣言 0 名の
# まま「同意が取れています」と言って HEAD を動かした）。
# 同意は host id で突き合わせるので、**名乗りが読めない相手には同意を渡す
# 手段が無い**（`--allow-others=` にも書けない）。測れないなら通さない。
echo "15. 名乗り（host id）が空の当事者 → 断る"
reset_tree
rm -f "$SESS"/*.json
mk_nameless 2001
CDIR="$TMP/consent-15"; rm -rf "$CDIR"
CLAIMS="$TMP/claims-15"
run --dry-run
[ "$RC" = "3" ] && ok "断った（3）" || bad "★空の host id が同意済みに化けました: rc=$RC"$'\n'"$OUT"
case "$OUT" in
  *"名乗り"*) ok "名乗りが読めないことを理由に出した" ;;
  *) bad "断った理由が「名乗りが読めない」になっていません"$'\n'"$OUT" ;;
esac
case "$OUT" in
  *"同意が取れています"*) bad "★同意が取れたと言っています"$'\n'"$OUT" ;;
  *) ok "同意が取れたとは言っていない" ;;
esac
# 引数で同意を渡しても通らないこと（host id が無いので渡す先が無い）。
run --allow-others=local_aaaa1111
[ "$RC" = "3" ] && ok "引数を付けても断った（3）" || bad "引数を付けたら通りました: rc=$RC"$'\n'"$OUT"
head_is "$FIRST" && ok "HEAD は動いていない" || bad "★HEAD が動きました"
reset_tree

echo
if [ "$fails" -eq 0 ]; then
  echo "15 件すべて意図どおりです"
  exit 0
fi
echo "★$fails 件が意図どおりではありません" >&2
exit 1
