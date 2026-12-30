#!/usr/bin/env bash
# 共有ツリー（`project_claude/edr-platform`）を main の世代へ追従させる。
#
# 使い方:
#   scripts/shared-tree-sync.sh --dry-run      # 判定だけ出して動かさない
#   scripts/shared-tree-sync.sh                # 追従させる
#   scripts/shared-tree-sync.sh --allow-others=<host id>[,<host id>…]
#                                              # 同意が取れた当事者を名指しで渡す
#   scripts/shared-tree-sync.sh consent '理由'  # **自分の**常時同意を宣言する
#   scripts/shared-tree-sync.sh consent --show  # 宣言を全部見る（期限つき）
#
# `--dry-run` は当事者の host id を `--allow-others=` にそのまま渡せる形で
# 出すので、手で写さないこと。
#
# ## なぜ要るのか
#
# **共有ツリーは放っておけば必ず遅れる。** main は毎日動くので、1 回入れ替えても
# 同じことが起きる。
#
# **実測 (2026-11-10〜11)**: 共有ツリーは 11-05 の世代のまま **209 コミット遅れ**
# ていて、#1851 で入れた `scripts/worktree-claim.sh` が無かった。CLAUDE.md に
# 「触るなら先に印を取る」と書いたのに、**いちばん多くのセッションが入る場所で
# 実行できなかった。** 同意を取って入れ替えたが（14 秒）、**その 1 時間半後に
# #1859 がマージされ、また道具が無い状態に戻った。**
#
# 手でやると毎回 3 つを忘れる余地がある。この道具はその 3 つを先に測る。
#
# ## 断る条件（いずれも終了コード 3）
#
#   共有ツリーに未コミットの作業がある     入れ替えで失う
#   枝をチェックアウトしている             CLAUDE.md が禁じている状態。直す対象で、通過させない
#   他の稼働セッションが cwd にしている     **足元のファイルが入れ替わる**
#   `__shared-tree__` の印が他人のもの      誰かが既に入れ替え中
#
# ★**他セッションの判定から自分は除く。** `CLAUDE_CODE_HOST_SESSION_ID` で
# 突き合わせる。自分の cwd が共有ツリーのことは普通にあるので、入れると常に断る。
#
# ★**`--allow-others` は「聞いた」という宣言。** 道具は同意を取れないので、
# 取ったかどうかは人が引数で示す。実測 (2026-11-10): 3 セッションが該当し、
# 2 つから同意を取ってから動かした（1 つは「古い世代で 2 回測り間違えた」と
# 言って賛成した）。
#
# ★★**ただし「聞いた」だけでは足りない。同意は「誰に対してか」を持たせる。**
#
# **実測 (2026-11-18)**: 当事者 4 名の同意を取り、直前に `--dry-run` を通し直して
# から `--allow-others`（真偽値）で流した。**実行の出力には 5 件目が並んでいた。**
# 真偽値の宣言は「聞いた」としか言えないので、**聞いていない相手まで同意済みに
# 変えた**（本人に連絡して確認した結果、未コミットの検査が別に効いていたため
# 失われたものは無かった）。
#
# ★**その 5 件目は「新しく現れたセッション」ではなかった。** 本人の報告では、
# 作業用 worktree が消えてハーネスが cwd を共有ツリーのルートへ付け替えた、
# **既存のセッション**だった。つまり当事者の集合は、**誰かが worktree を
# 片付けるたびに、作業そのものとは無関係に増える。**
#
# だから `--dry-run` を通し直すだけでは埋まらない。**測ってから流すまでが別の
# 操作である限り、隙間は原理的に残る。** 塞ぐのは 2 つ:
#
#   A. 同意を host id の一覧で渡させ、**実行時に測った当事者がその集合に
#      収まるときだけ**通す（増えた相手は名前を出して断る）
#   B. **測る前に印を取る**（`worktree-remove.sh` と同じ順序。CLAUDE.md の
#      「検査の前に自分で印を取る。見るだけだと、検査と削除の隙間で他の
#      セッションが印を取れる」と同じ理由。こちらは syncer 同士に効く）
#
# A と B は別の相手に効くので、両方で初めて閉じる。
#
#   C. **当事者が自分で「入れ替わって構わない」と宣言できる**（`consent`）。
#      有効な宣言がある相手は、聞き直さずに同意済みとして扱う
#
# ## なぜ C が要るのか（2026-11-18 実測）
#
# 当事者の判定は `~/.claude/sessions/<pid>.json` の `cwd` 1 つきり。
# **セッションの登録には他に使える欄が無い**（全 7 ファイルの欄を列挙して
# 確かめた: cwd / hostSessionId / name / pid / status / messagingSocketPath …
# で、**枝も worktree のパスも無い**）。だから「どの木で作業しているか」は
# 測れない。
#
# その結果、**「cwd が共有ツリー」と「共有ツリーで作業している」が混ざる**:
#
#   聞いた 6 名  全員が「cwd にしているだけで影響は無い」と答えた（約 1 時間）
#   偽陽性       申告と記録が食い違う。cwd が worktree へ移ったと言う相手が、
#                2 分半前に更新された登録では共有ツリーのままだった
#                （`git -C` のように絶対パスで触ると cwd は動かない）
#   偽陰性       逆向き。記録はルート・実際は worktree で作業中だと**見落とす**
#
# 偽陽性は「余計に聞く」だけだが、**その費用が高すぎて測りに行かなくなる**のが
# 怖い。だから宣言を足す。**測れないものは宣言させる**（`.verify-in-progress`
# と `worktree-claim.sh` と同じ筋）。
#
# ★**宣言を書けるのは自分の分だけ。** host id は引数では受けず、
# `CLAUDE_CODE_HOST_SESSION_ID` から取る。**運用者が他人の分を書けるなら、
# それは `--allow-others` を素で付けるのと同じ**（#1981 で塞いだ穴そのもの）。
#
# ★**期限を切る。** 宣言した時点で「読んでいない」が本当でも、30 分後に
# 共有ツリーで作業を始めるかもしれない。期限切れの宣言は同意に数えず、
# **「期限切れ」と出す**（黙って無効にしない）。
set -uo pipefail

# 副コマンドは引数処理より先に取る（`consent` の引数は下の for では受けない）。
SUBCMD=""
CONSENT_MODE=set
CONSENT_TTL=120
CONSENT_WHY=""
if [ "${1:-}" = "consent" ]; then
  SUBCMD=consent
  shift
  while [ $# -gt 0 ]; do
    case "$1" in
      --revoke)  CONSENT_MODE=revoke ;;
      --show)    CONSENT_MODE=show ;;
      --ttl)     shift; CONSENT_TTL="${1:-}" ;;
      --ttl=*)   CONSENT_TTL="${1#--ttl=}" ;;
      -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
      -*)        echo "不明な引数: $1（consent [--ttl 分] '理由' / --revoke / --show）" >&2; exit 2 ;;
      *)         CONSENT_WHY="$1" ;;
    esac
    shift
  done
  set --
fi

DRY=0
ALLOW_OTHERS=0
CONSENTED=""
for a in "$@"; do
  case "$a" in
    --dry-run)         DRY=1 ;;
    --allow-others=*)  ALLOW_OTHERS=1; CONSENTED="${a#--allow-others=}" ;;
    --allow-others)
      # ★**真偽値の形は受けない。** 「聞いた」としか言えないので、測ってから
      # 流すまでに増えた当事者まで同意済みに変えてしまう（2026-11-18 実測）。
      echo "--allow-others は同意を取った host id を並べる形に変わりました:" >&2
      echo "    --allow-others=local_xxxx…,local_yyyy…" >&2
      echo "  当事者と、そのまま渡せる一覧は --dry-run が出します。" >&2
      echo "  （理由はこのスクリプトの冒頭。真偽値では「聞いていない相手」を区別できません）" >&2
      exit 2 ;;
    -h|--help)         sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
    *)                 echo "不明な引数: $a（--dry-run / --allow-others=<host id,…>）" >&2; exit 2 ;;
  esac
done
if [ "$ALLOW_OTHERS" = "1" ] && [ -z "${CONSENTED//,/}" ]; then
  echo "--allow-others= に host id がありません。同意を取った当事者を並べてください" >&2
  exit 2
fi

git rev-parse --git-dir >/dev/null 2>&1 || { echo "リポジトリの中で実行してください" >&2; exit 2; }

# ★**worktree のパスを `awk '{print $2}'` で取らないこと。** パスに空白が
# 含まれると最初の 1 語しか取れず、この後の `cd` や突き合わせが静かに外れる
# （Codex の指摘。`repo with spaces` で `.../sp` に切れて `cd` 失敗を実測）。
MAIN=$(git worktree list --porcelain | sed -n 's/^worktree //p' | head -1)
[ -n "$MAIN" ] || { echo "本体の worktree を特定できません" >&2; exit 2; }
[ -n "$MAIN" ] || { echo "共有ツリーの場所が取れません" >&2; exit 2; }
ME="${CLAUDE_CODE_HOST_SESSION_ID:-}"
SYNC_LOG="${SHARED_TREE_SYNC_LOG:-$MAIN/.claude/worktrees/.shared-sync.log}"
CLAIMER="$(dirname "$0")/worktree-claim.sh"

say() { printf '%s\n' "$*"; }

# JSON の 1 項目を読む。**`grep -o '"name":"[^"]*"'` では足りない。**
# 名前に `"` が入ると JSON には `\"` と入るので、`[^"]*` が最初の
# エスケープで止まり、`Investigate "shared tree" sync` が
# `Investigate \` に切れる（Codex の指摘で再現）。
# **その文字列を「SendMessage の宛先」として案内しているので、切れたら
# 連絡が届かない。**
#
# python3 があれば JSON として読む。無ければ grep に落として、
# エスケープだけ戻す（`\"` と `\\`）。完全ではないので、そのときは
# 印として `~` を付けて**復号しきれていないことを見せる**。
json_get() { # ファイル 項目 → 値
  local f="$1" k="$2" v
  if command -v python3 >/dev/null 2>&1; then
    # ★**`sys.stdout.write` にしない。** Windows の python3 は stdout を
    # cp932 で書くので、**日本語の表示名が壊れる**（実測: ファイルの
    # UTF-8 `343 202 222…` が cp932 の `202 360 221…` になった）。
    # 宛先として使う文字列なので、壊れたら連絡が届かない。
    # `stdout.buffer` に UTF-8 のバイトを直接書く。
    v=$(python3 -c 'import io,json,sys
try:
    d=json.load(io.open(sys.argv[1],encoding="utf-8"))
    sys.stdout.buffer.write(str(d.get(sys.argv[2]) or "").encode("utf-8"))
except Exception:
    pass' "$f" "$k" 2>/dev/null)
    [ -n "$v" ] && { printf '%s' "$v"; return; }
  fi
  v=$(grep -o "\"$k\":\"[^\"]*\"" "$f" 2>/dev/null | head -1 | cut -d'"' -f4)
  case "$v" in
    *\\*) printf '%s~' "$(printf '%s' "$v" | sed 's/\\"/"/g; s/\\\\/\\/g')" ;;
    *)      printf '%s' "$v" ;;
  esac
}

# ── 宣言された常時同意 ───────────────────────────────────────────────────
CONSENT_DIR="${SHARED_TREE_CONSENT_DIR:-$MAIN/.claude/worktrees/.shared-tree-consent}"

# 期限は**最後の `期限` 行**が効く（延長で行が足される形に備える。
# CLAUDE.md の「期限を grep で読まない」と同じ理由で、読むのは道具だけ）。
consent_deadline() { sed -n 's/^期限 //p' "$1" 2>/dev/null | tail -1; }

# valid / expired / unknown。**unknown を valid に寄せない**
# （期限の記載が無い宣言を「ずっと有効」と読むと、宣言の意味が消える）。
consent_state() {
  local dl now dle
  dl=$(consent_deadline "$1")
  [ -n "$dl" ] || { printf 'unknown'; return; }
  now=$(date -u +%s)
  dle=$(date -u -d "$dl" +%s 2>/dev/null) || { printf 'unknown'; return; }
  if [ "$now" -lt "$dle" ]; then printf 'valid'; else printf 'expired'; fi
}

if [ "$SUBCMD" = "consent" ]; then
  case "$CONSENT_MODE" in
    show)
      n=0
      if [ -d "$CONSENT_DIR" ]; then
        for f in "$CONSENT_DIR"/*; do
          [ -f "$f" ] || continue
          n=$((n + 1))
          case "$(consent_state "$f")" in
            valid)   lbl="状態: 有効（残り $(( ( $(date -u -d "$(consent_deadline "$f")" +%s) - $(date -u +%s) ) / 60 )) 分）" ;;
            expired) lbl="状態: **期限切れ**（同意に数えません）" ;;
            *)       lbl="状態: 不明（期限の記載がありません。同意に数えません）" ;;
          esac
          say "$(basename "$f")  $lbl"
          sed 's/^/    /' "$f"
        done
      fi
      [ "$n" = "0" ] && say "宣言はありません（$CONSENT_DIR）"
      exit 0 ;;
    revoke)
      [ -n "$ME" ] || { say "CLAUDE_CODE_HOST_SESSION_ID が無いので、自分の宣言を特定できません" >&2; exit 2; }
      if [ -f "$CONSENT_DIR/$ME" ]; then
        rm -f "$CONSENT_DIR/$ME" && say "自分の宣言を外しました（$ME）"
      else
        say "自分の宣言はありません（$ME）"
      fi
      exit 0 ;;
    set)
      # ★host id は引数で受けない。**他人の分を書けないことが、この仕組みの要**。
      [ -n "$ME" ] || { say "CLAUDE_CODE_HOST_SESSION_ID が無いので宣言できません（自分の host id が取れません）" >&2; exit 2; }
      [ -n "$CONSENT_WHY" ] || { say "理由を書いてください: consent '共有ツリーは cwd にしているだけ'" >&2; exit 2; }
      case "$CONSENT_TTL" in
        ''|*[!0-9]*) say "--ttl は分の数値で指定してください: $CONSENT_TTL" >&2; exit 2 ;;
      esac
      mkdir -p "$CONSENT_DIR" 2>/dev/null || { say "宣言の置き場を作れません: $CONSENT_DIR" >&2; exit 2; }
      nm=""
      for sf in "${SHARED_TREE_SESS_DIR:-$HOME/.claude/sessions}"/*.json; do
        [ -f "$sf" ] || continue
        [ "$(json_get "$sf" hostSessionId)" = "$ME" ] || continue
        nm=$(json_get "$sf" name)
        break
      done
      if ! {
        say "host $ME"
        say "name ${nm:-（表示名なし）}"
        say "出した $(date -u +%FT%H:%MZ)"
        say "期限 $(date -u -d "+$CONSENT_TTL minutes" +%FT%H:%MZ)"
        say "理由 $CONSENT_WHY"
      } > "$CONSENT_DIR/$ME" 2>/dev/null; then
        say "宣言を書けませんでした: $CONSENT_DIR/$ME" >&2
        exit 2
      fi
      say "宣言しました（期限 $(consent_deadline "$CONSENT_DIR/$ME")）"
      say "  共有ツリーを入れ替える人は、**あなたに確認せずに**進められます"
      say "  ★共有ツリーで作業を始めるときは consent --revoke で外してください"
      exit 0 ;;
  esac
fi

# ── 0. 印を取る（**測る前に**）──────────────────────────────────────────
#
# 印は 2 つの役目を持つ:
#   (a) 入れ替え中であることを読む側に見せる（半分入れ替わった状態を読んだ側が
#       誤った判断をしないように）
#   (b) **syncer 同士の排他**
#
# ★**(b) のために、測る前に取る。** 以前は 4 つを測った**後**に取っていたので、
# 2 つの syncer が同時に測って**両方が通る**隙間が残っていた。
# `worktree-remove.sh` は既に測る前に取っていて、CLAUDE.md がその理由を書いている
# ——「検査の前に自分で印を取る。見るだけだと、検査と削除の隙間で他のセッションが
# 印を取れる」。同じ型がここにもあった（2026-11-18、#1972 の後に指摘された）。
# `worktree-claim.sh` は取得そのものを排他にする（noclobber = O_EXCL）ので、
# 同時に来ても通るのは 1 つだけ。
#
# `--dry-run` では取らない。**読むだけの判定で他人を待たせない**ため
# （動かさないので、隙間があっても誰も困らない）。
claimed=0
if [ "$DRY" != "1" ]; then
  if [ ! -f "$CLAIMER" ]; then
    # ★**印の道具が無いなら進みません。** ここを警告で通していたので、
    # スクリプトをリポジトリの外へ写して走らせると（#1862 に書いた手順が
    # まさにそれ）**印を立てず、他人の印も見ずに HEAD を動かせました**
    # （Codex の指摘で再現された）。
    #
    # 排他の要になる道具が無いまま共有ツリーを触るのは、この道具の存在理由を
    # 外すことなので、閉じる側に倒す。
    say "$CLAIMER が見つかりません。印を立てられないので追従させません" >&2
    say "  （スクリプトを写して使うときは worktree-claim.sh も同じ場所へ置いてください）" >&2
    exit 2
  fi
  if bash "$CLAIMER" claim __shared-tree__ "共有ツリーを main へ入れ替えます（判定中）。終わるまで共有ツリーのファイルを読まないこと" >/dev/null 2>&1; then
    claimed=1
  else
    say "__shared-tree__ の印が取れません（誰かが入れ替え中の可能性）。追従させません:" >&2
    bash "$CLAIMER" show __shared-tree__ >&2 2>/dev/null
    exit 3
  fi
  # ★**どの経路で抜けても外す。** 下の判定はどれも exit 3 で抜けるので、trap が
  # 無いと**断ったのに印が残り**、次の syncer が「誰かが入れ替え中」と読んで
  # 止まる（持ち主が消えた印をどうするかの問題を、自分で作ることになる）。
  trap 'if [ "$claimed" = "1" ]; then bash "$CLAIMER" release __shared-tree__ >/dev/null 2>&1; fi' EXIT
fi

# ── 1. 作業が残っていないか ──────────────────────────────────────────────
work=$(git -C "$MAIN" status --porcelain 2>/dev/null | wc -l); work=${work// /}
if [ "${work:-0}" -ne 0 ]; then
  say "共有ツリーに未コミットの作業が ${work} 行あります。追従させません:" >&2
  git -C "$MAIN" status --porcelain 2>/dev/null | head -10 >&2
  exit 3
fi

# ── 2. detached か（枝を握っていないか）──────────────────────────────────
# CLAUDE.md: 共有ツリーにブランチをチェックアウトしたまま放置しない
# （`main` を握ると他セッションが `main` を使えない。実際に 1 か月塞がった）。
if cur_br=$(git -C "$MAIN" symbolic-ref -q --short HEAD 2>/dev/null); then
  say "共有ツリーが枝 '${cur_br}' を握っています。追従させません:" >&2
  say "  （CLAUDE.md が禁じている状態です。まず持ち主に確認してください）" >&2
  exit 3
fi

# ── 3. 遅れているか ─────────────────────────────────────────────────────
git -C "$MAIN" fetch -q origin main 2>/dev/null || say "警告: origin/main を取得できません。手元の参照で判定します" >&2
cur=$(git -C "$MAIN" rev-parse HEAD 2>/dev/null)
tgt=$(git -C "$MAIN" rev-parse origin/main 2>/dev/null)
behind=$(git -C "$MAIN" rev-list --count HEAD..origin/main 2>/dev/null || echo 0)
if [ "$cur" = "$tgt" ]; then
  say "共有ツリーは既に main と同じです（${cur:0:9}）。することはありません"
  exit 0
fi
say "共有ツリー: ${cur:0:9} → ${tgt:0:9}（${behind} コミット遅れ）"
# 印に測れた世代を足す（読む側が「何から何へ」を知れるように）。期限も延びる。
if [ "$claimed" = "1" ]; then
  bash "$CLAIMER" note __shared-tree__ "${cur:0:9} → ${tgt:0:9}（${behind} コミット遅れ）へ入れ替えます" >/dev/null 2>&1 || true
fi

# ── 4. 他の稼働セッションが cwd にしていないか ───────────────────────────
#
# `~/.claude/sessions/<pid>.json` はセッションが終わると消えるので、**在ることが
# 稼働の合図**。生存の確認は上積みにしない（ここでは不要 —— 居るなら断るので、
# 迷ったら断る側に倒れる）。
SESS_DIR="${SHARED_TREE_SESS_DIR:-$HOME/.claude/sessions}"
others=""
# ★**登録が読めないときに「誰も居ない」と読まない。** 以前は `-d` が偽なら
# `others` が空のままで、**当事者が居ても「追従できます」と答えた**
# （実測 2026-11-11: `SHARED_TREE_SESS_DIR=/nonexistent` で exit 0。同時刻の
# 本物の登録では当事者 1 名を検出していた）。
#
# #1870 が棚卸しで直したのと同じ形 —— **状態が無いときに黙って素通りする**。
# この道具自身のコメントが「迷ったら断る側に倒れる」と書いているのに、
# 読めない場合だけがその逆だった。
sess_readable=0
[ -d "$SESS_DIR" ] && sess_readable=1
if [ "$sess_readable" = "1" ]; then
  for f in "$SESS_DIR"/*.json; do
    [ -f "$f" ] || continue
    cw=$(grep -o '"cwd":"[^"]*"' "$f" 2>/dev/null | head -1 | cut -d'"' -f4 | sed 's|[\]\+|/|g')
    [ -n "$cw" ] || continue
    # ★**完全一致では足りない。** cwd が `<MAIN>/server` のような子ディレクトリ
    # でも、入れ替えはそのファイルを差し替える（Codex の指摘で再現された）。
    #
    # ★**単純な前方一致にもしない。** `.claude/worktrees/` は MAIN の配下に
    # あるので、`$MAIN/*` で拾うと**連結 worktree まで巻き込む**（そちらは
    # 入れ替えの影響を受けない）。
    #
    # `git -C <cwd> rev-parse --show-toplevel` が所属する作業ツリーの根を返すので、
    # それが MAIN かどうかで見る。実測:
    #   <MAIN>/server                        → <MAIN>            ← 守る
    #   <MAIN>/.claude/worktrees/x[/server]  → …/worktrees/x     ← 巻き込まない
    root=""
    if [ -d "$cw" ]; then
      root=$(git -C "$cw" rev-parse --show-toplevel 2>/dev/null)
    fi
    if [ -n "$root" ]; then
      [ "$root" = "$MAIN" ] || continue
    else
      # 解決できない（ディレクトリが消えている等）。**断る側に倒す** ——
      # MAIN 配下で、かつ連結 worktree の下でなければ共有ツリー扱いにする。
      case "$cw" in
        "$MAIN") ;;
        "$MAIN"/.claude/worktrees/*) continue ;;
        "$MAIN"/*) ;;
        *) continue ;;
      esac
    fi
    hid=$(grep -o '"hostSessionId":"[^"]*"' "$f" 2>/dev/null | head -1 | cut -d'"' -f4)
    sid=$(grep -o '"sessionId":"[^"]*"' "$f" 2>/dev/null | head -1 | cut -d'"' -f4)
    # ★**表示名も出す。** これが無いと「誰に聞けばいいか」が分からない。
    #
    # 2026-11-11、私は `hostSessionId` と `ListAgents` の `[ref]` を突き合わせ
    # ようとして「対応表が無い」と結論し、**PR 本文と他セッションへの連絡に
    # そう書いた。間違いだった。** 対応は 2 か所にある:
    #
    #   `<pid>.json` の `name`     ← **シェルから引ける**（これ）
    #   `list_sessions` の `title` ← MCP 側。`sessionId` が `local_…` 形で並ぶ
    #
    # `SendMessage` の宛先は `[ref]` ではなく**名前（＝表示名）**なので、
    # これがあれば聞く相手が決まる。`[ref]` は同名が複数あるときの区別用で、
    # ID からは導けない（そこだけが本当に無い）。
    nm=$(json_get "$f" name)
    stt=$(json_get "$f" status)
    # ★自分は除く
    [ -n "$ME" ] && [ "$hid" = "$ME" ] && continue
    others="${others}  ${nm:-（表示名なし）}  [${stt:-状態不明}]  pid $(basename "$f" .json)  記録 ${sid:0:8}  host ${hid}
"
  done
fi

if [ -n "$others" ]; then
  say "共有ツリーを cwd にしている他のセッションがあります:"
  printf '%s' "$others"
  # 宣言された常時同意を集める。**当事者に居る相手の分だけ**見る
  # （居ない相手の宣言を数えると、人数の報告が合わなくなる）。
  DECLARED=""
  decl_not_counted=""
  if [ -d "$CONSENT_DIR" ]; then
    for f in "$CONSENT_DIR"/*; do
      [ -f "$f" ] || continue
      hid=$(basename "$f")
      case "$others" in
        *"host ${hid}"*) ;;
        *) continue ;;
      esac
      st=$(consent_state "$f")
      case "$st" in
        valid) DECLARED="${DECLARED}${hid}," ;;
        # ★**期限切れを黙って無効にしない。** 宣言した本人は「同意済み」と
        # 思っているので、数えないことを見せる（聞き直す相手が分かる）。
        *) decl_not_counted="${decl_not_counted}  ${hid}（${st}）
" ;;
      esac
    done
  fi
  if [ -n "$DECLARED" ]; then
    say "  宣言された常時同意: ${DECLARED%,}"
  fi
  if [ -n "$decl_not_counted" ]; then
    say "  ★宣言はあるが同意に数えないもの（期限切れ・期限の記載なし）:"
    printf '%s' "$decl_not_counted"
  fi

  # ★**同意は「誰に対してか」で突き合わせる。** 真偽値の宣言では、測ってから
  # 流すまでに増えた当事者まで同意済みに変わる（2026-11-18 実測。詳しくは冒頭）。
  # 引数で渡された同意と、相手が自分で書いた宣言の**どちらでもよい**。
  unconsented=""
  unidentified=""
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    hid=${line##*host }
    hid=${hid%% *}
    # ★**名乗りが読めない当事者は、閉じる側に倒す。** `hid` が空だと
    # 突き合わせの文字列が `",,"` になり、**空の同意集合に空の名前が当たって
    # 同意済みに化ける**（Codex の指摘で再現。引数 0 名・宣言 0 名のまま
    # 「同意が取れています」と言って HEAD を動かした）。
    #
    # 同意は host id で突き合わせるので、**名乗りが読めない相手には同意を
    # 渡す手段が無い** —— `--allow-others=` にも書けない。測れないのだから
    # 通さない（「0 件は緑ではない」と同じ筋）。
    if [ -z "$hid" ]; then
      unidentified="${unidentified}${line}
"
      continue
    fi
    case ",${CONSENTED},${DECLARED}," in
      *",${hid},"*) ;;
      *) unconsented="${unconsented}${line}
" ;;
    esac
  done <<EOF_OTHERS
$others
EOF_OTHERS

  if [ -n "$unidentified" ]; then
    say "★**名乗り（host id）が読めない当事者が居ます。** 追従させません:" >&2
    printf '%s' "$unidentified" >&2
    say "  同意は host id で突き合わせるので、**この相手には同意を渡せません**" >&2
    say "  （--allow-others= にも書けません。consent も相手自身の host id が要ります）" >&2
    say "  pid と表示名で相手を特定し、**そのセッションの登録が壊れていないか**見てください" >&2
    say "  （$SESS_DIR/<pid>.json の hostSessionId が空・読めない、など）" >&2
    exit 3
  fi

  if [ -n "$unconsented" ]; then
    say "★**同意を取っていない当事者が居ます。** 追従させません:" >&2
    printf '%s' "$unconsented" >&2
    [ "$ALLOW_OTHERS" = "1" ] && say "  渡された同意: ${CONSENTED}" >&2
    [ -n "$DECLARED" ] && say "  宣言された同意: ${DECLARED%,}" >&2
    say "  この相手に確認し、同意が取れたら host id を並べて実行してください:" >&2
    say "    scripts/shared-tree-sync.sh --allow-others=$(printf '%s' "$others" | sed -n 's/.*host \([^ ]*\).*/\1/p' | paste -sd, -)" >&2
    say "  （表示名が SendMessage の宛先です。同名が複数あるときだけ ListAgents の [ref] で区別）" >&2
    say "  ★相手側は「scripts/shared-tree-sync.sh consent '理由'」で常時同意を宣言できます" >&2
    say "    （聞かれる側が自分で書く形。運用者が代わりに書くことはできません）" >&2
    say "  ★**測ってから流すまでに増えることがあります。** 新しく起きたセッションだけでなく、" >&2
    say "    worktree が消えて cwd が共有ツリーへ落ちた既存のセッションも当事者になります" >&2
    exit 3
  fi

  # 同意をもらったが当事者でなくなったものは、黙って通す（居なくなった相手を
  # 待つ理由は無い）。ただし**集合が動いたこと自体は見せる** —— 読む人が
  # 「自分が聞いた相手と、いま居る相手は同じではない」と知れるように。
  for hid in ${CONSENTED//,/ }; do
    [ -n "$hid" ] || continue
    case "$others" in
      *"host ${hid}"*) ;;
      *) say "  （同意済み ${hid} は、いま当事者ではありません）" ;;
    esac
  done
  n_arg=0
  for hid in ${CONSENTED//,/ }; do [ -n "$hid" ] && n_arg=$((n_arg + 1)); done
  n_decl=0
  for hid in ${DECLARED//,/ }; do [ -n "$hid" ] && n_decl=$((n_decl + 1)); done
  say "  → 当事者 $(printf '%s' "$others" | grep -c 'host ') 名すべてから同意が取れています（引数 ${n_arg} 名 / 宣言 ${n_decl} 名）。進めます"
fi

# 登録そのものが読めなかった場合。**「居ない」ではなく「測れていない」。**
if [ "$sess_readable" != "1" ]; then
  say "当事者を測れませんでした（セッションの登録が読めません）: $SESS_DIR"
  if [ "$ALLOW_OTHERS" != "1" ]; then
    say "追従させません。**共有ツリーを cwd にしているセッションが居るかどうか分かりません。**" >&2
    say "  当事者に確認したうえで --allow-others を付けてください" >&2
    exit 3
  fi
  say "  → --allow-others= が指定されているので進めます（確認を取ったものとして扱います）"
  say "  ★**渡された一覧との突き合わせはできていません。** 当事者を測れていないので、"
  say "    「聞いていない相手が居るか」はこの道具からは分かりません（渡された同意: ${CONSENTED}）"
fi

if [ "$DRY" = "1" ]; then
  say "追従できます（--dry-run なので動かしません）"
  exit 0
fi

# ── 6. 入れ替える（detached のまま）─────────────────────────────────────
started=$(date -u +%FT%H:%M:%SZ)
t0=$(date -u +%s)
git -C "$MAIN" checkout --detach "$tgt" >/dev/null 2>&1
rc=$?
t1=$(date -u +%s)
now=$(git -C "$MAIN" rev-parse HEAD 2>/dev/null)

# ── 7. 記録（**済んだ変更**の履歴。印は「これからやる」の側）────────────
# ★**書けたかどうかで言い分ける。** 以前は書き込みを確かめずに
# 「記録: …」と出していたので、**「記録しました」と言って残っていない**が
# 起きえた（#1870 で指摘された形と同じ）。
#
# ここでは `exit` を変えない —— 入れ替えはもう終わっているので、止める意味が
# ない（`worktree-remove.sh` は「記録してから消す」ので、あちらは止められる）。
# **言わないことが問題**なので、言う。
mkdir -p "$(dirname "$SYNC_LOG")" 2>/dev/null || true
log_ok=0
if [ "$rc" -eq 0 ] && [ "$now" = "$tgt" ]; then
  # ★`2>/dev/null` だけでは足りない —— **リダイレクトの失敗は bash 自身が
  # 報告する**ので、`… >> file 2>/dev/null` でも `Is a directory` が漏れる
  # （実測）。サブシェル全体の標準エラーを閉じる。
  # ★**同意の出どころを残す。** 「引数で渡した」と「相手が自分で宣言した」は
  # 後から区別できないと、誰に聞いたのかを辿れない（#1981 の記録と同じ理由）。
  if ( printf '%s %s from=%s to=%s behind=%s 同意=引数%s/宣言%s 所要=%ss\n' \
         "$started" "${ME:-名乗りなし}" "${cur:0:9}" "${tgt:0:9}" "$behind" \
         "${n_arg:-0}" "${n_decl:-0}" "$((t1 - t0))" >> "$SYNC_LOG" ) 2>/dev/null; then
    log_ok=1
  fi
  say "追従しました: ${cur:0:9} → ${now:0:9}（$((t1 - t0)) 秒）"
  if [ "$log_ok" = "1" ]; then
    say "記録: $SYNC_LOG"
  else
    say "★記録を書けませんでした: $SYNC_LOG" >&2
    say "  （**この追従は履歴に残っていません。** 親ディレクトリの有無と書き込み権限を見てください）" >&2
  fi
else
  ( printf '%s %s from=%s to=%s ★失敗（exit=%s 現在=%s）\n' \
      "$started" "${ME:-名乗りなし}" "${cur:0:9}" "${tgt:0:9}" "$rc" "${now:0:9}" >> "$SYNC_LOG" ) 2>/dev/null \
    || say "★記録も書けませんでした: $SYNC_LOG" >&2
  say "★追従に失敗しました（exit=$rc、現在 ${now:0:9}）。共有ツリーの状態を見てください" >&2
fi

# ── 8. 印を外す（上の trap が EXIT で外すので、ここでは呼ばない）───────
# ★**二重に release しないこと。** 2 回目は「自分の印ではありません」と出る
# （終了コードは捨てているので害は無いが、読む人を迷わせる）。

# detached を保てているか（**枝を握って終わらない**）
if br=$(git -C "$MAIN" symbolic-ref -q --short HEAD 2>/dev/null); then
  say "★共有ツリーが枝 '${br}' を握った状態で終わりました。detach してください" >&2
  exit 2
fi

[ "$rc" -eq 0 ] && exit 0 || exit 2
