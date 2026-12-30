#!/usr/bin/env bash
# 手元（開発機・CI）から、検証 EC2 の変更記録を読む・書く。SSM 経由なので SSH の
# 22 番が絞られていても届く。検証 EC2 側の本体は /usr/local/bin/edr-change
# （deploy/scripts/edr-change.sh）。
#
#   scripts/ec2-change-log.sh read [時間] [--grace-min <分>]
#                                                     直近 N 時間（既定 24）の記録＋記録どうしの突き合わせ＋痕跡＋AWS 側の変更
#                                                     ★終了コード 6 = 記録を最後まで読めていない（SSM の 24,000 バイト切り。窓を短く）
#   scripts/ec2-change-log.sh add --by <名前> --target <対象> --change <前 → 後> [--undo …] [--why …]
#   scripts/ec2-change-log.sh <edr-change の任意のサブコマンドと引数>
#   scripts/ec2-change-log.sh install --by <名前> [--allow-non-main]
#                                                     本体を置く／更新する（検証 EC2 への書き込み。承認を得てから）
#
# ## install は origin/main の本体しか送らない
#
# install が送るのは**このスクリプトがあるツリー**の deploy/scripts/edr-change.sh。
# 2026-11-09、古い detached のツリー（#1594・#1783 より前）から実行されて、
# 前夜に main の版へ上げてあった本体を古い版へ黙って戻した。古い版は `@` を含む
# パスワードの後ろ半分を追記専用の記録に残す（#1783 で直した不具合）。
# だから送る前に `git fetch origin main` して origin/main の同じファイルと sha256 を
# 比べ、違えば止める（fetch できないときも止める）。わざと別の版を置くときだけ
# `--allow-non-main` を付ける。その旨は記録の why に残る。
# 端末側では、入れ替える前後の sha256 を出し、変わったときは
# `target=file:/usr/local/bin/edr-change` の 1 行を自動で書く。
#
# ## 引数は全バイトを \xHH にして運ぶ
#
# 以前は `printf %q` で引用していたが、C ロケール（LANG の無い Git Bash など）では
# 日本語の一部のバイトだけが `\343` 形式になり、残りは生のまま —— UTF-8 として
# 壊れた本文になり、ssm-run.sh の「スクリプトが UTF-8 ではありません」で弾かれていた
# （2026-11-09 実測）。全バイトを `$'\xHH…'` にすれば引数の部分は ASCII だけになり、
# ロケールに依らない（下の qa()）。
#
# ## AWS 側の変更（SG・インスタンス種別・停止/起動）
#
# SG やインスタンスの属性は箱の外で変わるので、箱の中の痕跡には出ない。
# read はそれを CloudTrail（管理イベント、90 日）から並べる。**CloudTrail に
# 出るのは「どの IAM 主体が」までで、どのセッションかは出ない** —— SG を変えたら
# `add --target sg:<id>:<port>` で 1 行書くこと。
#
# 環境変数: EDR_EC2_INSTANCE（既定 i-0123456789abcdef0）、AWS_REGION（既定 ap-northeast-1）
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"
IID="${EDR_EC2_INSTANCE:-i-0123456789abcdef0}"
export AWS_CLI_OUTPUT_ENCODING=UTF-8
export AWS_REGION="${AWS_REGION:-ap-northeast-1}" AWS_DEFAULT_REGION="${AWS_REGION:-ap-northeast-1}"

sub="${1:-read}"; shift || true
hours=24
if [[ "$sub" == read ]]; then
  [[ "${1:-}" =~ ^[0-9]+$ ]] && { hours="$1"; shift; }
  # 時間の後ろの引数（--grace-min <分> など）は edr-change read へそのまま渡す。
  set -- --hours "$hours" "$@"
fi

script="$(mktemp)"
trap 'rm -f "$script"' EXIT
# 送り先。テストは手元の代役に差し替える。
RUNNER="${EDR_SSM_RUN:-$ROOT/deploy/scripts/ssm-run.sh}"

# ★**この道具は手元（運用者の PC）から実行する。** SSM で送るのは中身だけで、
# 道具そのものを検証 EC2 へ送って動かすものではない。
#
# 送り手を間違えると、**半分だけ動いて測定のように見える**。実測 (2026-11-17):
# `scripts/verify-ec2.sh --script scripts/ec2-change-log.sh read` として
# 検証 EC2 側で実行してしまい、
#
#   * `$ROOT/deploy/scripts/ssm-run.sh` が無いので記録の読み出しが落ちた
#   * 箱に `aws` が無いので CloudTrail の節が「取得できず」になった
#   * それでも最後に「（0 件。CloudTrail は数分遅れて出る）」と出たので、
#     **0 件という測定結果に見えた**
#
# この道具の目的は「記録が 0 行でも『変わっていない』とは読まない」ことなので、
# 自分が測れていないときに測定の形で黙るのは、いちばんしてはいけない失敗である
# （[[feedback_empty_output_is_not_an_answer]]）。だから先に断る。
need_local_tools() {
  local want_aws=0 missing=0
  [[ "${1:-}" == --with-aws ]] && want_aws=1
  if [[ ! -x "$RUNNER" && ! -f "$RUNNER" ]]; then
    echo "この道具は手元（運用者の PC）から実行します。送り手 '$RUNNER' が見つかりません。" >&2
    echo "  検証 EC2 の上で動かしていませんか（verify-ec2.sh --script に渡していませんか）。" >&2
    echo "  正しい呼び方: scripts/ec2-change-log.sh read [時間]" >&2
    missing=1
  fi
  if [[ $want_aws -eq 1 ]] && ! command -v aws >/dev/null 2>&1; then
    echo "aws コマンドが見つかりません（CloudTrail と SG の照会に要ります）。" >&2
    echo "  検証 EC2 の上では入っていません。手元から実行してください。" >&2
    missing=1
  fi
  if [[ $missing -eq 1 ]]; then
    echo "★測れていないので、何も報告しません（0 件と読まれないように）。" >&2
    exit 2
  fi
}

# read は CloudTrail も見るので aws も要る。書き込み系は送り手だけ。
if [[ "$sub" == read ]]; then
  need_local_tools --with-aws
else
  need_local_tools
fi

# 1 語を、端末の bash がそのまま同じバイト列に戻せる ASCII だけの形にする:
# 全バイトを \xHH にした $'…'。printf %q と違ってロケールに依らない。
# base64 ではなくこれにしたのは、端末側で `base64 -d` のプロセスを起こさないため
# （検証 EC2 の agent が Base64 系の Sigma で鳴らす。ssm-run.sh の送り方の注記と同じ理由）。
qa() {
  local h out=""
  for h in $(printf %s "$1" | od -An -v -tx1); do out+="\\x$h"; done
  printf "\$'%s'" "$out"
}
VIA="ssm:$(whoami 2>/dev/null || echo ?)@$(hostname 2>/dev/null || echo ?)"

# 設置・更新: 本体を /usr/local/bin/edr-change に置き、記録ファイルが無ければ始める。
# **検証 EC2 への書き込みなので、利用者の承認を得てから実行すること。**
if [[ "$sub" == install ]]; then
  by="" allow_non_main=0
  while (( $# )); do
    case "$1" in
      --by) by="${2-}"; shift 2 || shift ;;
      --allow-non-main) allow_non_main=1; shift ;;
      *) echo "usage: $0 install --by <名前> [--allow-non-main]" >&2; exit 2 ;;
    esac
  done
  [[ -n "${by// /}" ]] || { echo "usage: $0 install --by <名前> [--allow-non-main]" >&2; exit 2; }
  rel="deploy/scripts/edr-change.sh"
  src="$ROOT/$rel"
  want="$(sha256sum "$src" | cut -d' ' -f1)"
  head_desc="$(git -C "$ROOT" describe --always --dirty --abbrev=9 2>/dev/null || echo '?')"
  head_ref="$(git -C "$ROOT" rev-parse --abbrev-ref HEAD 2>/dev/null || echo '?')"

  # 送るものが origin/main と同じか。違えば止める（巻き戻しを防ぐ）。
  main_sha="" main_rev="" why_extra=""
  # refspec を明示する。`git fetch origin main` だけでは、remote.origin.fetch が
  # main を写さない枝限定のチェックアウトで origin/main が古いまま残り、
  # 古い main と比べて通してしまう（PR #1795 のレビューで指摘）。
  if ! git -C "$ROOT" fetch -q origin '+refs/heads/main:refs/remotes/origin/main'; then
    problem="git fetch origin main に失敗しました。origin/main と照合できません"
  elif ! main_blob="$(git -C "$ROOT" show "origin/main:$rel" | sha256sum)"; then
    problem="origin/main に $rel を読めません"
  else
    main_sha="${main_blob%% *}"
    main_rev="$(git -C "$ROOT" rev-parse --short=9 origin/main)"
    problem=""
    [[ "$main_sha" == "$want" ]] || problem="送る本体が origin/main（$main_rev）の版と違います"
  fi
  echo "送る本体: $src"
  echo "  sha256 $want（ツリー $head_ref @ $head_desc）"
  echo "  origin/main${main_rev:+ $main_rev}: ${main_sha:-(照合できず)}"
  if [[ -n "$problem" ]]; then
    if (( ! allow_non_main )); then
      {
        echo "★止めました: $problem。"
        echo "  古いツリーから送ると、検証 EC2 の本体を古い版へ巻き戻します（2026-11-09 に実際に起きた）。"
        echo "  最新の main の worktree から実行してください。わざと別の版を置くときだけ --allow-non-main。"
      } >&2
      exit 4
    fi
    echo "★--allow-non-main: $problem。このまま送ります（記録の why に残します）" >&2
    why_extra="（--allow-non-main: $problem）"
  fi
  why="install: ツリー $head_ref @ $head_desc から${main_rev:+。origin/main は $main_rev}${why_extra}"

  {
    echo 'set -euo pipefail'
    # 試験の差し替え口。SSM 越しには環境変数が届かないので、実機では既定値になる。
    echo 'BIN="${EDR_CHANGE_BIN:-/usr/local/bin/edr-change}"'
    echo 'SUDO="${EDR_CHANGE_SUDO-sudo}"'
    echo "b64='$(base64 -w0 "$src")'"
    echo "want='$want'"
    echo "by=$(qa "$by")"
    echo "via=$(qa "$VIA")"
    echo "why=$(qa "$why")"
    cat <<'REMOTE'
tmp=$(mktemp); echo "$b64" | base64 -d > "$tmp"
got=$(sha256sum "$tmp" | cut -d" " -f1)
[[ "$got" == "$want" ]] || { echo "sha256 不一致: $got != $want"; rm -f "$tmp"; exit 1; }
before="(無し)"
[[ -f "$BIN" ]] && before=$(sha256sum "$BIN" | cut -d" " -f1)
own=(); [[ -n "$SUDO" ]] && own=(-o root -g root)
changed=0
if [[ "$before" == "$want" ]]; then
  echo "既存と同じ版です（sha256 $want）。入れ替えません"
else
  echo "入れ替えます: sha256 $before → $want"
  # 戻せるように前の本体を残す（1 世代だけ）。
  [[ "$before" != "(無し)" ]] && $SUDO cp -p "$BIN" "$BIN.prev"
  $SUDO install -m 0755 "${own[@]}" "$tmp" "$BIN"
  changed=1
fi
rm -f "$tmp"
echo "置いてあるもの: $(sha256sum "$BIN")"
$SUDO env EDR_CHANGE_VIA="$via" "$BIN" init --by "$by"
rc=0
if (( changed )); then
  undo="sudo install -m 0755 -o root -g root $BIN.prev $BIN"
  [[ "$before" == "(無し)" ]] && undo="sudo rm $BIN"
  EDR_CHANGE_VIA="$via" "$BIN" add --by "$by" --target "file:$BIN" \
    --change "sha256 $before → $want" --undo "$undo" --why "$why" \
    || { echo "★本体は入れ替えましたが、記録の 1 行を書けませんでした（上の行を手で add すること）" >&2; rc=5; }
fi
lsattr "${EDR_CHANGE_LOG:-/var/log/edr-changes.log}" 2>/dev/null || true
exit "$rc"
REMOTE
  } > "$script"
  rc=0; bash "$RUNNER" "$IID" "$script" 120 || rc=$?; exit "$rc"
fi

# 引数を 1 語ずつ ASCII にして、端末側で同じ引数列に戻す。
{
  echo 'set -uo pipefail'
  echo 'if ! command -v edr-change >/dev/null; then'
  echo '  echo "★検証 EC2 に edr-change がありません（未設置）。記録は読めず、書けません。"; exit 3'
  echo 'fi'
  printf 'EDR_CHANGE_VIA=%s edr-change' "$(qa "$VIA")"
  for a in "$sub" "$@"; do printf ' %s' "$(qa "$a")"; done
  echo
} > "$script"

rc=0
# 名前は out にしない（下の CloudTrail の欄が out を上書きし、EXIT の trap が控えを消せなくなる）
remote_out="$(mktemp)"
trap 'rm -f "$script" "$remote_out"' EXIT
bash "$RUNNER" "$IID" "$script" 120 > "$remote_out" || rc=$?
cat "$remote_out"

# ★**読み切れたかを、本文の終端の行で確かめる。** SSM は標準出力を先頭 24,000 バイトで
# 切り、末尾に `--output truncated--` を付けるだけで Success/0 を返す。実測 (2026-11-18):
# `read 30` が記録の本体の途中（04:58:41Z の行）で切れ、後ろの「突き合わせ」と「痕跡」が
# 消えたのに、この後の CloudTrail の欄が普通に「（0 件）」と出たので、全部読めたように
# 見えた。edr-change read は最後に `== 終わり` を出す。それが無ければ読み切れていない。
cut_note=""
if [[ "$sub" == read && $rc -eq 0 ]]; then
  if tail -c 64 "$remote_out" | tr -d '\r\n' | grep -q -- '--output truncated--$'; then
    cut_note="SSM が出力を先頭 24,000 バイトで切りました（末尾の '--output truncated--' は SSM が付けたもの）。窓を短くして取り直してください（例: read 6）"
  elif ! tail -n 3 "$remote_out" | tr -d '\r' | grep -q '^== 終わり'; then
    cut_note="終端の行（== 終わり）がありません。途中で止まったか切れています。検証 EC2 の edr-change が終端の行を出す前の版なら、この行は出ません（最新 main から install で入れ直す）"
  fi
  if [[ -n "$cut_note" ]]; then
    echo "::warning::★上の記録は最後まで読めていません: $cut_note" >&2
    rc=6
  fi
fi

if [[ "$sub" == read ]]; then
  echo
  echo "== AWS 側の変更（CloudTrail、直近 ${hours} 時間。SG・インスタンス属性・停止/起動）"
  start="$(date -u -d "$hours hours ago" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || python3 -c "import datetime as d;print((d.datetime.utcnow()-d.timedelta(hours=$hours)).strftime('%Y-%m-%dT%H:%M:%SZ'))")"
  sgs="$(aws ec2 describe-instances --instance-ids "$IID" \
        --query 'Reservations[0].Instances[0].SecurityGroups[].GroupId' --output text 2>/dev/null | tr -d '\r' || true)"
  echo "(このインスタンスの SG: ${sgs:-取得できず})"
  found=0
  for ev in AuthorizeSecurityGroupIngress RevokeSecurityGroupIngress ModifySecurityGroupRules \
            AuthorizeSecurityGroupEgress RevokeSecurityGroupEgress \
            ModifyInstanceAttribute StopInstances StartInstances RebootInstances; do
    out="$(aws cloudtrail lookup-events --start-time "$start" \
          --lookup-attributes "AttributeKey=EventName,AttributeValue=$ev" \
          --query 'Events[].[EventTime,EventName,Username,join(`,`, Resources[].ResourceName || `[]`)]' \
          --output text 2>&1 | tr -d '\r')" || { echo "  $ev: 取得できず（$out）"; continue; }
    [[ -z "$out" || "$out" == None ]] && continue
    # このインスタンスと、その SG に関わるものだけ。
    while IFS= read -r line; do
      keep=0
      [[ "$line" == *"$IID"* ]] && keep=1
      for g in $sgs; do [[ "$line" == *"$g"* ]] && keep=1; done
      # CloudTrail は JST で返す。記録（UTC）と並べて読むので UTC に直す。
      t="${line%%$'\t'*}"
      u="$(date -u -d "$t" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "$t")"
      (( keep )) && { echo "  $u${line#"$t"}" | tr '\t' ' '; found=1; }
    done <<< "$out"
  done
  (( found )) || echo "  （0 件。CloudTrail は数分遅れて出る）"
  # 読む人の目が最後に止まる所にもう一度出す（上の警告は記録の直後に埋もれる）。
  if [[ -n "$cut_note" ]]; then
    echo
    echo "★★ 検証 EC2 の記録は最後まで読めていません（終了コード 6）。上の CloudTrail の欄は別に取ったもので、記録が揃っていることを意味しません。"
    echo "   $cut_note"
  fi
fi
exit "$rc"
