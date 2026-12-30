#!/usr/bin/env bash
# 検証 EC2 でシェルスクリプトを 1 本、SSM Run Command で実行して終わるまで待つ。
#
#   ssm-run.sh <instance-id> <local-script> [timeout-seconds]
#
# CI のデプロイと実機計測は、以前は GitHub のランナーから SSH していました。
# 2026-09-28 に検証サーバの 22 番を運用元 IP に絞ったので（0.0.0.0/0 を削除）、
# ランナーからは SSH が届きません。代わりに SSM を使います。
#
# ## 何をするか
#
# - スクリプト本体を引用付きの heredoc で送り、端末側で実行ユーザーのホームの
#   `~/.ssm-run/`（0700）に一時ファイルとして戻して（/tmp と base64 は使わない。理由は下の注記）
#   **ubuntu ユーザーで** bash 実行する（SSH のときと同じユーザー。root で
#   動かすと docker login の資格情報や作ったファイルの所有者が変わる）
# - 終わるまで待ち、標準出力・標準エラーをそのまま出し、**端末側の終了コードで
#   終了する**。途中で待ちきれなかったら 124 で終える
#
# ## 気をつけること
#
# - **送ったスクリプトは SSM のコマンド履歴に残る。** 秘密を本文に書かないこと。
#   秘密を渡すときは、期限の短い presigned URL を渡して端末側で取りに行かせる
# - SSM が返す出力は **標準出力が先頭 24,000 バイトまで**（文字ではない。日本語なら
#   約 2 万文字。2026-11-18 実測）、標準エラーは AWS の説明では 8,000 文字まで。切れると SSM は末尾に `--output truncated--`
#   を付けるだけで Success のまま返すので、それを見て `::warning::` を出す（終了コードは
#   変えない）。長いログは端末側でファイルに書き、S3 経由で回収する
# - **待ちきれなかったとき（exit 124）・Ctrl-C・ジョブの取り消し（SIGINT/SIGTERM）では、
#   送ったコマンドを ssm cancel-command で止めてから終わる。** 止めないと CI が諦めた後も
#   端末側で計測やデプロイが走り続け、次の実行と重なる。端末側が終わった後
#   （Success/Failed など）は取り消さない
# - get-command-invocation の失敗のうち、待ちに数えるのは InvocationDoesNotExist
#   （送った直後はまだ無い）だけ。スロットリングと通信エラーは続けて 3 回まで待ち直し、
#   それ以外（AccessDenied など）はすぐに失敗で終える。以前はすべて Pending 扱いにしていて、
#   権限が無いと何も言わずに timeout まで待ち続けていた
# - **ワークフローからは `exec bash deploy/scripts/ssm-run.sh …` で呼ぶこと。** ランナーは
#   取り消し・タイムアウトのとき、ステップの入口のプロセス（`bash -e {0}`）にだけ
#   SIGINT → SIGTERM を送り、最後にプロセスツリーを SIGKILL で落とす。子として呼ぶと
#   シグナルがここまで届かず、取り消しが走らないまま端末側でコマンドが残る
#   （2026-10-11 に手元で模擬して確認）。exec ならこのスクリプトが入口になる
# - send-command の応答を受け取る前に止まると、コマンド ID が分からないので取り消せない
#   （送られたコマンドは端末側で最後まで走る）。この窓は 1〜2 秒
# - 必要な権限: ssm:SendCommand（AWS-RunShellScript とこのインスタンス）、
#   ssm:GetCommandInvocation、ssm:CancelCommand
# - **誰が送ったかは SSM_COMMENT で残す**（既定は `edr-platform CI`）。CloudTrail の
#   送信元 IP と IAM ユーザーは全セッション共通で、送り手を区別できるのはこの欄だけ。
#   手で使うときは `SSM_COMMENT="<セッション名> <目的>"` を付ける（SSM の上限で 100 文字に切る）
# - **実行ユーザーは `SSM_RUN_USER` で変えられる**（既定 `ubuntu`）。検証端末の RHEL
#   （i-0123456789abcdef3）には ubuntu が無く、既定のままだと `chown: invalid user` /
#   `sudo: unknown user ubuntu` で何も走らずに失敗する（2026-11-01 実測）。RHEL では
#   `SSM_RUN_USER=ec2-user` を付ける。root が要る行はスクリプトの中で sudo する
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "usage: $0 <instance-id> <local-script> [timeout-seconds]" >&2
  exit 2
fi
iid="$1"
script="$2"
timeout="${3:-1800}"

if [[ ! -f "$script" ]]; then
  echo "スクリプトがありません: $script" >&2
  exit 2
fi

# ★**要求ファイルは自分のホームの専用ディレクトリ（0700）に置く。**
# 以前は素の mktemp（Windows の Git Bash では C:/Users/<名>/AppData/Local/Temp）に
# 置いていて、aws が読みに行った時点で消えていることがあった:
#   aws: [ERROR]: Unable to load paramfile file://C:/Users/user/AppData/Local/Temp/tmp.RJ3crEW8x7:
#   [Errno 2] No such file or directory
# このスクリプトは終わるまで消さないので、外から消された（Temp の掃除か
# ウイルス対策）と見ている。実測 (2026-11-09): 同じ日に 2 回。1 回は検証 EC2 の
# **印を外す命令が送れず、印が 2 時間残るところだった**（他のセッションが止まる）。
mkdir -p "${HOME:-/tmp}/.cache" 2>/dev/null || true
reqdir="$(mktemp -d "${HOME:-/tmp}/.cache/edr-ssm-XXXXXX" 2>/dev/null || mktemp -d)"
chmod 700 "$reqdir"
req="$reqdir/request.json"
errf="$reqdir/stderr"
cmd_id=""
finished=0   # 端末側のコマンドが終わった（Success/Failed/Cancelled/TimedOut）か、取り消し中か

# 終わり方に関わらず必ず通る。まだ終わっていないコマンドを置き去りにしない。
cleanup() {
  local rc=$?
  trap - EXIT
  # 取り消しの最中に次のシグナル（SIGINT の 7.5 秒後に SIGTERM が来る）で落ちないよう、
  # ここから先は INT/TERM を無視する。子（aws）にも引き継がれる。最後は SIGKILL が来る。
  trap '' INT TERM
  if [[ -n "$cmd_id" && "$finished" != 1 ]]; then
    echo "SSM command ${cmd_id} を取り消します（exit=${rc}）" >&2
    aws ssm cancel-command --command-id "$cmd_id" --instance-ids "$iid" >/dev/null \
      || echo "::warning::SSM command ${cmd_id} の取り消しに失敗しました。端末側で走り続けている可能性があります" >&2
  fi
  rm -rf "$reqdir"
  exit "$rc"
}
trap cleanup EXIT
# シグナルで終わるときも、明示的に exit して確実に EXIT（cleanup）を通す。
trap 'exit 130' INT
trap 'exit 143' TERM

# 引数で渡すと長さの上限に当たるので、要求全体を JSON ファイルにして file:// で渡す。
make_request() {
python3 - "$iid" "$script" "$timeout" "${SSM_COMMENT:-edr-platform CI}" "${SSM_RUN_USER:-ubuntu}" > "$req" <<'PY'
import json, re, secrets, sys
iid, path, timeout, comment, user = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", user):
    sys.exit(f"SSM_RUN_USER がユーザー名として不正です: {user!r}")
try:
    body = open(path, 'rb').read().decode('utf-8')
except UnicodeDecodeError:
    sys.exit(f"スクリプトが UTF-8 ではありません: {path}")
if not body.endswith("\n"):
    body += "\n"
# 端末側で本文を戻すラッパ。
#
# 以前は `echo '<base64>' | base64 -d > /tmp/ssm-ci-XXXXXX.sh` で戻して
# `bash /tmp/ssm-ci-…` で動かしていたが、**その 2 行が端末の検知に毎回当たっていた**。
# 実測 (2026-11-05, 検証 EC2 ip-10-0-0-10, 24 時間): 全アラート 803 件のうち 180 件が
# これで、1 回の送信ごとに同じ秒で 4 本鳴る（Base64 系の Sigma 3 本と
# Script Execution from World-Writable Directory）。規則は正しい —— /tmp で base64 を
# 戻して実行するのは攻撃の典型で、除外すると本物を見逃す。だから送り方を変える。
#   - base64 を使わず、推測できない区切りの引用付き heredoc で本文を書く（展開されない）
#   - 書く先は /tmp ではなく、実行ユーザーのホームの 0700 のディレクトリ
#   - 作るのは mktemp（O_EXCL）。ユーザーが置いた名前を root が上書きすることはない
# Windows 版（ssm-run-ps.sh）も同じ理由で 2026-11-03 に子プロセスをやめている。
eof = "EDR_SSM_EOF_" + secrets.token_hex(16)
if any(line == eof for line in body.split("\n")):
    sys.exit("区切りの文字列が本文と衝突しました。もう一度実行してください")
remote = f"""set -u
h=$(getent passwd {user} | cut -d: -f6)
[ -n "$h" ] && [ -d "$h" ] || {{ echo "ユーザー {user} のホームがありません" >&2; exit 2; }}
d="$h/.ssm-run"
mkdir -p "$d" && chown {user}: "$d" && chmod 700 "$d" || exit 2
f=$(mktemp "$d/run-XXXXXX.sh") || exit 2
cat > "$f" <<'{eof}'
{body}{eof}
chown {user}: "$f"
chmod 700 "$f"
sudo -u {user} -H bash "$f"
rc=$?
rm -f "$f"
exit $rc
"""
print(json.dumps({
    "InstanceIds": [iid],
    "DocumentName": "AWS-RunShellScript",
    "TimeoutSeconds": 600,
    "Comment": comment[:100],
    "Parameters": {"commands": [remote], "executionTimeout": [timeout]},
}))
PY
}

# 端末の出力は UTF-8。Windows の aws は既定で cp932 として出し直して化けるので揃える。
export AWS_CLI_OUTPUT_ENCODING=UTF-8
# Windows（Git Bash）の aws は /tmp/… を読めないので、Windows の書き方に直して渡す。
reqpath="$req"
command -v cygpath >/dev/null 2>&1 && reqpath="$(cygpath -m "$req")"
# ★**要求ファイルが読めなかったときだけ、作り直して送り直す（2 回まで）。**
# aws が要求ファイルを読めずに失敗したなら、コマンドは端末に届いていない ——
# 送り直しても二重には走らない。それ以外の失敗（権限・スロットリング等）は
# 届いたかどうか分からないので、送り直さずにそのまま落とす。
send_attempt=0
while :; do
  send_attempt=$((send_attempt + 1))
  make_request
  if [[ ! -s "$req" ]]; then
    echo "要求ファイルを作れませんでした: $req" >&2
    exit 2
  fi
  if cmd_id="$(aws ssm send-command --cli-input-json "file://$reqpath" --query Command.CommandId --output text 2>"$errf" | tr -d '\r')" && [[ -n "$cmd_id" ]]; then
    break
  fi
  cmd_id=""
  if grep -q 'Unable to load paramfile' "$errf" && (( send_attempt < 3 )); then
    echo "::warning::要求ファイルが送る前に消えました（${send_attempt} 回目）。作り直して送り直します" >&2
    continue
  fi
  cat "$errf" >&2
  exit 1
done
echo "SSM command: ${cmd_id} → ${iid}" >&2

deadline=$(( $(date +%s) + timeout + 120 ))
status="Pending"
retries=0
while :; do
  if out="$(aws ssm get-command-invocation --command-id "$cmd_id" --instance-id "$iid" \
      --query Status --output text 2>"$errf")"; then
    status="$(printf %s "$out" | tr -d '\r')"
    retries=0
  elif grep -q 'InvocationDoesNotExist' "$errf"; then
    # 送った直後は、端末側の実行記録がまだ無い。これだけは待ちに数える。
    status="Pending"
  elif grep -qiE 'Throttl|RequestLimitExceeded|Rate exceeded|Could not connect|Connection (was )?(closed|reset)|Read timeout|EndpointConnectionError' "$errf"; then
    if (( ++retries > 3 )); then
      echo "::error::SSM の結果を読めません（command=${cmd_id}）。一時的な失敗（スロットリング・通信エラー）が 3 回待ち直しても続きました:" >&2
      cat "$errf" >&2
      exit 1
    fi
    echo "get-command-invocation が一時的に失敗しました（${retries}/3）: $(tr '\n' ' ' < "$errf")" >&2
  else
    echo "::error::SSM の結果を読めません（command=${cmd_id}）。権限（ssm:GetCommandInvocation）や設定を確認してください:" >&2
    cat "$errf" >&2
    exit 1
  fi
  case "$status" in
    Success|Failed|Cancelled|TimedOut|Cancelling) finished=1; break ;;
  esac
  if (( $(date +%s) > deadline )); then
    echo "::error::SSM コマンドが ${timeout}s 以内に終わりませんでした（status=${status}）" >&2
    exit 124
  fi
  # 前景の sleep の間はシグナルの trap が待たされる（最大 5 秒）。背景で寝て wait すれば
  # シグナルで wait がすぐ戻り、取り消しに入れる。
  sleep 5 &
  wait $! || true
done

outf="$reqdir/stdout"
aws ssm get-command-invocation --command-id "$cmd_id" --instance-id "$iid" \
  --query StandardOutputContent --output text > "$outf"
cat "$outf"
err="$(aws ssm get-command-invocation --command-id "$cmd_id" --instance-id "$iid" \
  --query StandardErrorContent --output text)"
[[ -n "$err" ]] && printf '%s\n' "$err" >&2

# ★**SSM が出力を切ったら、そう言う。** SSM は切った出力の末尾に
# `--output truncated--` を付けるだけで、状態も終了コードも Success/0 のまま返す。
# 実測 (2026-11-18): `scripts/ec2-change-log.sh read 30` の標準出力は 23,980 バイト
# ＋この目印（計 24,000 バイト。日本語が多いので約 2 万文字）で切れ、後ろの欄が
# まるごと消えていたのに、続く行が普通に出たので全部読めたように見えた。
# 目印は行の途中に付く（行を選ばずに切る）ので、**末尾にあるか**で見る。
# 終了コードは変えない（CI の配備のログが長いだけで赤にしない）。
# 読み落としが困る呼び手は、本文の終端の行を自分で確かめること（ec2-change-log.sh）。
truncated() { tail -c 64 "$1" | tr -d '\r\n' | grep -q -- '--output truncated--$'; }
if truncated "$outf"; then
  echo "::warning::SSM の標準出力が途中で切れています（SSM が返すのは先頭 24,000 バイトまで。末尾の '--output truncated--' は SSM が付けたもの）。窓を短くするか、出力を絞って取り直してください（command=${cmd_id}）" >&2
fi
printf '%s' "$err" > "$reqdir/remote-stderr"
if truncated "$reqdir/remote-stderr"; then
  echo "::warning::SSM の標準エラーが途中で切れています（AWS の説明では先頭 8,000 文字まで）（command=${cmd_id}）" >&2
fi

rc="$(aws ssm get-command-invocation --command-id "$cmd_id" --instance-id "$iid" \
  --query ResponseCode --output text | tr -d '\r')"
echo "SSM status=${status} exit=${rc}" >&2
# 端末側の終了コードで終える。-1（未開始・取り消し）は失敗として扱う。
if [[ "$rc" =~ ^[0-9]+$ ]]; then
  exit "$rc"
fi
exit 1
