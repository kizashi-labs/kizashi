#!/usr/bin/env bash
# Windows 端末で PowerShell スクリプトを 1 本、SSM Run Command で実行して終わるまで待つ。
#
#   ssm-run-ps.sh <instance-id> <local-script.ps1> [timeout-seconds]
#
# Linux 用の ssm-run.sh（AWS-RunShellScript）の Windows 版。検証用 Windows 端末
# （WIN-ENDPOINT-01 / WIN-ENDPOINT-02）へは **RDP が届かない**（SG で 3389 は
# 運用元 IP のみ、22 は削除済み）ので、入口はこれになる。
#
# ## 何をするか
#
# - スクリプト本体を base64 にして送り、端末側で**同じ PowerShell の中で**
#   スクリプトブロックとして実行する（一時ファイルも子プロセスも作らない。理由は下の注記）
# - 終わるまで待ち、出力をそのまま出し、**端末側の終了コードで終了する**
# - 出力に `REPORT_B64:<base64>` の行があれば**その場で復号して出す**
#   （下の「2 つの文字化け」を参照）
#
# ## ★ 2 つの文字化けを避けるための約束
#
# どちらも実際に踏んでいる。
#
# 1. **送るスクリプトは ASCII だけ。** AWS CLI は要求の paramfile を cp932 として
#    復号するので、非 ASCII が 1 バイトでも入ると
#    `text contents could not be decoded` で落ちる。**コメントも日本語にしない。**
#    このスクリプト（.sh）自身は手元で動くだけなので日本語でよい
# 2. **端末からの出力に日本語を混ぜない。** agent のログは日本語（UTF-8）なので、
#    生で出すと AWS CLI が表示に失敗する（`PYTHONIOENCODING` では直らない）。
#    端末側で base64 にして、ここで復号する
#
# ## 気をつけること
#
# - **送ったスクリプトは SSM のコマンド履歴に残る。** 秘密を本文に書かないこと
# - SSM が返す出力は **標準出力・標準エラーとも先頭 24,000 文字まで**。長い
#   結果は端末側で集計してから出すこと（`scripts/file-actor-ops-report.ps1` は
#   そうしている）
# - **待ちきれなかったとき（exit 124）・Ctrl-C・ジョブの取り消し（SIGINT/SIGTERM）では、
#   送ったコマンドを ssm cancel-command で止めてから終わる。** 止めないと端末側で
#   計測が走り続け、次の実行と重なる。端末側が終わった後は取り消さない
#   （ssm-run.sh と同じ。理由と経緯はあちらの注記）
# - get-command-invocation の失敗のうち、待ちに数えるのは InvocationDoesNotExist
#   （送った直後はまだ無い）だけ。スロットリングと通信エラーは続けて 3 回まで待ち直し、
#   それ以外（AccessDenied など）はすぐに失敗で終える。すべて Pending 扱いにすると、
#   権限が無いときに何も言わずに timeout まで待ち続ける（ssm-run.sh で一度踏んだ）
# - 必要な権限: ssm:SendCommand（AWS-RunPowerShellScript とそのインスタンス）、
#   ssm:GetCommandInvocation、ssm:CancelCommand
# - **誰が送ったかは SSM_COMMENT で残す**（既定は `edr-platform CI`）。CloudTrail の
#   送信元 IP と IAM ユーザーは全セッション共通で、送り手を区別できるのはこの欄だけ
set -euo pipefail

if [[ $# -lt 2 ]]; then
  echo "usage: $0 <instance-id> <local-script.ps1> [timeout-seconds]" >&2
  exit 2
fi
iid="$1"
script="$2"
timeout="${3:-900}"

if [[ ! -f "$script" ]]; then
  echo "スクリプトがありません: $script" >&2
  exit 2
fi

# ★送る前に ASCII だけかを確かめる。ここで止めれば、端末まで行って
# 「text contents could not be decoded」で落ちる往復が消える。
# **grep -P は使わない。** -P の無い grep（macOS など）では grep が 2 で終わり、
# 検査が黙って素通りする。python なら下の要求作りと同じ前提で、どこでも効く。
if ! python3 - "$script" <<'PY'
import sys
# ★ 表示先を utf-8 に張り替える。**張り替えないと、非 ASCII を見つけた行を
#   出す所でこの検査自身が cp932 の UnicodeEncodeError で落ちる** ——
#   「非 ASCII が入っている」と言う代わりにトレースバックが出る。
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass
bad = [(n, l) for n, l in enumerate(open(sys.argv[1], 'rb').read().split(b'\n'), 1)
       if any(b > 0x7F for b in l)]
for n, l in bad[:5]:
    sys.stderr.write(f"{n}: {l.decode('utf-8', 'replace')}\n")
sys.exit(1 if bad else 0)
PY
then
  echo "::error::$script に非 ASCII の文字が入っています。AWS CLI は paramfile を" >&2
  echo "          cp932 として復号するので送れません（コメントも ASCII にすること）。" >&2
  exit 2
fi

# 一時ファイルは自分のホームの専用ディレクトリ（0700）に置く。素の mktemp
# （Windows の Temp）では aws が読む前に消えることがあった（ssm-run.sh の注記）。
mkdir -p "${HOME:-/tmp}/.cache" 2>/dev/null || true
reqdir="$(mktemp -d "${HOME:-/tmp}/.cache/edr-ssm-XXXXXX" 2>/dev/null || mktemp -d)"
chmod 700 "$reqdir"
req="$reqdir/request.json"
raw="$reqdir/raw"
errf="$reqdir/stderr"
cmd_id=""
finished=0   # 端末側のコマンドが終わった（Success/Failed/Cancelled/TimedOut）か、取り消し中か

# 終わり方に関わらず必ず通る。まだ終わっていないコマンドを置き去りにしない。
# （ssm-run.sh の cleanup と同じ。シグナルの扱いの理由はあちらの注記）
cleanup() {
  local rc=$?
  trap - EXIT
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
trap 'exit 130' INT
trap 'exit 143' TERM

make_request() {
python3 - "$iid" "$script" "$timeout" "${SSM_COMMENT:-edr-platform CI}" > "$req" <<'PY'
import base64, json, sys
iid, path, timeout, comment = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
b64 = base64.b64encode(open(path, 'rb').read()).decode()
# 端末側で動かすラッパ。**ここも ASCII だけ。**
#
# 本文は**この PowerShell の中で**スクリプトブロックとして動かす。以前は %TEMP% に
# .ps1 を書き出して `powershell -ExecutionPolicy Bypass -File` で子プロセスにしていたが、
# その起動そのものが端末の検知に毎回当たっていた（Change PowerShell Policies to an
# Insecure Level / Potentially Suspicious Powershell Script Execution From Temp Folder /
# Script Interpreter Execution From Suspicious Folder。2026-11-03 の ENDPOINT-02 の計測で、
# 最初の TTP より前に出ていた）。AWS-RunPowerShellScript は元から実行ポリシーを緩めて
# 動かすので、子プロセスにする理由は無い。
#   - `exit N` はこの PowerShell ごと終わり、SSM の終了コードが N になる（-File と同じ）
#   - 捕まえていない終了エラーは 1（-File と同じ）
#   - 本文は ASCII だけ（上で確かめている）なので、UTF-8 として読んで変わらない
remote = f"""$ErrorActionPreference = 'Continue'
$sb = [ScriptBlock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}')))
try {{
  & $sb
}} catch {{
  Write-Output ('ERROR: ' + $_)
  exit 1
}}
exit 0
"""
print(json.dumps({
    "InstanceIds": [iid],
    "DocumentName": "AWS-RunPowerShellScript",
    "TimeoutSeconds": 600,
    "Comment": comment[:100],
    "Parameters": {"commands": [remote], "executionTimeout": [timeout]},
}))
PY
}

export AWS_CLI_OUTPUT_ENCODING=UTF-8
reqpath="$req"
command -v cygpath >/dev/null 2>&1 && reqpath="$(cygpath -m "$req")"
# 要求ファイルが読めなかったときだけ作り直して送り直す（2 回まで）。理由は ssm-run.sh。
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
  # 前景の sleep の間はシグナルの trap が待たされる。背景で寝て wait すれば、
  # シグナルで wait がすぐ戻り、取り消しに入れる。
  sleep 5 &
  wait $! || true
done

aws ssm get-command-invocation --command-id "$cmd_id" --instance-id "$iid" \
  --query StandardOutputContent --output text > "$raw"

# REPORT_B64: の行があれば復号して出す。無ければそのまま出す。
if grep -q '^REPORT_B64:' "$raw"; then
  python3 - "$raw" <<'PY'
import base64, sys

# ★★**表示先を utf-8 に張り替える。** 張り替えないと、**端末側が成功して
#   報告まで返ってきているのに**、それを出す所で cp932 の UnicodeEncodeError
#   になり、`set -e` でスクリプトごと死ぬ。手元に残るのはトレースバックだけで、
#   **取れていた報告は捨てられる**（実測 2026-11-19 と 11-30: 計測は成功して
#   いたのに「落ちた」ように見えた）。
#
#   ★ 上の 27 行目の注記「`PYTHONIOENCODING` では直らない」は**送る側**の話
#   （AWS CLI が paramfile を cp932 で復号する件）。こちらは**戻ってきた物を
#   表示する側**で、別の問題である。
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

# ★ SSM は stdout を 24,000 文字で打ち切る（端末側の .ps1 も同じ上限を前提に
#   出力を絞っている）。打ち切られた base64 をそのまま b64decode すると
#   binascii.Error で落ち、`set -e` でスクリプトごと死ぬ。**手元には
#   トレースバックだけが残り、取れていた分まで見えなくなる。**
#   取れた分は出す。足りないことは隠さず言う。
def decode(payload):
    note = ''
    if len(payload) % 4:
        payload = payload[:len(payload) - (len(payload) % 4)]
        note = ('\n[!] 応答が途中で切れています（SSM の stdout は 24,000 文字で'
                '打ち切られます）。**上に出ているのは取れた分だけで、完全な報告では'
                'ありません。** .ps1 の -RawSamples を減らして取り直してください。\n')
    try:
        text = base64.b64decode(payload).decode('utf-8', errors='replace')
    except Exception as e:
        return '[!] base64 を復号できませんでした（%s）。生の応答は上の行を参照。\n' % e
    return text + note

for line in open(sys.argv[1], encoding='utf-8', errors='replace'):
    line = line.rstrip('\r\n')
    if line.startswith('REPORT_B64:'):
        sys.stdout.write(decode(line[len('REPORT_B64:'):]))
    elif line.strip():
        print(line)
PY
else
  cat "$raw"
fi
# SSM は切った出力の末尾に `--output truncated--` を付けるだけで Success のまま返す
# （ssm-run.sh の注記。上限は 24,000 バイトで、文字ではない）。終了コードは変えない。
if tail -c 64 "$raw" | tr -d '\r\n' | grep -q -- '--output truncated--$'; then
  echo "::warning::SSM の標準出力が途中で切れています（先頭 24,000 バイトまで）。出力を絞って取り直してください（command=${cmd_id}）" >&2
fi

err="$(aws ssm get-command-invocation --command-id "$cmd_id" --instance-id "$iid" \
  --query StandardErrorContent --output text)"
[[ -n "$err" ]] && printf '%s\n' "$err" >&2

rc="$(aws ssm get-command-invocation --command-id "$cmd_id" --instance-id "$iid" \
  --query ResponseCode --output text | tr -d '\r')"
echo "SSM status=${status} exit=${rc}" >&2
if [[ "$rc" =~ ^[0-9]+$ ]]; then
  exit "$rc"
fi
exit 1
