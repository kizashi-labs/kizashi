#!/usr/bin/env bash
# agent-rest-auth-drift.sh — 動いている api が、端末向け REST（heartbeat）の認証を
# enforce で効かせているかを、**返答の文言で**測る。drift-textfile.sh が 1 時間ごとに呼ぶ。
#
# 使い方: scripts/agent-rest-auth-drift.sh
#   EDR_API_URL        api の宛先。無ければ `docker port kizashi-api 8080/tcp` の公開先を使う
#   EDR_API_CONTAINER  api のコンテナ名（既定 kizashi-api）
#
# 終了コード: 0 = enforce / 1 = enforce ではない（NG 行を出す） / 2 = 測れない（NG 行を出す）
#
# ## 何を送るか
#
# 固定の UUID（PROBE_AGENT_ID）で、トークン無しの heartbeat を 1 回だけ送る。
# middleware/agent_token.go の AgentRESTAuth は、この要求に対してモードごとに
# **違う文言**を返す。行は作られない（どちらのモードでも handler の手前で 401）:
#
#	enforce   401 {"error":"agent token required"}
#	migrate   401 {"error":"unknown agent"}        行の無い ID は migrate でも断る
#
# 認証そのものが外れた版（経路から agentRESTAuth が落ちた等）なら 200 が返り、
# handler の UPSERT が**その UUID の行を作る**。ID を固定しているのは、その場合でも
# 毎時 1 行ずつ増やさず、同じ 1 行に留めるため（見つけたら消してよい行である）。
#
# ## なぜ要るか（2026-11-22、検証 EC2）
#
# 設定の値（EDR_AGENT_REST_AUTH=enforce）は .env にあるが、**値が無い・綴りが違う
# ときの挙動は別**である。空なら既定の migrate に倒れ、綴り違いは enforce に倒れる
# （AgentRESTAuthModeFromEnv）。そして端末の heartbeat はふだん gRPC で届くので、
# **api のログに REST の heartbeat は 1 件も出ない**（30 分で 0 件だった）。
# ログの件数では認証が効いているかを測れない。返答の文言で測るしかない。
set -u

PROBE_AGENT_ID="00000000-0000-4000-8000-0000000d81f7"

# AgentRESTAuth が返す文言（JSON の値。引用符ごと照合する）。
# server/internal/envcheck/agent_rest_auth_drift_test.go が middleware の文言と突き合わせる。
WANT_ENFORCE='"agent token required"'
WANT_MIGRATE='"unknown agent"'

# classify <HTTP コード> <本文>
# 判定を 1 行出し、終了コードで返す。scripts/agent_rest_auth_drift_test.sh が
# source して classify だけを呼んで測る（名前を変えるときは試験も変えること）。
classify() {
  local code="$1" body="$2"
  case "$code" in
    401)
      case "$body" in
        *"$WANT_ENFORCE"*)
          echo "OK   agent REST 認証は enforce（無トークンの heartbeat に 401 agent token required）"
          return 0 ;;
        *"$WANT_MIGRATE"*)
          echo "NG   agent REST 認証が migrate で動いています（enforce ではありません）。.env の EDR_AGENT_REST_AUTH を見てください"
          return 1 ;;
        *)
          echo "NG   無トークンの heartbeat への 401 の文言が想定と違います（モードを判定できません）: ${body:0:120}"
          return 2 ;;
      esac ;;
    2??)
      echo "NG   ★無トークンの heartbeat が $code で通りました。agent REST 認証が効いていません" \
           "（agents に id=$PROBE_AGENT_ID の行が作られた可能性があります）"
      return 1 ;;
    000|'')
      echo "NG   api に届きません（モードを測れません）"
      return 2 ;;
    *)
      echo "NG   無トークンの heartbeat に $code が返りました（モードを判定できません）: ${body:0:120}"
      return 2 ;;
  esac
}

# url_from_docker_port <`docker port kizashi-api 8080/tcp` の出力>
# 公開先から、ホストで叩く URL を組み立てる。0.0.0.0 / [::] は 127.0.0.1 に読み替える
# （全インターフェースで待っているので loopback でも届く）。引けなければ空を返す。
# scripts/agent_rest_auth_drift_test.sh が測る。
url_from_docker_port() {
  local line host port
  # IPv4 の行を優先する（compose は 127.0.0.1 か 0.0.0.0 で公開する）
  line=$(printf '%s\n' "$1" | grep -E '^[0-9.]+:[0-9]+$' | head -1)
  [ -n "$line" ] || line=$(printf '%s\n' "$1" | grep -E '^\[[^]]*\]:[0-9]+$' | head -1)
  [ -n "$line" ] || return 0
  port=${line##*:}
  host=${line%:*}
  case "$host" in
    0.0.0.0|'[::]') host=127.0.0.1 ;;
  esac
  printf 'http://%s:%s\n' "$host" "$port"
}

main() {
  # 宛先は**動いている api の実際の公開先**から引く。既定の 8080 を決め打つと、
  # API_PORT を変えた配備（compose の `${API_BIND}:${API_PORT:-8080}:8080`）では
  # 認証が効いていても毎時「届かない」の NG になり、6 時間後に誤報する
  # （#2055 の Codex の指摘）。timer は .env を読まないので、.env からではなく
  # docker から引く。EDR_API_URL を渡せばそれが勝つ。
  local url="${EDR_API_URL:-}"
  if [ -z "$url" ]; then
    url=$(url_from_docker_port "$(docker port "${EDR_API_CONTAINER:-kizashi-api}" 8080/tcp 2>/dev/null)")
    if [ -z "$url" ]; then
      echo "NG   api（${EDR_API_CONTAINER:-kizashi-api}）のホスト側の公開先を引けません（モードを測れません）。" \
           "EDR_API_URL で宛先を渡せます"
      return 2
    fi
  fi
  if ! command -v python3 >/dev/null 2>&1; then
    echo "NG   python3 がありません（モードを測れません）"
    return 2
  fi
  # 本文は一時ファイルに書かず、標準出力で受ける（末尾の 1 行が HTTP コード）。
  #
  # ★curl を起動しないこと（python3 の urllib で送る）。検証 EC2 の EDR は自分自身も
  # 見ているので、この検査の curl は次の 2 つを毎時鳴らしていた:
  #
  #	2026-12-09  `curl -o /tmp/…` が T1105「curl/wget による /tmp へのファイル
  #	            ダウンロード」（1 日 23 件）。Sigma の一致は同じルール・同じ端末で
  #	            5 分畳まれる（alert_pipeline.go の sigmaDedupKey）ので、週次の検知率
  #	            計測の T1105 がこの 5 分に重なると計測の curl のアラートが捨てられ、
  #	            検知率が下がって見えた。#2367 で `-o` を外した
  #	2026-12-16〜 `-o` を外しても、curl の起動そのものが Sigma「Curl Usage on Linux」
  #	            に当たり、**毎時 1 件の open** を積んでいた（12-17 までに 30 件超）
  #
  # ルールは緩めない（攻撃者の curl は見たい）。発生源で curl を起動しない。
  # 送る中身（無トークン・本文 {}・10 秒で打ち切り）は curl のときと同じ。
  local out code body
  out=$(python3 - "${url%/}/api/v1/agents/$PROBE_AGENT_ID/heartbeat" <<'PY'
import sys, urllib.request, urllib.error
req = urllib.request.Request(sys.argv[1], data=b"{}", method="POST",
                             headers={"Content-Type": "application/json"})
try:
    with urllib.request.urlopen(req, timeout=10) as r:
        code, body = r.status, r.read()
except urllib.error.HTTPError as e:
    code, body = e.code, e.read()
except Exception:
    code, body = 0, b""
sys.stdout.write(body.decode("utf-8", "replace") + "\n" + ("%03d" % code))
PY
)
  code=${out##*$'\n'}
  body=${out%$'\n'*}
  classify "$code" "$body"
}

# 試験が classify だけを読むときは main を走らせない。
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main
  exit $?
fi
