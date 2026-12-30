#!/usr/bin/env bash
# agent-rest-auth-drift.sh の判定（classify）を測る。
#
# 使い方: bash scripts/agent_rest_auth_drift_test.sh [agent-rest-auth-drift.sh のパス]
#
# 文言は server/internal/api/middleware/agent_token.go の AgentRESTAuth が返すもの。
# 向こうの文言が変わると、この検査は「判定できません」の NG で毎時鳴る（黙って OK に
# はならない）。それを PR の時点で捕まえるのが
# server/internal/envcheck/agent_rest_auth_drift_test.go の役目。
set -u

SH="${1:-$(cd "$(dirname "$0")" && pwd)/agent-rest-auth-drift.sh}"
if [ ! -r "$SH" ]; then
  echo "FAIL $SH を読めません" >&2
  exit 1
fi
# shellcheck source=/dev/null
. "$SH"
if ! declare -F classify >/dev/null; then
  echo "FAIL $SH に classify がありません（関数名が変わった？）" >&2
  exit 1
fi

fail=0
check() { # name want_rc code body
  local got
  classify "$3" "$4" >/dev/null
  got=$?
  if [ "$got" = "$2" ]; then
    printf 'ok   %-32s rc=%s\n' "$1" "$got"
  else
    printf 'FAIL %-32s want rc=%s got rc=%s\n' "$1" "$2" "$got"
    fail=$((fail + 1))
  fi
}

check 'enforce'                0 401 '{"error":"agent token required"}'
check 'migrate'                1 401 '{"error":"unknown agent"}'
check 'no auth (200)'          1 200 '{"ok":true,"should_isolate":false}'
check 'no auth (204)'          1 204 ''
check 'invalid id wording'     2 401 '{"error":"invalid agent id"}'
check 'token mismatch wording' 2 401 '{"error":"invalid agent token"}'
check 'unreachable'            2 000 ''
check 'empty code'             2 ''  ''
check 'db down (503)'          2 503 '{"error":"agent authentication unavailable"}'
check 'not found'              2 404 '404 page not found'

# 宛先の組み立て（`docker port kizashi-api 8080/tcp` の出力から）。
# 既定の 8080 を決め打つと、API_PORT を変えた配備で毎時誤報する（#2055 の指摘）。
url_case() { # name want docker-port-output
  local got
  got=$(url_from_docker_port "$3")
  if [ "$got" = "$2" ]; then
    printf 'ok   %-32s -> %s\n' "$1" "${got:-（空）}"
  else
    printf 'FAIL %-32s want=%s got=%s\n' "$1" "${2:-（空）}" "${got:-（空）}"
    fail=$((fail + 1))
  fi
}
url_case 'loopback 8080'        'http://127.0.0.1:8080' '127.0.0.1:8080'
url_case 'API_PORT=8090'        'http://127.0.0.1:8090' '127.0.0.1:8090'
url_case 'all interfaces v4+v6' 'http://127.0.0.1:8080' $'0.0.0.0:8080\n[::]:8080'
url_case 'v6 first then v4'     'http://127.0.0.1:9000' $'[::]:9000\n0.0.0.0:9000'
url_case 'v6 only'              'http://127.0.0.1:8080' '[::]:8080'
url_case 'not published'        ''                      ''
url_case 'docker error text'    ''                      'Error: No public port 8080/tcp published'

# main を本物の HTTP で通す。手元に使い捨ての HTTP サーバを建て、決めた HTTP コードと
# 本文を返させる。測るのは 2 つ:
#
#   1. 送り手（python3 の urllib）が本文と HTTP コードを正しく分け、判定が合うこと
#   2. ★curl を 1 回も起動しないこと
#
# ★検証 EC2 の EDR は自分を見ているので、curl の起動は毎時アラートを積む。
# 2026-12-09 は `curl -o /tmp/…` が T1105 を鳴らし（#2367 で `-o` を外した）、
# 12-16 からは curl の起動そのものが Sigma「Curl Usage on Linux」を毎時 1 件鳴らした。
# PATH の先頭に「呼ばれたら印を残す」curl を置いて、呼ばれていないことを測る。
if ! command -v python3 >/dev/null 2>&1; then
  echo "FAIL python3 がありません（送り手を測れません）"
  exit 1
fi
FAKE=$(mktemp -d)
cat >"$FAKE/curl" <<'FAKECURL'
#!/usr/bin/env bash
echo called >>"$FAKE_CURL_CALLED"
exit 7
FAKECURL
chmod +x "$FAKE/curl"
# 応答は $FAKE/code と $FAKE/body を読み直して返す（ケースごとに書き換える）。
# 受けた要求（メソッド・パス・本文・Authorization の有無）を $FAKE/req に書く。
cat >"$FAKE/server.py" <<'SERVER'
import http.server, os, sys
d = sys.argv[1]
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        got = self.rfile.read(n).decode()
        with open(os.path.join(d, "req"), "w") as f:
            f.write("%s %s %s auth=%s\n" % (self.command, self.path, got,
                                             "yes" if self.headers.get("Authorization") else "no"))
        code = int(open(os.path.join(d, "code")).read())
        body = open(os.path.join(d, "body"), "rb").read()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
s = http.server.HTTPServer(("127.0.0.1", 0), H)
open(os.path.join(d, "port"), "w").write(str(s.server_address[1]))
s.serve_forever()
SERVER
python3 "$FAKE/server.py" "$FAKE" &
SERVER_PID=$!
for _ in $(seq 50); do [ -s "$FAKE/port" ] && break; sleep 0.1; done
PORT=$(cat "$FAKE/port" 2>/dev/null)
if [ -z "$PORT" ]; then
  echo "FAIL 使い捨ての HTTP サーバが立ち上がりません"
  kill "$SERVER_PID" 2>/dev/null
  exit 1
fi

main_case() { # name want_rc code body [url]
  local got req
  printf '%s' "$3" >"$FAKE/code"
  printf '%s' "$4" >"$FAKE/body"
  rm -f "$FAKE/req" "$FAKE/called"
  FAKE_CURL_CALLED="$FAKE/called" PATH="$FAKE:$PATH" \
    EDR_API_URL="${5:-http://127.0.0.1:$PORT/}" main >/dev/null
  got=$?
  req=$(cat "$FAKE/req" 2>/dev/null)
  if [ -s "$FAKE/called" ]; then
    printf 'FAIL %-32s curl を起動しています（検証 EC2 の EDR が毎時鳴らします）\n' "$1"
    fail=$((fail + 1))
  elif [ "$got" != "$2" ]; then
    printf 'FAIL %-32s want rc=%s got rc=%s\n' "$1" "$2" "$got"
    fail=$((fail + 1))
  elif [ -z "${5:-}" ] && [ "$req" != "POST /api/v1/agents/$PROBE_AGENT_ID/heartbeat {} auth=no" ]; then
    printf 'FAIL %-32s 送った要求が違います: %s\n' "$1" "${req:-（届いていない）}"
    fail=$((fail + 1))
  else
    printf 'ok   %-32s rc=%s（curl なし）\n' "$1" "$got"
  fi
}
main_case 'main: enforce'            0 401 '{"error":"agent token required"}'
main_case 'main: migrate'            1 401 '{"error":"unknown agent"}'
main_case 'main: multi-line body'    1 200 $'{"ok":true,\n"should_isolate":false}'
main_case 'main: no body (204)'      1 204 ''
main_case 'main: db down (503)'      2 503 '{"error":"agent authentication unavailable"}'
# 閉じたポート（サーバを止めた後の同じポート）。届かなければ 000 → rc=2
kill "$SERVER_PID" 2>/dev/null
wait "$SERVER_PID" 2>/dev/null
main_case 'main: unreachable'        2 000 '' "http://127.0.0.1:$PORT"
rm -rf "$FAKE"

if [ "$fail" -gt 0 ]; then
  echo "FAIL $fail 件"
  exit 1
fi
echo "PASS"
