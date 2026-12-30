#!/usr/bin/env bash
# 本物の Alertmanager に deploy/alertmanager/alertmanager.yml を読ませて、
# **通知が実際に届くこと**を確かめます。
#
#   scripts/check-alertmanager.sh
#
# 終了コード:
#   0  確かめた
#   1  確かめて、問題が見つかった
#   2  **確かめられなかった** (Alertmanager を取ってこられない、など)
#
# 2 を 1 と分けてあるのは、`server/scripts/run_tests.sh` が
# 「落ちた」と「走らなかった」を別に数えるためです。**走らなかったことが
# 通ったことと同じ行になるのが、このキャンペーンが直してきた形です。**
#
# **構造検査（check_prometheus_rules.py）とは別のことを見ています。**
# あちらは「route が指す receiver が実在するか」「秘密が直書きされて
# いないか」を YAML として見ます。フィールド名が Alertmanager のスキーマに
# 合っているかは、**起動して初めて分かります。** 設定ファイル自身に
# 「本物の Alertmanager に読ませていません」と書いてありました。
#
# 確かめるのは3つ:
#   1. 本物の amtool が設定を受け付けること
#   2. 発火したアラートが receiver まで**届く**こと（runbook_url ごと）
#   3. inhibit_rules が実際に**抑制する**こと
#
# ★**alertmanager.yml は雛形です（2026-12-04、台帳 P1-20）。** 本番の
# entrypoint と同じ deploy/alertmanager/render.sh で写しを描き出し、それを
# 読ませます。描き出すのは 2 通り:
#
#   email-only        Slack なし（検証 EC2 の形）。**Slack が無くても起動し、
#                     warning がメールで届く**こと
#   email-and-slack   Slack を使う配備の形。メールと Slack の両方に届くこと
#
# メールは**このスクリプトが立てる SMTP の受け口**まで本物の Alertmanager が
# 送ります（件名・本文・宛先を開いて見る）。
#
# 秘密はダミーです。メールも Slack も watchdog も Pushover も外へは
# 送りません —— 宛先はこのスクリプトが立てるローカルの受け口に差し替えます。
set -euo pipefail

VERSION=${ALERTMANAGER_VERSION:-0.27.0}
WORK=${WORK:-/tmp/am-check}
# REPO は差し替えられます。**検査そのものを検査するため**です ——
# 壊れた設定を渡したときに終了コード 1 で戻ることは、正しい設定でしか
# 走らせられないと確かめようがありません（scripts/check_alertmanager_test.py）。
REPO=${REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
BIN="$WORK/alertmanager-$VERSION.linux-amd64"

say() { echo "$*" >&2; }

# pkill は使いません。**`pkill -f "alertmanager --config"` は、その文字列を
# 含む呼び出し元のシェル自身に当たります。** 実際に当たって、スクリプトを
# 書いている途中のシェルごと落ちました。PID を持っておいて、それだけ止めます。
AM_PID=""
SINK_PID=""
cleanup() {
  [ -n "$AM_PID" ] && kill "$AM_PID" 2>/dev/null || true
  [ -n "$SINK_PID" ] && kill "$SINK_PID" 2>/dev/null || true
  # **待たずに戻ると、9093 を掴んだまま次の起動が始まります。**
  # このスクリプトは検査自身の検査 (check_alertmanager_test.py) から
  # 続けて何度も呼ばれます。前の Alertmanager が終わりきる前に次が
  # 起動すると、bind に失敗した新しい方が黙って死に、`/-/ready` には
  # **古い方**が答え、その直後に古い方も終わって POST が接続できません。
  # 症状は「抑制していません」—— 設定の問題に見えます。
  [ -n "$AM_PID" ] && wait "$AM_PID" 2>/dev/null || true
  [ -n "$SINK_PID" ] && wait "$SINK_PID" 2>/dev/null || true
}
trap cleanup EXIT

# **確かめられなかったことを、確かめた結果として報告しない。**
# POST が失敗するのは設定のせいではありません。exit 2 は
# 「走らなかった」の側です（このファイル冒頭の約束）。
post_alerts() {
  if ! curl -sS -XPOST http://127.0.0.1:9093/api/v2/alerts \
       -H 'Content-Type: application/json' -d "$1" >/dev/null; then
    say "!! Alertmanager にアラートを渡せませんでした。**設定の問題ではありません**"
    [ -f "$WORK/am.log" ] && cat "$WORK/am.log" >&2 || true
    exit 2
  fi
}

mkdir -p "$WORK"
if [ ! -x "$BIN/alertmanager" ]; then
  say "== Alertmanager $VERSION を取得します"
  # **取ってこられないことは「確かめた」ではありません。** ネットワークが
  # 無い環境では終了コード 2 で戻り、呼び出し側がそれを数えます。
  #
  # `-f` が要ります。**無いと、404 の本文をファイルに書いて成功で戻ります。**
  # そのあと tar が落ちるので気づけはしますが、報告される理由が
  # 「展開できません」になり、原因（取得できていない）から離れます。
  #
  # 再試行と時間の上限について。自前ランナーの実測は約 190KB/s で、この
  # アーカイブは 30.8MB ある。**`--max-time 120` では原理的に足りない**
  # （実測 2026-10-26: 116 秒で 22.6MB まで受け取って timeout）。
  # 一回の取得に十分な時間を与えたうえで、切れたら繰り返す。
  if ! curl -fsSL --max-time 600 --retry 5 --retry-delay 2 --retry-all-errors \
    -o "$WORK/am.tgz" \
    "https://github.com/prometheus/alertmanager/releases/download/v$VERSION/alertmanager-$VERSION.linux-amd64.tar.gz"; then
    say "!! Alertmanager を取得できません（ネットワーク）。確かめられませんでした"
    exit 2
  fi
  # 途中で切れた tar.gz を展開すると、分かりにくい誤りになる。
  if ! gzip -t "$WORK/am.tgz"; then
    say "!! Alertmanager の取得が壊れています（途中で切れた可能性）。確かめられませんでした"
    exit 2
  fi
  if ! tar xzf "$WORK/am.tgz" -C "$WORK"; then
    say "!! 取得したアーカイブを展開できません。確かめられませんでした"
    exit 2
  fi
fi
if [ ! -x "$BIN/alertmanager" ] || [ ! -x "$BIN/amtool" ]; then
  say "!! Alertmanager のバイナリがありません。確かめられませんでした"
  exit 2
fi

# ── 受け口（HTTP と SMTP）。外に出る通信は起きません ──────────────────
#
# HTTP: Slack（webhook の URL を受け口に向ける）と Pushover（受け手ごと替える）。
# SMTP: メール。**本物の Alertmanager が SMTP で話すところまで通します**
#       （設定が読めることと、メールとして出ていくことは別です）。
cat > "$WORK/sink.py" <<'PY'
import http.server, json, socketserver, sys, threading
http_out, mail_out = sys.argv[1], sys.argv[2]

class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        body = json.loads(self.rfile.read(n) or b'{}')
        with open(http_out, 'a') as f:
            f.write(json.dumps({'path': self.path, 'body': body}) + '\n')
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass

class S(socketserver.StreamRequestHandler):
    """SMTP の最小限。STARTTLS も AUTH も広告しない（検査の写しは require_tls: false）。"""
    def handle(self):
        def w(l):
            self.wfile.write((l + '\r\n').encode()); self.wfile.flush()
        w('220 am-check sink')
        rcpt, mfrom = [], ''
        while True:
            line = self.rfile.readline()
            if not line:
                return
            cmd = line.decode('utf-8', 'replace').strip()
            u = cmd.upper()
            if u.startswith('EHLO'):
                w('250-am-check'); w('250 8BITMIME')
            elif u.startswith('MAIL FROM'):
                mfrom = cmd[10:]; rcpt = []; w('250 ok')
            elif u.startswith('RCPT TO'):
                rcpt.append(cmd[8:]); w('250 ok')
            elif u == 'DATA':
                w('354 go')
                buf = []
                while True:
                    l = self.rfile.readline()
                    if not l or l.rstrip(b'\r\n') == b'.':
                        break
                    buf.append(l.decode('utf-8', 'replace'))
                with open(mail_out, 'a') as f:
                    f.write(json.dumps({'from': mfrom, 'rcpt': rcpt,
                                        'msg': ''.join(buf)}) + '\n')
                w('250 queued')
            elif u == 'QUIT':
                w('221 bye'); return
            else:
                w('250 ok')

socketserver.ThreadingTCPServer.allow_reuse_address = True
smtp = socketserver.ThreadingTCPServer(('127.0.0.1', 2525), S)
threading.Thread(target=smtp.serve_forever, daemon=True).start()
http.server.HTTPServer(('127.0.0.1', 9099), H).serve_forever()
PY
python3 "$WORK/sink.py" "$WORK/http.jsonl" "$WORK/mail.jsonl" & SINK_PID=$!

# run_case <名前> <Slack の URL（空なら Slack なし）>
#
# 出荷する render.sh で雛形から写しを描き出し（本番の entrypoint と同じ手順）、
# その写しを本物の Alertmanager に読ませて、通知が届くかを確かめます。
run_case() {
  local name=$1 slack=$2
  local dir="$WORK/case-$name"
  rm -rf "$dir"
  mkdir -p "$dir"
  say ""
  say "######## $name（Slack: ${slack:-なし}）"

  # ダミーの宛先と秘密。**本物は要りません** —— 受け口はすべてローカルです。
  # 呼び出し元の環境の SMTP_* が混ざらないよう、全部ここで渡します。
  if ! env ALERT_EMAIL_TO='soc@example.test' ALERT_EMAIL_FROM='' \
      SMTP_FROM='EDR probe <am-check@example.test>' \
      SMTP_HOST=127.0.0.1 SMTP_PORT=2525 \
      SMTP_USERNAME='' SMTP_USER='' SMTP_PASSWORD='' SMTP_PASS='' \
      ALERT_SLACK_WEBHOOK_URL="$slack" \
      ALERT_WATCHDOG_URL='https://example.invalid/watchdog' \
      ALERT_PUSHOVER_USER_KEY='testpushoveruserkey00000000000' \
      ALERT_PUSHOVER_TOKEN='testpushoverapptoken0000000000' \
      sh "$REPO/deploy/alertmanager/render.sh" \
        "$REPO/deploy/alertmanager/alertmanager.yml" "$dir/secrets" "$dir/rendered.yml" \
      2> "$dir/render.log"; then
    cat "$dir/render.log" >&2
    say "!! render.sh が写しを作れませんでした。**この状態では Alertmanager が起動しません**"
    exit 1
  fi
  cat "$dir/render.log" >&2

  say "== 1. 描き出した設定を本物の amtool に読ませます"
  # **本番が読むのと同じ写しを読ませます。** 下の受け口への差し替えは
  # 別の写しにだけ入れるので、出荷値の書き間違いは素通りしません。
  "$BIN/amtool" check-config "$dir/rendered.yml"

  if [ -z "$slack" ] && grep -Eq "^[^#]*'edr-slack'" "$dir/rendered.yml"; then
    say "!! Slack の URL が空なのに、写しに Slack の受け手が残っています"
    exit 1
  fi

  # 出荷値の group_wait は 30s。そのまま待つとこの検査だけで30秒かかり、
  # **遅い検査は走らせなくなります。** 届くかどうかを試す写しだけ 1s にします。
  # 出荷値が 30s のままであることは、差し替える前にここで確かめます ——
  # 確かめずに書き換えると、**出荷値が変わったことに気づけません。**
  python3 - "$dir/rendered.yml" "$dir/test.yml" <<'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
s = open(src).read()

if 'group_wait: 30s' not in s:
    raise SystemExit(
        "出荷する group_wait が 30s ではなくなっています。"
        "**この検査は 30s を 1s に差し替えて速くしています** —— "
        "値が変わったなら、差し替え先もここも見直してください")

s = s.replace('group_wait: 30s', 'group_wait: 1s', 1)
# 受け口の SMTP は STARTTLS を広告しません。出荷値（true）は上の 1. で
# 読ませ済みなので、試す写しだけ外します。
if 'edr-email' in s:
    if s.count('require_tls: true') != 1:
        raise SystemExit("メールの受け手の require_tls: true が 1 つではありません")
    s = s.replace('require_tls: true', 'require_tls: false', 1)
# オンコールの呼び出し（Pushover）も受け口へ。Pushover は宛先の URL を
# 差し替えられないので、受け手ごと替えます。替えないとダミーの鍵で
# api.pushover.net へ出ていきます。**critical がこの枝を通ることは、
# 下で EDRApiDown が受け口に届くことで確かめます。**
#
# **受け口はメール側と分けます。** 同じ受け口にすると、メールが 1 通も
# 届かない設定でも critical が Pushover の枝から届いてしまい、
# 「通知が1件も届きませんでした」を言えなくなります（#2180 で 1 度落ちた）。
if s.count("receiver: 'edr-pushover'") != 1:
    raise SystemExit("critical を Pushover へ流す枝が 1 つではありません（台帳 P1-20）")
s = s.replace("receiver: 'edr-pushover'", "receiver: 'local-pushover-sink'", 1)
s = s.rstrip() + """

  - name: 'local-pushover-sink'
    webhook_configs:
      - url: 'http://127.0.0.1:9099/pushover'
        send_resolved: true
"""
open(dst, 'w').write(s)
PY
  "$BIN/amtool" check-config "$dir/test.yml" >/dev/null

  rm -f "$WORK/http.jsonl" "$WORK/mail.jsonl"
  rm -rf "$WORK/data"
  "$BIN/alertmanager" --config.file="$dir/test.yml" \
    --storage.path="$WORK/data" --web.listen-address=127.0.0.1:9093 \
    --cluster.listen-address= > "$WORK/am.log" 2>&1 & AM_PID=$!

  for _ in $(seq 1 30); do
    # **自分が起動したものか確かめます。** 前の呼び出しの Alertmanager が
    # まだ 9093 を掴んでいると、ready には答えるが直後に終わります。
    kill -0 "$AM_PID" 2>/dev/null || break
    curl -sf http://127.0.0.1:9093/-/ready >/dev/null 2>&1 && break
    sleep 1
  done
  if ! kill -0 "$AM_PID" 2>/dev/null; then
    say "!! Alertmanager が起動直後に終了しました。**設定の問題ではありません**"
    cat "$WORK/am.log" >&2
    exit 2
  fi
  if ! curl -sf http://127.0.0.1:9093/-/ready >/dev/null 2>&1; then
    say "!! 起動しません"
    cat "$WORK/am.log" >&2
    exit 1
  fi

  say "== 2. 発火したアラートが receiver まで届くか"
  post_alerts '[{"labels":{"alertname":"EDRHashIOCHasNothingToMatch","severity":"warning","team":"detection"},"annotations":{"summary":"delivery probe","runbook_url":"https://example.test/runbook#probe"}}]'
  # 写しの group_wait は 1s。届くまで待ちます。
  #
  # **15 で足ります。** 30 にすると、group_wait の差し替えを外しても
  # ぎりぎり届いてしまい、外したことに気づけません。
  for _ in $(seq 1 15); do
    [ -s "$WORK/mail.jsonl" ] && break
    sleep 1
  done

  say "== 3. inhibit_rules が実際に抑制するか"
  post_alerts '[{"labels":{"alertname":"EDRApiDown","severity":"critical","environment":"prod"},"annotations":{"summary":"src"}},{"labels":{"alertname":"EDRHighAPIErrorRate","severity":"warning","environment":"prod"},"annotations":{"summary":"tgt"}}]'
  sleep 8

  python3 - "$name" "$slack" "$WORK/mail.jsonl" "$WORK/http.jsonl" <<'PY'
import email, email.policy, json, subprocess, sys

# ★ 表示先を utf-8 に張り替える。張り替えないと、**検査の結果を出す所**で
#   cp932 の UnicodeEncodeError になり、測れていた判定が捨てられる
#   （`ssm-run-ps.sh` で実測した形。`scripts/*.py` は
#   `TestScriptsWithPrintReconfigureStdout` が留めているが、**シェルに
#   埋め込んだ python はその走査の外**にある）。
for _s in (sys.stdout, sys.stderr):
    try:
        _s.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

name, slack = sys.argv[1], sys.argv[2]
problems = []

def lines(path):
    try:
        return [json.loads(l) for l in open(path)]
    except FileNotFoundError:
        return []

# メールを開いて、件名と本文（quoted-printable などを解いたもの）を取る。
mails = []
for m in lines(sys.argv[3]):
    msg = email.message_from_string(m['msg'], policy=email.policy.default)
    body = ''
    for part in msg.walk():
        if part.get_content_maintype() == 'text':
            body += part.get_content()
    mails.append((str(msg['Subject'] or ''), body, m['rcpt']))
hooks = lines(sys.argv[4])

got = mails
if not got:
    problems.append("通知が1件も届きませんでした。"
                    "**ルールを書くことと、誰かに届くことは別です**")
else:
    if not any('EDRHashIOCHasNothingToMatch' in s for s, _, _ in mails):
        problems.append("投げたアラート（warning）がメールで届いていません: %s"
                        % [s for s, _, _ in mails])
    if not any('https://example.test/runbook#probe' in b for _, b, _ in mails):
        problems.append("runbook_url が通知に載っていません。"
                        "**障害の最中に開くリンクなので、落ちると意味がありません**")
    if not any('EDRApiDown' in s for s, _, _ in mails):
        problems.append("critical（EDRApiDown）がメールに届いていません。"
                        "**オンコール以外が状況を追えません**")
    if not all(any('soc@example.test' in r for r in rc) for _, _, rc in mails):
        problems.append("メールの宛先が ALERT_EMAIL_TO ではありません: %s"
                        % [rc for _, _, rc in mails])

out = subprocess.run(
    ['curl', '-sS', 'http://127.0.0.1:9093/api/v2/alerts?inhibited=true'],
    capture_output=True, text=True).stdout
states = {a['labels'].get('alertname'): a.get('status', {}).get('state')
          for a in json.loads(out or '[]')}
paged = {a['labels'].get('alertname')
         for h in hooks if h['path'].startswith('/pushover')
         for a in h['body'].get('alerts', [])}
if 'EDRApiDown' not in paged:
    problems.append("critical（EDRApiDown）が Pushover の枝を通っていません: %s。"
                    "**オンコールが呼ばれません**（台帳 P1-20）" % paged)
slacked = [h for h in hooks if h['path'].startswith('/slack')]
if slack:
    if not any('EDRHashIOCHasNothingToMatch' in json.dumps(h['body'], ensure_ascii=False)
               for h in slacked):
        problems.append("Slack を設定した配備で、warning が Slack に届いていません")
elif slacked:
    problems.append("Slack を外したのに、Slack へ送っています")
if states.get('EDRHighAPIErrorRate') != 'suppressed':
    problems.append("inhibit_rules が抑制していません: %s。"
                    "**API が落ちているあいだ、その二次アラートも全部鳴ります**"
                    % states)
if states.get('EDRApiDown') != 'active':
    problems.append("抑制する側まで黙っています: %s" % states)

if problems:
    print("見つかった問題（%s）:" % name)
    for p in problems:
        print("  - " + p)
    raise SystemExit(1)
print("ok（%s）— 設定は読める / 通知は届く（メール %d 通・Slack %d 通）/ inhibit は効く"
      % (name, len(got), len(slacked)))
PY

  kill "$AM_PID" 2>/dev/null || true
  wait "$AM_PID" 2>/dev/null || true
  AM_PID=""
}

# 検証 EC2 の形（Slack なし。2026-12-04 に Slack をやめた）と、Slack を使う配備の形。
run_case email-only ""
run_case email-and-slack "http://127.0.0.1:9099/slack"
