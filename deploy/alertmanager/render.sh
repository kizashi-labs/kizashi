#!/bin/sh
# alertmanager.yml（雛形）から、起動に使う設定の写しを描き出す。
#
#   sh render.sh <雛形> <秘密を置くディレクトリ> <書き出す設定>
#
# compose の alertmanager の entrypoint（docker-compose.yml と
# deploy/docker-compose.monitoring.yml の 2 か所）と、CI の
# scripts/check-alertmanager.sh が**同じこのスクリプトを通す**。
# 検査が見る設定と、本番が読む設定を同じ手順で作るためである。
#
# ## なぜ要るか（台帳 P1-20、2026-12-04）
#
# Alertmanager は設定ファイルの中で環境変数を展開しない。秘密は `*_file` で
# ファイルから読めるが、**メールの `to`・`from`・`smarthost` はファイルから
# 読めない**（v0.27 のスキーマに `*_file` が無い）。宛先のメールアドレスを
# リポジトリに書かないために、起動時に雛形の印（`__ALERT_EMAIL_TO__` など）へ
# 値を差し込んだ写しを作り、それを読ませる。
#
# あわせて、どの受け手を載せるかをここで決める:
#
#   メールあり・Slack あり   両方に流す
#   メールあり・Slack なし   Slack の受け手と枝を外す（検証 EC2 はこれ）
#   メールなし・Slack あり   メールの受け手と枝を外し、既定の受け手を Slack にする
#   どちらも無し             **exit 1。** warning 以下がどこにも届かない
#
# 外したことは起動ログで言う（黙って外さない）。
#
# ## 読む環境変数
#
#   ALERT_EMAIL_TO            警報メールの宛先（カンマ区切りで複数可）
#   ALERT_EMAIL_FROM          差出人。空なら SMTP_FROM
#   SMTP_HOST / SMTP_PORT     api と同じ値（SMTP_PORT の既定 587）
#   SMTP_USERNAME / SMTP_PASSWORD   空なら旧名 SMTP_USER / SMTP_PASS
#   ALERT_SLACK_WEBHOOK_URL   任意。空なら Slack を外す
#   ALERT_WATCHDOG_URL        デッドマンスイッチの受け手
#   ALERT_PUSHOVER_USER_KEY / ALERT_PUSHOVER_TOKEN   critical の呼び出し
#
# 秘密（webhook の URL・Pushover の鍵・SMTP のパスワード）は今までどおり
# 秘密のディレクトリへファイルで書き、設定からは `*_file` で読む。
# 写しに差し込むのは宛先・差出人・SMTP のホストと利用者名だけである。
#
# ★**`/-/reload` では雛形を読み直さない。** Alertmanager が読むのは写しなので、
# 雛形を変えたら `docker restart`（entrypoint が描き直す）が要る。`.env` の値を
# 変えたときは restart でも足りず、コンテナの作り直し（`up -d`）が要る。
#
# busybox の sh / sed で動くこと（prom/alertmanager のイメージに bash は無い）。
set -eu

if [ $# -ne 3 ]; then
  echo "使い方: sh render.sh <雛形> <秘密を置くディレクトリ> <書き出す設定>" >&2
  exit 2
fi
SRC=$1
SECRETS=$2
OUT=$3

say() { echo "alertmanager: $*" >&2; }

# 写しの YAML では値を一重引用符で囲む。改行と一重引用符は YAML を壊すので断る。
check_value() {
  case "$2" in
    *"'"*)
      say "$1 に一重引用符（'）が含まれています。設定に差し込めません"
      exit 1 ;;
  esac
  nl='
'
  case "$2" in
    *"$nl"*)
      say "$1 に改行が含まれています。設定に差し込めません"
      exit 1 ;;
  esac
}

# sed の置換側で意味を持つ文字（\ & と区切りの |）を逃がす。
sed_escape() { printf '%s' "$1" | sed -e 's/[\\&|]/\\&/g'; }

mkdir -p "$SECRETS"

EMAIL_TO=${ALERT_EMAIL_TO:-}
EMAIL_FROM=${ALERT_EMAIL_FROM:-${SMTP_FROM:-}}
SMTP_HOST_V=${SMTP_HOST:-}
SMTP_PORT_V=${SMTP_PORT:-587}
SMTP_AUTH_USER=${SMTP_USERNAME:-${SMTP_USER:-}}
SMTP_AUTH_PASS=${SMTP_PASSWORD:-${SMTP_PASS:-}}
SLACK_URL=${ALERT_SLACK_WEBHOOK_URL:-}

email_on=0
if [ -n "$EMAIL_TO" ]; then
  email_on=1
  # 宛先があるのに送り方が無いのは設定の誤り。Alertmanager は smarthost・from の
  # 無いメールの受け手を読み込めないので、ここで理由を言って止める。
  missing=""
  [ -n "$SMTP_HOST_V" ] || missing="$missing SMTP_HOST"
  [ -n "$EMAIL_FROM" ] || missing="$missing SMTP_FROM(ALERT_EMAIL_FROM)"
  if [ -n "$missing" ]; then
    say "ALERT_EMAIL_TO は設定されていますが、${missing} が未設定です。警報メールを送れません"
    exit 1
  fi
fi
slack_on=0
[ -n "$SLACK_URL" ] && slack_on=1

if [ "$email_on" = 0 ] && [ "$slack_on" = 0 ]; then
  say "ALERT_EMAIL_TO も ALERT_SLACK_WEBHOOK_URL も未設定です。" \
      "この状態で起動すると、warning 以下のアラートはどこにも行きません。"
  exit 1
fi

# ── 秘密をファイルへ ───────────────────────────────────────────────
printf '%s' "$SLACK_URL" > "$SECRETS/slack_webhook_url"
# デッドマンスイッチの宛先。**未設定なら armed ではありません。**
# 起動は止めません(無くても他のアラートは届くため)が、黙らせもしません
# —— webhook の送信が失敗し続け、
# alertmanager_notifications_failed_total{integration="webhook"} が
# 増えます。それが「armed ではない」の合図です。
printf '%s' "${ALERT_WATCHDOG_URL:-}" > "$SECRETS/watchdog_url"
if [ -z "${ALERT_WATCHDOG_URL:-}" ]; then
  say "ALERT_WATCHDOG_URL が未設定です。デッドマンスイッチは armed ではありません" \
      "(通知経路が丸ごと死んだことに、誰も気づけません)。"
fi
# オンコールの呼び出し（Pushover。台帳 P1-20）。**未設定なら呼ばれません。**
# 起動は止めません(critical はメール / Slack にも流れるため)が、黙らせもしません
# —— critical のたびに
# alertmanager_notifications_failed_total{integration="pushover"} が
# 増えます。PagerDuty の頃、鍵が空のまま 806 回黙って失敗していました。
printf '%s' "${ALERT_PUSHOVER_USER_KEY:-}" > "$SECRETS/pushover_user_key"
printf '%s' "${ALERT_PUSHOVER_TOKEN:-}" > "$SECRETS/pushover_token"
if [ -z "${ALERT_PUSHOVER_USER_KEY:-}" ] || [ -z "${ALERT_PUSHOVER_TOKEN:-}" ]; then
  say "ALERT_PUSHOVER_USER_KEY / ALERT_PUSHOVER_TOKEN が未設定です。" \
      "severity=critical でオンコールは呼ばれません" \
      "(メール / Slack には届きます。Pushover への送信は毎回失敗します)。"
fi
printf '%s' "$SMTP_AUTH_PASS" > "$SECRETS/smtp_password"

# ── 写しを作る ─────────────────────────────────────────────────────
TMP="$OUT.tmp"
cp "$SRC" "$TMP"

if [ "$slack_on" = 0 ]; then
  sed -i -e '/^ *# --- slack:begin/,/^ *# --- slack:end/d' "$TMP"
  say "ALERT_SLACK_WEBHOOK_URL が未設定なので、Slack の受け手を外して起動します" \
      "(警報はメール$( [ "$email_on" = 1 ] || printf '（未設定）' )と、critical は Pushover へ)。"
fi

if [ "$email_on" = 0 ]; then
  sed -i -e '/^ *# --- email:begin/,/^ *# --- email:end/d' \
         -e "s|^  receiver: 'edr-email'  # 既定の受け手.*|  receiver: 'edr-slack'|" "$TMP"
  say "ALERT_EMAIL_TO が未設定なので、メールの受け手を外して起動します" \
      "(warning 以下は Slack だけへ届きます)。"
  # メールの印は消えているので、差し込みは要らない。
else
  check_value ALERT_EMAIL_TO "$EMAIL_TO"
  check_value 'SMTP_FROM(ALERT_EMAIL_FROM)' "$EMAIL_FROM"
  check_value SMTP_HOST "$SMTP_HOST_V"
  check_value SMTP_PORT "$SMTP_PORT_V"
  check_value 'SMTP_USERNAME(SMTP_USER)' "$SMTP_AUTH_USER"
  sed -i \
    -e "s|__ALERT_EMAIL_TO__|$(sed_escape "$EMAIL_TO")|g" \
    -e "s|__ALERT_EMAIL_FROM__|$(sed_escape "$EMAIL_FROM")|g" \
    -e "s|__SMTP_SMARTHOST__|$(sed_escape "$SMTP_HOST_V:$SMTP_PORT_V")|g" \
    -e "s|__SMTP_AUTH_USERNAME__|$(sed_escape "$SMTP_AUTH_USER")|g" \
    "$TMP"
  if [ -z "$SMTP_AUTH_USER" ]; then
    say "SMTP_USERNAME が未設定です。SMTP の認証をせずに送ります" \
        "(サーバが認証を求めれば、送信は毎回失敗します)。"
  fi
fi

# 秘密の置き場所を、渡されたディレクトリへ（本番は同じ場所なので変わらない）。
sed -i -e "s|/etc/alertmanager/secrets/|$(sed_escape "${SECRETS%/}")/|g" "$TMP"

# ★差し込み残しは止める。Alertmanager は `__ALERT_EMAIL_TO__` という宛先にも
# 黙って送ろうとし、失敗は送るときまで分からない。
if grep -n '^[^#]*__[A-Z_]*__' "$TMP" >&2; then
  say "雛形の印が差し込まれずに残っています（上の行）。render.sh と雛形を見直してください"
  rm -f "$TMP"
  exit 1
fi

mv "$TMP" "$OUT"
chmod 600 "$SECRETS"/* 2>/dev/null || true
