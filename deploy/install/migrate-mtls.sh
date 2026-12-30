#!/usr/bin/env bash
# =============================================================================
# Kizashi — 既存端末を mTLS へ切り替える（Linux / macOS）
# =============================================================================
#
# 手順書: docs/ops/エージェントのmTLS移行手順.md（台帳 P1-13）
#
# 使い方（root で）:
#   ./migrate-mtls.sh --check                  # 準備ができているかだけを見る（何も変えない）
#   ./migrate-mtls.sh --server https://edr.example.com   # 切り替える
#   ./migrate-mtls.sh --ca-cert /path/ca.crt   # CA を配布物から渡して切り替える
#   ./migrate-mtls.sh --ca-fingerprint AB:CD:… # 端末の ca.crt／取得した CA を指紋で確かめる
#   ./migrate-mtls.sh --revert                 # 切り替え前の設定に戻す
#
# 環境変数でも渡せる: SERVER_URL, EDR_CA_CERT_PATH, EDR_CA_FINGERPRINT,
#                     EDR_CONFIG_FILE, SKIP_VERIFY=1
#
# やること:
#   1. 設定ファイルを見つける（/etc/edr/agent.toml、/etc/edr-agent/config.toml）
#   2. **設定の id と同じ CN の証明書（agent.crt）と鍵（agent.key）があるか確かめる。**
#      無ければ切り替えない —— 証明書の無い端末を mTLS にすると、その瞬間から
#      一切繋がらなくなる。先に登録させること（手順書 §2）。鍵が証明書の鍵で
#      あること（公開鍵の一致）も確かめる。設定の隣に無く <設定ディレクトリ>/certs/
#      にあれば、そちらを使う（古い版で登録した端末の置き場所）。
#   3. CA を確かめてから ca.crt を置く（--ca-cert、既存の ca.crt、または https:// の
#      SERVER_URL から取得。http:// からは取らない）。agent.crt がその CA から
#      発行されていなければ、ca.crt も含めて何も変えない。
#      **--ca-cert で渡されない CA は、--ca-fingerprint（SHA-256）と一致しなければ
#      使わない。** 端末にある ca.crt は平文の登録で受け取ったもの、SERVER_URL から
#      取るものは経路上で差し替えられ得るものなので、どちらも運用者が別経路で
#      確かめた指紋と突き合わせる（手順書 §3-3）
#   4. agent.toml.pre-mtls に控えを取り、[server] の ca_cert / client_cert /
#      client_key を書き換える（既存の行は消してから入れる。重複すると TOML として
#      読めなくなり、エージェントが起動しない）
#   5. サービスを再起動する（設定は再起動で初めて効く）
#
# 終了コード: 0 = 成功（--check なら準備済み）/ 2 = 準備ができていない / 1 = その他の失敗
# =============================================================================

set -euo pipefail

MODE=apply
SERVER_URL="${SERVER_URL:-}"
CA_SRC="${EDR_CA_CERT_PATH:-}"
CA_FINGERPRINT="${EDR_CA_FINGERPRINT:-}"
CONFIG_FILE="${EDR_CONFIG_FILE:-}"

while [ $# -gt 0 ]; do
    case "$1" in
        --check)   MODE=check ;;
        --revert)  MODE=revert ;;
        --server)  SERVER_URL="$2"; shift ;;
        --ca-cert) CA_SRC="$2"; shift ;;
        --ca-fingerprint) CA_FINGERPRINT="$2"; shift ;;
        --config)  CONFIG_FILE="$2"; shift ;;
        *) echo "unknown argument: $1" >&2; exit 1 ;;
    esac
    shift
done

say()  { printf '[mtls] %s\n' "$*"; }
fail() { printf '[mtls] ERROR: %s\n' "$*" >&2; exit "${2:-1}"; }

# SHA-256 の指紋を 64 桁の大文字 16 進に揃える（openssl の AB:CD:… 形式でも、
# コロン無しでも、小文字でもよい）。
normalize_fingerprint() {
    printf '%s' "$1" | tr -d ': \t' | tr '[:lower:]' '[:upper:]'
}
if [ -n "$CA_FINGERPRINT" ]; then
    CA_FINGERPRINT="$(normalize_fingerprint "$CA_FINGERPRINT")"
    printf '%s' "$CA_FINGERPRINT" | grep -Eq '^[0-9A-F]{64}$' \
        || fail "--ca-fingerprint must be a SHA-256 fingerprint (64 hex digits, colons allowed)"
fi

if [ -z "$CONFIG_FILE" ]; then
    for c in /etc/edr/agent.toml /etc/edr-agent/config.toml; do
        if [ -f "$c" ]; then CONFIG_FILE="$c"; break; fi
    done
fi
[ -n "$CONFIG_FILE" ] && [ -f "$CONFIG_FILE" ] || fail "agent config not found (use --config)"
DIR="$(dirname "$CONFIG_FILE")"
BACKUP="${CONFIG_FILE}.pre-mtls"
# 証明書は設定の隣にあるのが今の形。**9 月下旬までの版で登録した Linux 端末は
# <設定ディレクトリ>/certs/ に置いている**（実測 2026-10-06: 検証環境の
# /etc/edr/certs/、/etc/edr-agent/certs/ の 2 台。どちらも CN・CA とも正しい）。
# 隣に無く certs/ にあれば、そちらをそのまま使う（写さない — 鍵を 2 か所に
# 置かない）。
CERT_DIR="$DIR"
if [ ! -f "${DIR}/agent.crt" ] && [ -f "${DIR}/certs/agent.crt" ]; then
    CERT_DIR="${DIR}/certs"
fi
CA_FILE="${CERT_DIR}/ca.crt"
CERT_FILE="${CERT_DIR}/agent.crt"
KEY_FILE="${CERT_DIR}/agent.key"

restart_agent() {
    if [ "${EDR_MIGRATE_NO_RESTART:-0}" = "1" ]; then
        say "restart skipped (EDR_MIGRATE_NO_RESTART=1)"
        return 0
    fi
    if command -v systemctl >/dev/null 2>&1; then
        for svc in edr-watchdog edr-agent; do
            if systemctl list-unit-files "${svc}.service" >/dev/null 2>&1 \
                && systemctl cat "${svc}.service" >/dev/null 2>&1; then
                say "restarting ${svc}"
                systemctl restart "$svc"
                return 0
            fi
        done
    fi
    if command -v launchctl >/dev/null 2>&1; then
        # com.kizashi.edr: deploy/install/install.sh（ウォッチドッグ）
        # com.edrplatform.agent: サーバが配る sh（/api/v1/installer/script/darwin）、
        #   deploy/scripts/install-agent.sh、.pkg
        # com.kizashi.edr-agent: サーバが配る sh の、main に入る前の版
        for label in com.kizashi.edr com.edrplatform.agent com.kizashi.edr-agent; do
            if [ -f "/Library/LaunchDaemons/${label}.plist" ]; then
                say "restarting ${label}"
                launchctl kickstart -k "system/${label}"
                return 0
            fi
        done
    fi
    fail "no known agent service found; restart the agent by hand"
}

if [ "$MODE" = revert ]; then
    [ -f "$BACKUP" ] || fail "no backup at ${BACKUP}; nothing to revert"
    cp -p "$BACKUP" "$CONFIG_FILE"
    say "restored ${CONFIG_FILE} from ${BACKUP}"
    restart_agent
    exit 0
fi

# ─── 2. 登録済みか ────────────────────────────────────────────────────────────
command -v openssl >/dev/null 2>&1 || fail "openssl is required to check the certificate"

# grep は一致が無いと 1 を返し、set -euo pipefail の下では何も言わずに終わる。
# `|| true` で受けて、下で理由を出して止める。
id_line="$(grep -m1 -E '^[[:space:]]*id[[:space:]]*=' "$CONFIG_FILE" || true)"
agent_id="$(printf '%s' "$id_line" | cut -d'"' -f2)"
[ -n "$id_line" ] && [ -n "$agent_id" ] \
    || fail "no agent id in ${CONFIG_FILE} (expected a line like: id = \"<uuid>\" under [agent])"

not_ready=""
if [ ! -f "$CERT_FILE" ]; then
    not_ready="no ${CERT_FILE} (the agent has not enrolled)"
elif [ ! -f "$KEY_FILE" ]; then
    not_ready="no ${KEY_FILE}"
else
    cn="$(openssl x509 -noout -subject -nameopt RFC2253 -in "$CERT_FILE" 2>/dev/null \
        | sed -n 's/^subject=.*CN=\([^,]*\).*$/\1/p')"
    if [ "$cn" != "$agent_id" ]; then
        not_ready="${CERT_FILE} is for '${cn}', but the agent id is '${agent_id}'"
    else
        # 鍵が証明書と対でなければ、切り替えた瞬間に TLS ハンドシェイクで落ちる。
        # 公開鍵どうしを比べる（鍵が読めない場合も対でないものとして扱う）。
        cert_pub="$(openssl x509 -noout -pubkey -in "$CERT_FILE" 2>/dev/null || true)"
        key_pub="$(openssl pkey -pubout -in "$KEY_FILE" 2>/dev/null || true)"
        if [ -z "$cert_pub" ] || [ "$cert_pub" != "$key_pub" ]; then
            not_ready="${KEY_FILE} does not match ${CERT_FILE} (remove both and re-enroll)"
        fi
    fi
fi
if [ -n "$not_ready" ]; then
    say "NOT READY: ${not_ready}"
    say "enroll first: put the enrollment token in ${DIR}/enrollment.token and restart the agent"
    exit 2
fi
say "enrolled: ${agent_id}"

# ─── 3. CA ───────────────────────────────────────────────────────────────────
# **確かめるまで ${CA_FILE} を書き換えない。** 候補は一時ファイルに取り、
# 証明書として読めて agent.crt の発行元だと確かめてから置く（移行を止めた
# ときに、今動いている CA を壊さない）。
tmp_ca=""
trap 'rm -f "${tmp_ca:-}" "${CA_FILE}.tmp.$$"' EXIT
if [ -n "$CA_SRC" ]; then
    ca_check="$CA_SRC"
elif [ -f "$CA_FILE" ]; then
    ca_check="$CA_FILE"
elif [ -n "$SERVER_URL" ]; then
    # **平文の HTTP で CA を取らない。** 経路上の誰でも CA を差し替えられ、
    # 以後エージェントは偽のサーバを正規として信頼する。
    case "$(printf '%s' "$SERVER_URL" | tr '[:upper:]' '[:lower:]')" in
        https://*) ;;
        *) fail "refusing to fetch the CA over plain HTTP (${SERVER_URL}); use an https:// --server, or copy the CA here and pass --ca-cert /path/to/ca.crt" ;;
    esac
    ca_url="${SERVER_URL%/}/api/v1/agents/bootstrap/cert/ca"
    tmp_ca="$(mktemp)"
    k=""
    [ "${SKIP_VERIFY:-0}" = "1" ] && k="-k" && say "WARNING: fetching the CA without TLS verification"
    curl -fsSL $k --connect-timeout 30 -o "$tmp_ca" "$ca_url" || fail "could not fetch the CA from ${ca_url}"
    ca_check="$tmp_ca"
else
    say "NOT READY: no ${CA_FILE}; pass --server or --ca-cert"
    exit 2
fi
openssl x509 -noout -in "$ca_check" >/dev/null 2>&1 || fail "not a valid X.509 certificate: ${ca_check}"
# **指紋を確かめる。** --ca-cert で配布物から渡された CA 以外（端末にある ca.crt、
# SERVER_URL から取った CA）は、指紋が無ければ使わない。
ca_fp="$(normalize_fingerprint "$(openssl x509 -noout -fingerprint -sha256 -in "$ca_check" | sed 's/^[^=]*=//')")"
if [ -n "$CA_FINGERPRINT" ]; then
    [ "$ca_fp" = "$CA_FINGERPRINT" ] \
        || { say "NOT READY: the CA fingerprint is ${ca_fp}, not the expected ${CA_FINGERPRINT}"; exit 2; }
elif [ -z "$CA_SRC" ]; then
    say "NOT READY: pass --ca-fingerprint (the SHA-256 of the platform CA, runbook §3-3) to trust ${ca_check}, or --ca-cert with the CA from your distribution; its fingerprint is ${ca_fp}"
    exit 2
fi
# 登録で得た証明書が、この CA から発行されたものか。違えば切り替えても繋がらない。
openssl verify -CAfile "$ca_check" "$CERT_FILE" >/dev/null 2>&1 \
    || { say "NOT READY: ${CERT_FILE} was not issued by this CA"; exit 2; }
say "CA ok: $(openssl x509 -noout -subject -in "$ca_check")"

if [ "$MODE" = check ]; then
    say "READY"
    exit 0
fi

# 確かめた CA を置く。同じディレクトリの一時名に書いてから rename する。
if [ "$ca_check" != "$CA_FILE" ]; then
    cp "$ca_check" "${CA_FILE}.tmp.$$"
    chmod 644 "${CA_FILE}.tmp.$$"
    mv -f "${CA_FILE}.tmp.$$" "$CA_FILE"
fi

# ─── 4. 設定の書き換え ───────────────────────────────────────────────────────
chmod 644 "$CA_FILE"
[ -f "$BACKUP" ] || cp -p "$CONFIG_FILE" "$BACKUP"

tmp_cfg="$(mktemp)"
awk -v ca="$CA_FILE" -v crt="$CERT_FILE" -v key="$KEY_FILE" '
    /^[[:space:]]*(ca_cert|client_cert|client_key)[[:space:]]*=/ { next }
    { print }
    /^[[:space:]]*\[server\][[:space:]]*$/ {
        printf "ca_cert              = \"%s\"\n", ca
        printf "client_cert          = \"%s\"\n", crt
        printf "client_key           = \"%s\"\n", key
    }
' "$CONFIG_FILE" > "$tmp_cfg"
grep -q "^client_key " "$tmp_cfg" || { rm -f "$tmp_cfg"; fail "no [server] table in ${CONFIG_FILE}"; }
# cat > で上書きし、所有者とパーミッション（root:edr 640 など）を保つ。
cat "$tmp_cfg" > "$CONFIG_FILE"
rm -f "$tmp_cfg"
say "updated ${CONFIG_FILE} (backup: ${BACKUP})"

# ─── 5. 再起動 ───────────────────────────────────────────────────────────────
restart_agent
say "done. check the agent log for 'connected to EDR server'"
