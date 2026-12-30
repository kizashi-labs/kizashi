#!/usr/bin/env bash
# =============================================================================
# Kizashi — Agent Installer (Linux / macOS)
# =============================================================================
#
# One-liner usage:
#   curl -fsSL https://your-server/install.sh \
#     | ENROLLMENT_TOKEN=xxx SERVER_URL=https://your-server bash
#
# Or download and run manually:
#   chmod +x install.sh
#   sudo SERVER_URL=https://edr.example.com ENROLLMENT_TOKEN=xxx ./install.sh
#
# Optional environment variables:
#   LOG_LEVEL          - Agent log level (default: info)
#   INSTALL_TIMEOUT    - Download timeout in seconds (default: 120)
#   SKIP_VERIFY        - Set to "1" to skip TLS verification (not recommended)
#   EDR_INGESTION_TLS  - "1" (default): the server's ingestion runs mTLS
#                        (TLS_ENABLED=true). The installer fetches the platform
#                        CA from SERVER_URL into ${CONFIG_DIR}/ca.crt (it must
#                        match EDR_CA_FINGERPRINT) or copies EDR_CA_CERT_PATH,
#                        and sets ca_cert, so the agent enrolls over TLS and then
#                        connects with its client certificate.
#                        "0": plaintext gRPC, ONLY for a server that still runs
#                        ingestion in plaintext (INGESTION_TLS_ENABLED=false or
#                        unset in an existing deployment). Anyone who reaches
#                        9091 can then pose as this agent. There is no fallback
#                        either way: pick the one the server runs (debt P1-13).
#   EDR_CA_CERT_PATH   - Use this CA file instead of downloading it (air-gapped
#                        installs). Implies EDR_INGESTION_TLS=1.
#   EDR_CA_FINGERPRINT - SHA-256 fingerprint of the platform CA (AB:CD:… or plain
#                        hex), taken from the server out of band. Required with
#                        EDR_INGESTION_TLS=1 when the CA is downloaded (no
#                        EDR_CA_CERT_PATH); checked against EDR_CA_CERT_PATH when set.
#   EDR_GRPC_ADDRESS   - host:port the agent streams events to (ingestion gRPC),
#                        written as server.grpc_address. Leave unset when the
#                        ingestion is reached at SERVER_URL's host on 9091 (the
#                        default). Set it only when the REST API and the
#                        ingestion answer on different names. With mTLS, the
#                        ingestion certificate must cover this host. Live
#                        response callbacks are still checked against SERVER_URL.
#
#   EDR_VENDOR_KEY_FINGERPRINT
#       ベンダ公開鍵の SHA-256 フィンガープリント。**配布サーバ以外の経路**
#       （契約書・別ドメイン・リポジトリ）で受け取った値を渡すと、このスクリプトは
#       署名済みリリースマニフェストを検証してから入れます。
#
#       **なぜ帯域外でないと意味が無いのか**: このスクリプトも、埋め込まれた公開鍵も、
#       バイナリも、チェックサムも、全部同じサーバから降ってきます。配布サーバを
#       取られた攻撃者は全部まとめて差し替えられるので、**サーバから来た値どうしを
#       突き合わせても何も証明できません。** 別経路で受け取った 1 つの値だけが
#       信頼の起点になります（台帳 P1-9 残2）。
#
#       未指定でも入りますが、その場合の初回インストールは**認証されていません**。
#       手順は docs/ops/初回インストールの帯域外検証.md。
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

# ─── ANSI Colors ─────────────────────────────────────────────────────────────
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[1;33m'
    BLUE='\033[0;34m'
    BOLD='\033[1m'
    NC='\033[0m'
else
    RED='' GREEN='' YELLOW='' BLUE='' BOLD='' NC=''
fi

info()    { printf "${GREEN}[INFO]${NC}  %s\n" "$*"; }
warn()    { printf "${YELLOW}[WARN]${NC}  %s\n" "$*" >&2; }
error()   { printf "${RED}[ERROR]${NC} %s\n" "$*" >&2; exit 1; }
section() { printf "\n${BOLD}${BLUE}==> %s${NC}\n" "$*"; }
step()    { printf "    ${GREEN}→${NC} %s\n" "$*"; }

# ─── Constants ───────────────────────────────────────────────────────────────
AGENT_VERSION="${AGENT_VERSION:-latest}"
INSTALL_BIN_DIR="/usr/local/bin"
CONFIG_DIR="/etc/edr"
LOG_DIR="/var/log/edr"
DATA_DIR="/var/lib/edr"
RUN_DIR="/var/run"
QUARANTINE_DIR="${DATA_DIR}/quarantine"

AGENT_BIN="${INSTALL_BIN_DIR}/edr-agent"
WATCHDOG_BIN="${INSTALL_BIN_DIR}/edr-watchdog"
CONFIG_FILE="${CONFIG_DIR}/agent.toml"
CA_CERT_FILE="${CONFIG_DIR}/ca.crt"

AGENT_USER="edr"
AGENT_GROUP="edr"

SYSTEMD_UNIT_DIR="/etc/systemd/system"
WATCHDOG_SERVICE="edr-watchdog"

LAUNCHD_PLIST_DIR="/Library/LaunchDaemons"
LAUNCHD_LABEL="com.kizashi.edr"
LAUNCHD_PLIST="${LAUNCHD_PLIST_DIR}/${LAUNCHD_LABEL}.plist"

DOWNLOAD_TIMEOUT="${INSTALL_TIMEOUT:-120}"
CURL_OPTS=(-fsSL --connect-timeout 30 --max-time "$DOWNLOAD_TIMEOUT")
WGET_OPTS=(--quiet --timeout=30 --tries=3)

# ─── Cleanup on failure ───────────────────────────────────────────────────────
TMP_DIR=""
cleanup() {
    local exit_code=$?
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
    if [ $exit_code -ne 0 ]; then
        warn "Installation failed. Cleaning up temporary files."
        # **このスクリプトがサービスを入れ始める前に落ちたなら、サービスに触らない。**
        # 以前は前提の検査（SERVER_URL・指紋など）で落ちても、既に入っている端末の
        # edr-watchdog.service / plist を止めて消していた —— 平文の端末で以前と同じ
        # コマンドを流し直すと、mTLS の既定（P1-13）で指紋を求めて止まり、その端末の
        # 保護まで外れた（Codex の指摘、#2242）。
        if [ "${SERVICE_STEP_STARTED:-0}" != "1" ]; then
            return
        fi
        # Remove partially installed service unit if install did not complete
        if [ -f "${SYSTEMD_UNIT_DIR}/${WATCHDOG_SERVICE}.service" ]; then
            systemctl stop "$WATCHDOG_SERVICE" 2>/dev/null || true
            systemctl disable "$WATCHDOG_SERVICE" 2>/dev/null || true
            rm -f "${SYSTEMD_UNIT_DIR}/${WATCHDOG_SERVICE}.service"
            systemctl daemon-reload 2>/dev/null || true
        fi
        if [ -f "$LAUNCHD_PLIST" ]; then
            launchctl unload "$LAUNCHD_PLIST" 2>/dev/null || true
            rm -f "$LAUNCHD_PLIST"
        fi
    fi
}
SERVICE_STEP_STARTED=0
trap cleanup EXIT

# ─── Prerequisite checks ─────────────────────────────────────────────────────
check_root() {
    if [ "$(id -u)" -ne 0 ]; then
        error "This installer must be run as root. Try: sudo $0"
    fi
}

check_env() {
    if [ -z "${SERVER_URL:-}" ]; then
        error "SERVER_URL is required. Example: SERVER_URL=https://edr.example.com"
    fi
    if [ -z "${ENROLLMENT_TOKEN:-}" ]; then
        error "ENROLLMENT_TOKEN is required. Obtain it from the EDR dashboard."
    fi
    # Strip trailing slash from URL
    SERVER_URL="${SERVER_URL%/}"

    # gRPC の送り先（server.grpc_address）。書くのは指定したときだけで、未指定なら
    # 従来どおり SERVER_URL のホストの 9091 へ繋ぐ。scheme 付きは断る —— エージェントも
    # 起動時に断るので、ここで止めないと入れた端末が起動しない。
    if [ -n "${EDR_GRPC_ADDRESS:-}" ]; then
        if ! printf '%s' "$EDR_GRPC_ADDRESS" | grep -Eq '^([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\]):[0-9]{1,5}$'; then
            error "EDR_GRPC_ADDRESS must be host:port without a scheme (e.g. ingest.example.com:9091), got: ${EDR_GRPC_ADDRESS}"
        fi
    fi

    # **既定は mTLS（台帳 P1-13）。平文は EDR_INGESTION_TLS=0 と書いたときだけ。**
    # 以前は未指定が平文で、新しい端末は黙って無認証の gRPC で繋いでいた。
    # 平文の取り込み口のままの既存サーバに入れるときは 0 を明示する（どちらも
    # フォールバックは無いので、サーバに合わせる）。
    case "${EDR_INGESTION_TLS:-1}" in
        1) EDR_INGESTION_TLS=1 ;;
        0)
            if [ -n "${EDR_CA_CERT_PATH:-}" ]; then
                error "EDR_INGESTION_TLS=0 (plaintext) contradicts EDR_CA_CERT_PATH (mTLS). Drop one of them."
            fi
            EDR_INGESTION_TLS=0
            warn "EDR_INGESTION_TLS=0: plaintext gRPC to ingestion. Anyone who reaches port 9091 can pose as this agent. Use it only while the server's ingestion still runs plaintext; move with docs/ops/エージェントのmTLS移行手順.md."
            ;;
        *) error "EDR_INGESTION_TLS must be 1 (mTLS, the default) or 0 (plaintext)." ;;
    esac

    # **平文の HTTP で CA を取りに行かない。** mTLS 構成で CA ファイルを渡されて
    # いなければ install_platform_ca が SERVER_URL から CA を取るが、http:// だと
    # 経路上の誰でも CA を差し替えられ、以後エージェントは偽のサーバを正規として
    # 信頼する。何も入れる前にここで止め、CA ファイルを明示的に渡させる。
    if [ "${EDR_INGESTION_TLS:-1}" = "1" ] && [ -z "${EDR_CA_CERT_PATH:-}" ]; then
        case "$(printf '%s' "$SERVER_URL" | tr '[:upper:]' '[:lower:]')" in
            https://*) ;;
            *) error "Refusing to fetch the platform CA over plain HTTP (${SERVER_URL}): anyone on the path could substitute it. Use an https:// SERVER_URL, or copy the CA to this host and pass EDR_CA_CERT_PATH=/path/to/ca.crt. (The installer enrolls over mTLS by default; only if the server's ingestion still runs plaintext, pass EDR_INGESTION_TLS=0.)" ;;
        esac
    fi

    # **SERVER_URL から取る CA は、指紋が一致しない限り使わない。** 取得は HTTPS でも、
    # その信頼は OS の証明書ストア（SKIP_VERIFY=1 なら何も無し）に依るだけで、この CA が
    # プラットフォームのものだとは確かめていない。運用者が別経路で確かめた SHA-256 と
    # 突き合わせる（手順書 §3-3）。EDR_CA_CERT_PATH の CA は、指紋があれば照合する。
    # 何も入れる前に、指紋の有無・書式と openssl の有無をここで確かめる。
    if [ -n "${EDR_CA_FINGERPRINT:-}" ]; then
        EDR_CA_FINGERPRINT="$(normalize_fingerprint "$EDR_CA_FINGERPRINT")"
        printf '%s' "$EDR_CA_FINGERPRINT" | grep -Eq '^[0-9A-F]{64}$' \
            || error "EDR_CA_FINGERPRINT must be a SHA-256 fingerprint (64 hex digits, colons allowed)."
        command -v openssl &>/dev/null \
            || error "openssl is required to check EDR_CA_FINGERPRINT."
    elif [ "${EDR_INGESTION_TLS:-1}" = "1" ] && [ -z "${EDR_CA_CERT_PATH:-}" ]; then
        error "The installer enrolls over mTLS by default (EDR_INGESTION_TLS=1). Without EDR_CA_CERT_PATH it downloads the platform CA from ${SERVER_URL}, which needs EDR_CA_FINGERPRINT: the SHA-256 of the CA, checked out of band. Get it on the server with: openssl x509 -noout -fingerprint -sha256 -in <certs_data>/ca.crt  -- Only if the server's ingestion still runs plaintext, pass EDR_INGESTION_TLS=0 instead."
    fi
}

# SHA-256 の指紋を 64 桁の大文字 16 進に揃える（openssl の AB:CD:… 形式でも、
# コロン無しでも、小文字でもよい）。
normalize_fingerprint() {
    printf '%s' "$1" | tr -d ': \t' | tr '[:lower:]' '[:upper:]'
}

check_dependencies() {
    local missing=()

    if ! command -v curl &>/dev/null && ! command -v wget &>/dev/null; then
        missing+=("curl or wget")
    fi

    if ! command -v sha256sum &>/dev/null && ! command -v shasum &>/dev/null; then
        missing+=("sha256sum or shasum")
    fi

    if [ ${#missing[@]} -gt 0 ]; then
        error "Missing required tools: ${missing[*]}"
    fi
}

# ─── OS / Architecture detection ─────────────────────────────────────────────
detect_platform() {
    local uname_s uname_m

    uname_s="$(uname -s)"
    uname_m="$(uname -m)"

    case "$uname_s" in
        Linux)
            OS="linux"
            if   [ -f /etc/debian_version ];  then DISTRO="debian"
            elif [ -f /etc/redhat-release ];   then DISTRO="rhel"
            elif [ -f /etc/alpine-release ];   then DISTRO="alpine"
            elif [ -f /etc/arch-release ];     then DISTRO="arch"
            else                                    DISTRO="linux"
            fi
            ;;
        Darwin)
            OS="darwin"
            DISTRO="macos"
            ;;
        *)
            error "Unsupported operating system: $uname_s. Supported: Linux, macOS."
            ;;
    esac

    case "$uname_m" in
        x86_64|amd64)   ARCH="amd64" ;;
        aarch64|arm64)  ARCH="arm64" ;;
        *)
            error "Unsupported architecture: $uname_m. Supported: x86_64, arm64."
            ;;
    esac

    info "Platform detected: ${OS}/${ARCH} (${DISTRO})"

    detect_variant
}

# ─── Build variant selection ─────────────────────────────────────────────────
# Beyond the default (telemetry-only) build, two enforcing variants exist:
#
#   edr-agent-linux-amd64-ebpf    eBPF/LSM exec prevention, tamper protection,
#                                 credential-access auditing
#   edr-agent-darwin-<arch>-esf   Apple Endpoint Security Framework collector
#                                 (+ AUTH_EXEC prevention with the entitlement)
#
# Linux is auto-detected: the enforcing build needs a kernel with BPF LSM active
# (CONFIG_BPF_LSM and `bpf` in the boot-time lsm= list), and on such hosts it is
# a strict superset. Until now the enforcing binary was published but nothing
# ever chose it, which is why prevention shipped in name only.
#
# macOS is NOT auto-detected. The ESF build is only functional when signed with
# Apple's approved com.apple.developer.endpoint-security.client entitlement, and
# an unsigned one fails at es_new_client with ERR_NOT_ENTITLED — the installer
# cannot tell from the outside whether the published binary was signed. Picking
# it automatically would trade a working polling agent for a silently dead ESF
# one, so it requires EDR_AGENT_VARIANT=esf.
#
# Override with EDR_AGENT_VARIANT=ebpf|esf (force) or EDR_AGENT_VARIANT=none.
detect_variant() {
    VARIANT=""

    case "${EDR_AGENT_VARIANT:-auto}" in
        none|default) info "Build variant: default (forced via EDR_AGENT_VARIANT)"; return ;;
        ebpf)         VARIANT="ebpf"; warn "Build variant: ebpf (forced via EDR_AGENT_VARIANT; kernel support not checked)"; return ;;
        esf)          VARIANT="esf";  warn "Build variant: esf (forced via EDR_AGENT_VARIANT; requires an entitlement-signed binary)"; return ;;
        auto)         ;;
        *)            warn "Unknown EDR_AGENT_VARIANT='${EDR_AGENT_VARIANT}'; falling back to auto-detection" ;;
    esac

    if [ "$OS" = "darwin" ]; then
        info "Build variant: default (macOS ESF build must be requested with EDR_AGENT_VARIANT=esf)"
        return
    fi

    if [ "$OS" != "linux" ] || [ "$ARCH" != "amd64" ]; then
        info "Build variant: default (the enforcing Linux build is published for linux/amd64 only)"
        return
    fi

    # securityfs exposes the active LSM list. Absent => securityfs not mounted or
    # a kernel too old to report it; either way we cannot confirm BPF LSM.
    local lsm_list="/sys/kernel/security/lsm"
    if [ ! -r "$lsm_list" ]; then
        info "Build variant: default (cannot read ${lsm_list}; BPF LSM unconfirmed)"
        return
    fi

    if grep -qw bpf "$lsm_list" 2>/dev/null; then
        VARIANT="ebpf"
        info "Build variant: ebpf — BPF LSM active, installing the enforcing build"
    else
        info "Build variant: default (BPF LSM not in $(cat "$lsm_list" 2>/dev/null))"
        info "  To enable pre-execution prevention, add 'bpf' to the kernel lsm= boot"
        info "  parameter (e.g. lsm=lockdown,capability,landlock,yama,apparmor,bpf) and re-run."
    fi
}

# ─── Download helper ─────────────────────────────────────────────────────────
http_get() {
    local url="$1"
    local dest="$2"

    if command -v curl &>/dev/null; then
        local opts=("${CURL_OPTS[@]}")
        if [ "${SKIP_VERIFY:-0}" = "1" ]; then
            opts+=(-k)
            warn "TLS verification disabled (SKIP_VERIFY=1)"
        fi
        curl "${opts[@]}" -o "$dest" "$url"
    else
        local opts=("${WGET_OPTS[@]}")
        if [ "${SKIP_VERIFY:-0}" = "1" ]; then
            opts+=(--no-check-certificate)
        fi
        wget "${opts[@]}" -O "$dest" "$url"
    fi
}

# confirm_variant_available downgrades VARIANT to the default build when the
# server has no binary for it, so auto-detection can never turn a working
# install into a failed one. A server that has not yet published the enforcing
# build (agent-ebpf.yml has to have run at least once) is a perfectly normal
# state, and on a BPF-LSM host auto-detection would otherwise pick a variant the
# server 404s on and abort the install.
#
# The warning is deliberately loud: silently installing the non-enforcing build
# on a host that *can* enforce is the failure mode worth being noisy about.
confirm_variant_available() {
    [ -n "${VARIANT:-}" ] || return 0

    local probe="${SERVER_URL}/api/v1/agents/download/checksum?platform=${OS}&arch=${ARCH}&binary=agent&variant=${VARIANT}"
    if http_get "$probe" /dev/null 2>/dev/null; then
        return 0
    fi

    warn "The server has no '${VARIANT}' agent build published for ${OS}/${ARCH}."
    warn "Installing the default (telemetry-only) build — pre-execution prevention will NOT be active."
    case "$VARIANT" in
        ebpf) warn "Publish it by running the 'Agent eBPF Build' workflow, then re-run this installer." ;;
        esf)  warn "Publish it by running the 'Agent macOS ESF Build' workflow with Apple signing secrets configured." ;;
    esac
    VARIANT=""
}

# ─── 初回インストールの真正性（台帳 P1-9 残2）─────────────────────────────
#
# 自動更新（2回目以降）はベンダ鍵で署名された release.json を端末が検証するので、
# 配布サーバを取られても偽のバイナリは入りません。**初回インストールはそこが
# 空いています** —— このスクリプト自身が同じサーバから降ってくるからです。
#
# 自前署名では原理的に閉じられません。本当の解は OS のコード署名（Authenticode /
# Apple Developer ID）で、OS が持つルート証明書を信頼の起点にすることです。それは
# 証明書の調達が要るので、ここで用意するのは**その手前の、運用で閉じる手段**です:
#
#   運用者が EDR_VENDOR_KEY_FINGERPRINT を**配布サーバ以外の経路**で受け取って渡す
#
# 値が一致すれば、このスクリプトに埋め込まれた公開鍵が本物だと確定し、そこから
# release.json の署名 → バイナリの SHA-256 と連鎖して真正性が繋がります。
# 渡されなければ、その連鎖は始まりません（＝今までどおり認証されていない）。
#
# **未指定でも止めません。** ここで止めると、値の配り方が決まっていない既存の
# 現場で誰も入れられなくなります。代わりに、認証されていないことを黙らせません。
VENDOR_PUBLIC_KEY_PEM='-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEpZbcYaJEzqeApKFM9qlMvzqGSwhQ
DIyAWBUvjwIXLQnK3bUmCPDvPGxJ0vuHf8/DeXI1kCge7Xhh2uIE4PHK4g==
-----END PUBLIC KEY-----'

MANIFEST_FILE=""        # 検証を通った release.json の置き場（空なら未検証）

# vendor_key_fingerprint prints the SHA-256 of the embedded key's DER (SPKI).
vendor_key_fingerprint() {
    printf '%s\n' "$VENDOR_PUBLIC_KEY_PEM" \
        | openssl pkey -pubin -outform DER 2>/dev/null \
        | openssl dgst -sha256 2>/dev/null \
        | awk '{print $NF}'
}

verify_release_manifest() {
    section "Verifying release authenticity"

    local want="${EDR_VENDOR_KEY_FINGERPRINT:-}"
    if [ -z "$want" ]; then
        warn "EDR_VENDOR_KEY_FINGERPRINT が指定されていません。"
        warn "この初回インストールは**認証されていません** —— バイナリもチェックサムも"
        warn "このスクリプト自身も、同じサーバから降ってきたものです。配布サーバが"
        warn "侵害されていた場合、それを検出する手段はありません。"
        warn "帯域外での検証手順: docs/ops/初回インストールの帯域外検証.md"
        return 0
    fi

    if ! command -v openssl &>/dev/null; then
        error "EDR_VENDOR_KEY_FINGERPRINT が指定されていますが openssl がありません。
検証できない以上、続けると「検証したつもり」になるので中止します。
openssl を入れるか、指定を外して（認証されないことを承知で）再実行してください。"
    fi

    # 1) 埋め込まれた鍵が、帯域外で受け取った値と同じものか。
    #    **ここだけがサーバの外から来た情報**で、信頼の起点になる。
    # `|| true` が要る。`set -euo pipefail` の下では、openssl が失敗した時点で
    # **この代入そのものがスクリプトを落とす** —— 下の「算出できません」という
    # 診断に辿り着かない。算出できなかったことは空文字で受けて、下で説明する。
    local got
    got="$(vendor_key_fingerprint || true)"
    # 比較は大小文字とコロンを無視する（人が貼る値なので表記が揺れる）。
    local want_n got_n
    want_n="$(printf '%s' "$want" | tr -d ': \t' | tr 'A-F' 'a-f')"
    got_n="$(printf '%s' "$got" | tr -d ': \t' | tr 'A-F' 'a-f')"
    if [ -z "$got_n" ] || [ "$want_n" != "$got_n" ]; then
        error "ベンダ公開鍵のフィンガープリントが一致しません。
  期待 (帯域外): ${want_n}
  このスクリプト: ${got_n:-（算出できません）}
**このスクリプトは我々が配ったものではない可能性があります。** 中止します。"
    fi
    step "Vendor key fingerprint matches the out-of-band value"

    # 2) その鍵で release.json の署名を検証する。
    local man="${TMP_DIR}/release.json" sig_b64="${TMP_DIR}/release.json.sig"
    if ! http_get "${SERVER_URL}/api/v1/agents/release-manifest" "$man"; then
        error "リリースマニフェストを取得できません。署名された一覧が無い配布元からは入れません。"
    fi
    if ! http_get "${SERVER_URL}/api/v1/agents/release-manifest.sig" "$sig_b64"; then
        error "リリースマニフェストの署名を取得できません。"
    fi

    local key="${TMP_DIR}/vendor.pem" sig_der="${TMP_DIR}/release.json.sig.der"
    printf '%s\n' "$VENDOR_PUBLIC_KEY_PEM" > "$key"
    # 署名は ASN.1 DER を base64 にしたもの（server/internal/license の SignDetached）。
    tr -d '\r\n \t' < "$sig_b64" | openssl base64 -d -A > "$sig_der" 2>/dev/null \
        || error "署名を base64 として読めません。"

    if ! openssl dgst -sha256 -verify "$key" -signature "$sig_der" "$man" >/dev/null 2>&1; then
        error "リリースマニフェストの署名を検証できません。
配布物が差し替えられているか、サーバが別の鍵で署名しています。中止します。"
    fi
    step "Release manifest signature verified"

    MANIFEST_FILE="$man"
}

# manifest_sha256 prints the digest the signed manifest commits to for a filename.
#
# jq に頼らない。エージェントを入れる前の端末に jq がある保証は無い。マニフェストは
# MarshalIndent 出力なので、1 つの配布物につき filename → … → sha256 の順に並ぶ。
manifest_sha256() {
    local filename="$1"
    [ -n "$MANIFEST_FILE" ] || return 1
    awk -v want="$filename" '
        /"filename"/ {
            fn = $0
            sub(/.*"filename"[[:space:]]*:[[:space:]]*"/, "", fn)
            sub(/".*/, "", fn)
        }
        /"sha256"/ {
            if (fn == want) {
                s = $0
                sub(/.*"sha256"[[:space:]]*:[[:space:]]*"/, "", s)
                sub(/".*/, "", s)
                print s
                exit
            }
        }
    ' "$MANIFEST_FILE"
}

# verify_sha256 FILE FILENAME CHECKSUM_URL —— FILE の SHA-256 を期待値と照合し、
# 合わなければ止める（error は exit 1）。FILENAME は署名済みマニフェスト上の名前。
#
# ★ **管理画面が配るインストーラ（server/internal/api/handlers/installer_verify.go）は、
#   この関数と vendor_key_fingerprint・verify_release_manifest・manifest_sha256 を
#   一字一句そのまま写して使う。** 照合の水準を 2 つの経路で揃えるため（見直し B18）。
#   ここを変えたら写しも変える。installer_verify_parity_test.go が食い違いを落とす。
verify_sha256() {
    local file="$1" filename="$2" checksum_url="$3"
    local tmp_sha="${TMP_DIR}/${filename}.sha256"
    local expected actual

    # **期待値の出どころが 2 通りある。** 署名済みマニフェストが検証できていれば
    # そちらを使う —— そこはベンダ鍵に繋がっているので、サーバを信じなくてよい。
    # 検証していない場合だけ、サーバのチェックサム API に落ちる（＝転送中に壊れて
    # いないことしか言えない、従来どおりの弱い検証）。
    if [ -n "$MANIFEST_FILE" ]; then
        step "Verifying SHA-256 against the signed release manifest"
        expected="$(manifest_sha256 "$filename")"
        if [ -z "$expected" ]; then
            error "署名済みマニフェストに ${filename} がありません。
この配布元は、この構成向けの配布物を署名していません。中止します。"
        fi
    else
        step "Downloading checksum"
        if ! http_get "$checksum_url" "$tmp_sha"; then
            error "Failed to download checksum for ${filename}."
        fi

        step "Verifying SHA-256 checksum (unauthenticated: server-provided)"
        # The checksum endpoint returns JSON: {"...","checksum":"<hex>"}. Extract the
        # 64-char hex without jq; fall back to the first token for plain-text formats.
        expected="$(sed -n 's/.*"checksum"[[:space:]]*:[[:space:]]*"\([0-9a-fA-F]\{64\}\)".*/\1/p' "$tmp_sha" | head -n1)"
        [ -n "$expected" ] || expected="$(awk '{print $1}' "$tmp_sha")"
    fi

    if command -v sha256sum &>/dev/null; then
        actual="$(sha256sum "$file" | awk '{print $1}')"
    else
        actual="$(shasum -a 256 "$file" | awk '{print $1}')"
    fi

    if [ -z "$expected" ]; then
        error "Checksum file is empty for ${filename}."
    fi

    if [ "$expected" != "$actual" ]; then
        error "Checksum mismatch for ${filename}!
  Expected: ${expected}
  Got:      ${actual}
The download may be corrupted or tampered with."
    fi

    step "Checksum verified: ${actual:0:16}..."
}

# ─── Download binaries ───────────────────────────────────────────────────────
download_binary() {
    local name="$1"       # e.g. edr-agent or edr-watchdog
    local dest="$2"       # destination path for verified binary

    # binary key for the download API: edr-agent -> agent, edr-watchdog -> watchdog
    local binary="${name#edr-}"

    # Only the agent has variant builds; the watchdog carries no prevention code
    # and one binary serves both. Requesting it with a variant is harmless (the
    # server maps it back to the plain watchdog) but asking plainly is clearer.
    local variant_q="" variant_sfx=""
    if [ -n "${VARIANT:-}" ] && [ "$binary" = "agent" ]; then
        variant_q="&variant=${VARIANT}"
        variant_sfx="-${VARIANT}"
    fi

    local filename="${name}-${OS}-${ARCH}${variant_sfx}"
    # The server exposes binaries via the agent download API, not a static
    # /downloads/ path (that route does not exist on the Go server).
    local url="${SERVER_URL}/api/v1/agents/download?platform=${OS}&arch=${ARCH}&binary=${binary}${variant_q}"
    local checksum_url="${SERVER_URL}/api/v1/agents/download/checksum?platform=${OS}&arch=${ARCH}&binary=${binary}${variant_q}"

    local tmp_bin="${TMP_DIR}/${filename}"

    step "Downloading ${filename} from ${url}"
    if ! http_get "$url" "$tmp_bin"; then
        error "Failed to download ${filename}. Check that SERVER_URL is reachable."
    fi

    verify_sha256 "$tmp_bin" "$filename" "$checksum_url"
    cp "$tmp_bin" "$dest"
    chmod 755 "$dest"
}

# ─── User / group management ─────────────────────────────────────────────────
create_edr_user_linux() {
    if getent group "$AGENT_GROUP" &>/dev/null; then
        step "Group '${AGENT_GROUP}' already exists"
    else
        groupadd --system "$AGENT_GROUP"
        step "Created system group: ${AGENT_GROUP}"
    fi

    if id "$AGENT_USER" &>/dev/null; then
        step "User '${AGENT_USER}' already exists"
    else
        useradd \
            --system \
            --gid "$AGENT_GROUP" \
            --no-create-home \
            --shell /sbin/nologin \
            --comment "EDR Agent service account" \
            "$AGENT_USER"
        step "Created system user: ${AGENT_USER}"
    fi
}

# macOS: the watchdog runs as root / daemon; no separate user needed.
# The binaries are installed as root:wheel with 755.

# ─── Directory structure ──────────────────────────────────────────────────────
create_directories() {
    local dirs=("$CONFIG_DIR" "$LOG_DIR" "$DATA_DIR" "$QUARANTINE_DIR")

    for dir in "${dirs[@]}"; do
        mkdir -p "$dir"
        step "Created directory: ${dir}"
    done

    if [ "$OS" = "linux" ]; then
        chown root:"$AGENT_GROUP" "$CONFIG_DIR"
        chmod 750 "$CONFIG_DIR"
        chown "$AGENT_USER":"$AGENT_GROUP" "$LOG_DIR" "$DATA_DIR" "$QUARANTINE_DIR"
        chmod 750 "$LOG_DIR" "$DATA_DIR"
        chmod 700 "$QUARANTINE_DIR"
    else
        # macOS: root:wheel ownership, restrictive permissions
        chown root:wheel "$CONFIG_DIR"
        chmod 755 "$CONFIG_DIR"
        chmod 755 "$LOG_DIR" "$DATA_DIR"
        chmod 700 "$QUARANTINE_DIR"
    fi
}

# ─── Platform CA (mTLS ingestion only) ───────────────────────────────────────
# ingestion が TLS_ENABLED=true のとき、エージェントは ca.crt でサーバを検証して
# から Enroll し、得た証明書で接続する（台帳 P1-13）。ca.crt が無いと平文で
# 掛けに行き、TLS のリスナには 1 本も繋がらない。
#
# 取得元は SERVER_URL（HTTPS）で、そこへの信頼は OS の証明書ストアに依る。
# SKIP_VERIFY=1 と併用すると、この CA ごとすり替えられ得る。
# 成功したら CA_CERT_WRITTEN に置き場所を入れる（write_config_file が読む）。
CA_CERT_WRITTEN=""
install_platform_ca() {
    if [ -n "${EDR_CA_CERT_PATH:-}" ]; then
        EDR_INGESTION_TLS=1
    fi
    [ "${EDR_INGESTION_TLS:-1}" = "1" ] || return 0

    if [ -n "${EDR_CA_CERT_PATH:-}" ]; then
        step "Using CA certificate: ${EDR_CA_CERT_PATH}"
        cp "$EDR_CA_CERT_PATH" "$CA_CERT_FILE"
    else
        if [ "${SKIP_VERIFY:-0}" = "1" ]; then
            warn "Fetching the platform CA with TLS verification disabled: a man-in-the-middle could substitute it. Prefer EDR_CA_CERT_PATH."
        fi
        local ca_url="${SERVER_URL}/api/v1/agents/bootstrap/cert/ca"
        step "Fetching platform CA: ${ca_url}"
        http_get "$ca_url" "$CA_CERT_FILE" || error "Could not fetch the platform CA from ${ca_url}"
    fi

    # 読めない CA を置いたまま進むと、エージェントは起動のたびに接続に失敗
    # するだけになる。ここで止める。
    if command -v openssl &>/dev/null; then
        openssl x509 -noout -in "$CA_CERT_FILE" 2>/dev/null \
            || { rm -f "$CA_CERT_FILE"; error "The CA certificate is not a valid X.509 certificate: ${CA_CERT_FILE}"; }
        step "Platform CA: $(openssl x509 -noout -subject -in "$CA_CERT_FILE")"
    elif ! grep -q -- '-----BEGIN CERTIFICATE-----' "$CA_CERT_FILE"; then
        rm -f "$CA_CERT_FILE"
        error "The CA certificate is not PEM: ${CA_CERT_FILE}"
    fi

    # 指紋を照合する（取得した CA は必須、EDR_CA_CERT_PATH の CA は渡されたときだけ。
    # 必須かどうかと openssl の有無は check_env で確かめ済み）。合わなければ置いた
    # ca.crt を消して止める —— 残すとエージェントがそれを信頼する。
    if [ -n "${EDR_CA_FINGERPRINT:-}" ]; then
        local ca_fp
        ca_fp="$(normalize_fingerprint "$(openssl x509 -noout -fingerprint -sha256 -in "$CA_CERT_FILE" | sed 's/^[^=]*=//')")"
        if [ "$ca_fp" != "$EDR_CA_FINGERPRINT" ]; then
            rm -f "$CA_CERT_FILE"
            error "The platform CA fingerprint is ${ca_fp}, not the expected ${EDR_CA_FINGERPRINT}. It was not installed."
        fi
        step "Platform CA fingerprint matches (${ca_fp})"
    fi
    chmod 644 "$CA_CERT_FILE"
    CA_CERT_WRITTEN="$CA_CERT_FILE"
}

# ─── Configuration file ───────────────────────────────────────────────────────
# existing_agent_id echoes the agent ID already recorded in CONFIG_FILE, if any.
#
# **入れ直しで ID が変わると、サーバから見て別の端末になります。** 古い行は
# `inactive` として一覧に残り、プランの台数も食い続けます（行を消すと
# ON DELETE CASCADE でその端末のアラート履歴まで消えるので、消せません）。
# 設定が残っているなら、その ID を引き継ぎます。
existing_agent_id() {
    [ -r "$CONFIG_FILE" ] || return 0
    grep -m1 -E '^[[:space:]]*id[[:space:]]*=' "$CONFIG_FILE" | cut -d'"' -f2
}

write_config() {
    local agent_id
    agent_id="$(existing_agent_id)"
    if [ -n "$agent_id" ]; then
        step "Reusing existing agent ID ${agent_id}"
        write_config_file "$agent_id"
        return
    fi
    # Generate a UUID for this agent (first install only)
    if command -v uuidgen &>/dev/null; then
        agent_id="$(uuidgen | tr '[:upper:]' '[:lower:]')"
    elif [ -r /proc/sys/kernel/random/uuid ]; then
        agent_id="$(cat /proc/sys/kernel/random/uuid)"
    else
        # Fallback: derive from hostname + timestamp. 32 hex digits cut 8-4-4-4-12
        # — the server rejects anything uuid.Parse does not accept, and the
        # agent then retries enrollment on every start. (This used to cut 36
        # characters and insert 4 hyphens, giving 40 and an 8-4-4-4-16 layout.)
        agent_id="$(printf '%s-%s' "$(hostname)" "$(date +%s)" | sha256sum | cut -c1-32 | sed 's/^\(.\{8\}\)\(.\{4\}\)\(.\{4\}\)\(.\{4\}\)\(.\{12\}\)$/\1-\2-\3-\4-\5/')"
    fi
    write_config_file "$agent_id"
}

write_config_file() {
    local agent_id="$1"

    local hostname
    hostname="$(hostname -f 2>/dev/null || hostname)"

    local log_level="${LOG_LEVEL:-info}"

    local ca_line='# ca_cert = ""  # plaintext: installed with EDR_INGESTION_TLS=0'
    # TLS のときは client_cert / client_key も最初から書く。ファイルは初回登録
    # （agent/internal/enrollment）がこの名前で置くので、登録が起動後に遅れて
    # 成功しても、エージェントは設定を読み直さずに次の再接続で使い始める。
    if [ -n "$CA_CERT_WRITTEN" ]; then
        ca_line="ca_cert              = \"${CA_CERT_WRITTEN}\"
client_cert          = \"${CONFIG_DIR}/agent.crt\"
client_key           = \"${CONFIG_DIR}/agent.key\""
    fi

    # 指定したときだけ効く行を書く。未指定なら注記の 1 行だけで、効く設定は以前と変わらない。
    local grpc_line='# grpc_address = "ingest.example.com:9091"  # optional: ingestion gRPC host:port when it differs from url'
    if [ -n "${EDR_GRPC_ADDRESS:-}" ]; then
        grpc_line="grpc_address         = \"${EDR_GRPC_ADDRESS}\""
    fi

    step "Writing agent configuration to ${CONFIG_FILE}"

    # Write config — note: cert paths are placeholders (mTLS provisioned post-enroll)
    cat > "$CONFIG_FILE" <<EOF
# Kizashi Agent Configuration
# Generated by install.sh on $(date -u '+%Y-%m-%dT%H:%M:%SZ')
# Do not edit manually — changes may be overwritten by policy sync.

[agent]
id       = "${agent_id}"
hostname = "${hostname}"

[server]
url                  = "${SERVER_URL}"
grpc_port            = 9090
ingestion_grpc_port  = 9091
${grpc_line}
connect_timeout_sec  = 30
${ca_line}
# cert_pins = []  # Optional: SHA-256 SPKI pins for certificate pinning

[collection]
process_monitoring        = true
file_monitoring           = true
network_monitoring        = true
dns_monitoring            = true
auth_monitoring           = true
yara_scan_on_exec         = true
event_batch_interval_ms   = 500
config_poll_interval_sec  = 300
local_buffer_size_mb      = 100
max_events_per_second     = 1000

monitored_paths    = ["/"]
excluded_paths     = ["/proc", "/sys", "/dev", "/run"]

[logging]
level       = "${log_level}"
file        = "${LOG_DIR}/agent.log"
max_size_mb = 50
max_backups = 5

[quarantine]
dir = "${QUARANTINE_DIR}"

[fim]
enabled      = true
interval_sec = 60
EOF

    chmod 640 "$CONFIG_FILE"

    if [ "$OS" = "linux" ]; then
        chown root:"$AGENT_GROUP" "$CONFIG_FILE"
    else
        chown root:wheel "$CONFIG_FILE"
    fi

    # Store the enrollment token for first-run enrollment. edr-agent (not the
    # watchdog) reads it on first start (agent/internal/enrollment), enrolls
    # under the agent ID written above, saves agent.key/agent.crt here and
    # deletes the token. It must stay next to agent.toml; enrollment_test.go
    # checks that.
    local token_file="${CONFIG_DIR}/enrollment.token"
    printf '%s' "$ENROLLMENT_TOKEN" > "$token_file"
    chmod 600 "$token_file"
    [ "$OS" = "linux" ] && chown root:"$AGENT_GROUP" "$token_file" || chown root:wheel "$token_file"

    step "Agent ID: ${agent_id}"
}

# ─── systemd service (Linux) ─────────────────────────────────────────────────
install_systemd() {
    local service_file="${SYSTEMD_UNIT_DIR}/${WATCHDOG_SERVICE}.service"

    step "Writing systemd unit: ${service_file}"

    cat > "$service_file" <<EOF
[Unit]
Description=Kizashi Watchdog
After=network-online.target
Wants=network-online.target
# StartLimitIntervalSec=0: never give up. With a start limit, killing the
# service right after each restart makes systemd stop restarting it for good
# (start-limit-hit) and the endpoint goes silent. RestartSec already paces a
# crash loop; a broken binary is rolled back by probation, not by giving up.
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=${WATCHDOG_BIN} \\
    --agent ${AGENT_BIN} \\
    --config ${CONFIG_FILE} \\
    --pidfile ${RUN_DIR}/edr-watchdog.pid
ExecReload=/bin/kill -HUP \$MAINPID
# Restart=always: kill -TERM (plain kill) is a *clean* exit to systemd, so
# Restart=on-failure never brings the service back. Measured 2026-09-26: one
# "kill PID" left it dead; "systemctl stop" still stops it (not restarted).
Restart=always
RestartSec=10s
TimeoutStopSec=30s

# Output / logging
# journal, NOT \${LOG_DIR}/watchdog.log: the watchdog opens and rotates that
# file itself (and writes every line to stdout too), so appending stdout to it
# doubled every line and, after a rotation, kept writing to the renamed file.
# journald rotates its own store; journalctl -u ${WATCHDOG_SERVICE} reads it.
StandardOutput=journal
StandardError=journal

# Run as root — the agent needs CAP_BPF / CAP_NET_ADMIN / CAP_SYS_PTRACE for eBPF
User=root
Group=root

# Security hardening
PrivateTmp=true
ProtectHostname=true
ProtectKernelTunables=false
ProtectKernelModules=false
ProtectSystem=false
NoNewPrivileges=false

# Allow writing only to well-known EDR directories
ReadWritePaths=${LOG_DIR} ${DATA_DIR} ${RUN_DIR}

[Install]
WantedBy=multi-user.target
EOF

    step "Reloading systemd daemon"
    systemctl daemon-reload

    step "Enabling ${WATCHDOG_SERVICE}"
    systemctl enable "$WATCHDOG_SERVICE"

    step "Starting ${WATCHDOG_SERVICE}"
    systemctl start "$WATCHDOG_SERVICE"
}

# ─── launchd plist (macOS) ───────────────────────────────────────────────────
install_launchd() {
    step "Writing launchd plist: ${LAUNCHD_PLIST}"

    cat > "$LAUNCHD_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
    "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>${LAUNCHD_LABEL}</string>

    <key>ProgramArguments</key>
    <array>
        <string>${WATCHDOG_BIN}</string>
        <string>--agent</string>
        <string>${AGENT_BIN}</string>
        <string>--config</string>
        <string>${CONFIG_FILE}</string>
        <string>--pidfile</string>
        <string>/var/run/edr-watchdog.pid</string>
    </array>

    <key>RunAtLoad</key>
    <true/>

    <key>KeepAlive</key>
    <dict>
        <key>Crashed</key>
        <true/>
        <key>SuccessfulExit</key>
        <false/>
    </dict>

    <key>ThrottleInterval</key>
    <integer>10</integer>

    <!-- NOT watchdog.log: the watchdog opens and rotates that file itself
         and writes every line to stdout too; launchd would double each line
         and keep writing to the renamed file after a rotation. Same name as
         packaging/macos/com.edrplatform.agent.plist. -->
    <key>StandardOutPath</key>
    <string>${LOG_DIR}/watchdog-stdout.log</string>

    <key>StandardErrorPath</key>
    <string>${LOG_DIR}/watchdog-stdout.log</string>

    <key>ProcessType</key>
    <string>Background</string>

    <key>Nice</key>
    <integer>-5</integer>

    <key>EnvironmentVariables</key>
    <dict>
        <key>EDR_CONFIG</key>
        <string>${CONFIG_FILE}</string>
    </dict>
</dict>
</plist>
EOF

    chown root:wheel "$LAUNCHD_PLIST"
    chmod 644 "$LAUNCHD_PLIST"

    # Unload any existing instance first
    launchctl unload "$LAUNCHD_PLIST" 2>/dev/null || true

    step "Loading launchd daemon"
    launchctl load -w "$LAUNCHD_PLIST"
}

# ─── Service health verification ─────────────────────────────────────────────
verify_service() {
    local tries=0
    local max_tries=10
    local ok=false

    step "Waiting for service to start..."
    while [ $tries -lt $max_tries ]; do
        sleep 2
        tries=$((tries + 1))

        if [ "$OS" = "linux" ]; then
            if systemctl is-active --quiet "$WATCHDOG_SERVICE" 2>/dev/null; then
                ok=true
                break
            fi
        else
            if launchctl list "$LAUNCHD_LABEL" 2>/dev/null | grep -q '"PID"'; then
                ok=true
                break
            fi
        fi
    done

    if $ok; then
        info "Service is running."
    else
        warn "Service did not appear to start within the expected time."
        warn "Run the diagnostic commands below to investigate."
    fi
}

# ─── Post-install summary ────────────────────────────────────────────────────
print_summary() {
    local dashboard_url="${SERVER_URL}"

    printf "\n"
    printf "${BOLD}${GREEN}╔══════════════════════════════════════════════════════════╗${NC}\n"
    printf "${BOLD}${GREEN}║     Kizashi Agent — Installation Complete          ║${NC}\n"
    printf "${BOLD}${GREEN}╚══════════════════════════════════════════════════════════╝${NC}\n\n"

    printf "  ${BOLD}Server:${NC}    %s\n" "$SERVER_URL"
    printf "  ${BOLD}Config:${NC}    %s\n" "$CONFIG_FILE"
    printf "  ${BOLD}Logs:${NC}      %s\n" "$LOG_DIR"
    printf "  ${BOLD}Platform:${NC}  %s/%s\n\n" "$OS" "$ARCH"

    if [ "$OS" = "linux" ]; then
        printf "  ${BOLD}Management commands:${NC}\n"
        printf "    Status:  systemctl status %s\n"  "$WATCHDOG_SERVICE"
        printf "    Logs:    journalctl -u %s -f\n"  "$WATCHDOG_SERVICE"
        printf "    Restart: systemctl restart %s\n" "$WATCHDOG_SERVICE"
        printf "    Stop:    systemctl stop %s\n"    "$WATCHDOG_SERVICE"
    else
        printf "  ${BOLD}Management commands:${NC}\n"
        printf "    Status:  launchctl list %s\n"                    "$LAUNCHD_LABEL"
        printf "    Logs:    tail -f %s/watchdog.log\n"              "$LOG_DIR"
        printf "    Restart: launchctl kickstart -k system/%s\n"     "$LAUNCHD_LABEL"
        printf "    Stop:    launchctl unload %s\n"                  "$LAUNCHD_PLIST"
    fi

    printf "\n  ${BOLD}Dashboard:${NC} %s\n\n" "$dashboard_url"
}

# ─── Main ────────────────────────────────────────────────────────────────────
main() {
    printf "\n${BOLD}Kizashi — Agent Installer${NC}\n"
    printf "Version: %s | $(date -u '+%Y-%m-%d %H:%M UTC')\n\n" "$AGENT_VERSION"

    section "Checking prerequisites"
    check_root
    check_env
    check_dependencies

    section "Detecting platform"
    detect_platform

    # Create working temp directory (cleaned up by trap)
    TMP_DIR="$(mktemp -d /tmp/edr-install.XXXXXX)"

    # バイナリを落とす前に真正性の起点を確定させる。順序に意味がある ——
    # 落としてから検証すると、検証に失敗しても「もう落ちている」状態が残る。
    verify_release_manifest

    section "Downloading binaries"
    confirm_variant_available
    local tmp_agent="${TMP_DIR}/edr-agent"
    local tmp_watchdog="${TMP_DIR}/edr-watchdog"

    download_binary "edr-agent"    "$tmp_agent"
    download_binary "edr-watchdog" "$tmp_watchdog"

    section "Installing binaries to ${INSTALL_BIN_DIR}"
    install -o root -m 755 "$tmp_agent"    "$AGENT_BIN"
    install -o root -m 755 "$tmp_watchdog" "$WATCHDOG_BIN"
    step "Installed: ${AGENT_BIN}"
    step "Installed: ${WATCHDOG_BIN}"

    # Record which build was installed so update.sh keeps this host on it. The
    # kernel check cannot be re-run at update time to decide this: an operator
    # may have pinned the default build with EDR_AGENT_VARIANT=none on a
    # BPF-LSM-capable host, and re-detecting would silently override that.
    mkdir -p "$CONFIG_DIR"
    printf '%s\n' "${VARIANT:-}" > "${CONFIG_DIR}/agent-variant"
    chmod 644 "${CONFIG_DIR}/agent-variant"

    section "Creating system user and directories"
    if [ "$OS" = "linux" ]; then
        create_edr_user_linux
    fi
    create_directories

    section "Writing configuration"
    install_platform_ca
    write_config

    section "Installing system service"
    SERVICE_STEP_STARTED=1
    if [ "$OS" = "linux" ]; then
        install_systemd
    else
        install_launchd
    fi

    section "Verifying service health"
    verify_service

    print_summary
}

main "$@"
