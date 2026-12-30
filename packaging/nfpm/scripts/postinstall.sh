#!/bin/sh
# Runs after the .deb/.rpm is unpacked, on both first install and upgrade.
#
# POSIX sh, not bash: RPM-based minimal images do not always ship bash, and a
# postinstall that fails leaves the package half-configured.
set -e

CONFIG_DIR=/etc/edr
CONFIG_FILE="${CONFIG_DIR}/agent.toml"
ENROLL_ENV="${CONFIG_DIR}/enroll.env"
AGENT_USER=edr
AGENT_GROUP=edr
SERVICE=edr-watchdog

log() { printf '[edr-agent] %s\n' "$*"; }

# ─── Service account ─────────────────────────────────────────────────────────
# The systemd unit runs as User=edr, so the account must exist before the
# service starts. Created as a system account with no login shell and no home.
if ! getent group "$AGENT_GROUP" >/dev/null 2>&1; then
    groupadd --system "$AGENT_GROUP"
fi
if ! getent passwd "$AGENT_USER" >/dev/null 2>&1; then
    useradd --system --gid "$AGENT_GROUP" --no-create-home \
            --shell /usr/sbin/nologin \
            --comment "Kizashi agent" "$AGENT_USER"
fi

# Created here rather than shipped as package content on purpose: a directory
# the package manager owns is one it deletes on removal once empty, which would
# contradict postremove's promise to preserve logs and quarantined files.
# /var/quarantine/edr は **unit の起動条件**です。edr-watchdog.service は
# ProtectSystem=strict のもとで ReadWritePaths にこれを並べており、`-` 接頭辞も
# 付いていないので、**存在しないと systemd は名前空間を組めず unit が起動しません**。
# ここで作る前は、このパッケージはそのディレクトリをどこでも作っていませんでした。
#
# 隔離した検体とイベントの退避先でもあります（agent.toml の [quarantine] dir、
# および設定が黙っているときの config.DefaultQuarantineDir）。
mkdir -p /var/log/edr /var/lib/edr /var/quarantine/edr
chmod 0750 /var/log/edr /var/lib/edr /var/quarantine/edr 2>/dev/null || true
chown -R "${AGENT_USER}:${AGENT_GROUP}" /var/log/edr /var/lib/edr /var/quarantine/edr 2>/dev/null || true

# /etc/edr はエージェントのデータディレクトリでもある（config.DataDir）。初回登録が
# 鍵・証明書を置き、トークンを消し、agent.toml を書き換えるので、サービスの
# ユーザーが書けること（unit の ReadWritePaths にも載せてある。台帳 P1-13）。
# 他のユーザーには開かない。アップグレードでも揃える（以前の版は root だけが書けた）。
mkdir -p "$CONFIG_DIR"
chown root:"$AGENT_GROUP" "$CONFIG_DIR" 2>/dev/null || true
chmod 0770 "$CONFIG_DIR" 2>/dev/null || true

# ─── First-run configuration ─────────────────────────────────────────────────
# Only fills in blanks. On upgrade the file already carries a real agent ID, and
# regenerating it would re-enroll the endpoint under a new identity and orphan
# every alert, incident and timeline entry attached to the old one.
#
# url が空のままの設定（SERVER_URL が無かった・-write-config が断った）も対象にする。
# 以前は ID だけで判定していたので、断られた後に enroll.env を直して入れ直しても
# 初回設定をやり直さず、端末は url 空のまま止まり続けた（Codex の指摘、#2251）。
# url が空の端末はどこにも繋がっていないので、ID を振り直しても孤児は出ない。
needs_config=0
grep -q '^id[[:space:]]*=[[:space:]]*""' "$CONFIG_FILE" 2>/dev/null && needs_config=1
grep -q '^url[[:space:]]*=[[:space:]]*""' "$CONFIG_FILE" 2>/dev/null && needs_config=1

# enroll.env の値を 1 つ読む。**シェルとして読み込まない**（`. enroll.env` しない）。
# /etc/edr はサービスのユーザー edr が書ける（初回登録のため）ので、edr を乗っ取った
# 者が enroll.env にコマンドを書けば、次の入れ直しで root として走った（Codex の指摘、
# #2251）。root が所有する通常ファイル（シンボリックリンクでない）だけを信じる ——
# edr は root 所有のファイルを作れない。
enroll_value() {
    [ -f "$ENROLL_ENV" ] && [ ! -L "$ENROLL_ENV" ] || return 0
    [ "$(stat -c %u "$ENROLL_ENV" 2>/dev/null)" = "0" ] || return 0
    sed -n "s/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}$1=//p" "$ENROLL_ENV" | tail -n 1 |
        sed -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\(.*\)'$/\1/"
}
if [ -e "$ENROLL_ENV" ] && { [ -L "$ENROLL_ENV" ] || [ "$(stat -c %u "$ENROLL_ENV" 2>/dev/null)" != "0" ]; }; then
    log "ignoring ${ENROLL_ENV}: it must be a regular file owned by root"
fi

if [ "$needs_config" = "1" ]; then
    # Agent ID: a stable UUID for this host.
    if command -v uuidgen >/dev/null 2>&1; then
        agent_id="$(uuidgen | tr '[:upper:]' '[:lower:]')"
    elif [ -r /proc/sys/kernel/random/uuid ]; then
        agent_id="$(cat /proc/sys/kernel/random/uuid)"
    else
        log "cannot generate an agent ID (no uuidgen, no /proc/sys/kernel/random/uuid)"
        exit 1
    fi
    host="$(hostname -f 2>/dev/null || hostname)"

    server_url="$(enroll_value SERVER_URL)"

    # sed in place on the shipped placeholder. Anchored to the exact empty-value
    # lines so a hand-edited file (which would not reach here anyway) is safe.
    sed -i \
        -e "s|^id[[:space:]]*=[[:space:]]*\"\"|id       = \"${agent_id}\"|" \
        -e "s|^hostname[[:space:]]*=[[:space:]]*\"\"|hostname = \"${host}\"|" \
        "$CONFIG_FILE"

    if [ -n "$server_url" ]; then
        # 取り込み口との接続は既定で mTLS（台帳 P1-13）。設定は edr-agent -write-config に
        # 作らせる（MSI / pkg と同じ実装。CA とトークンを置き、ca_cert / client_cert /
        # client_key を書く）。enroll.env に ENROLLMENT_TOKEN と EDR_CA_CERT_PATH が無ければ
        # 断るので、そのときは雛形のまま（url が空）にしてサービスを起こさない。
        # 平文のサーバに限り EDR_INGESTION_TLS=0。トークンは引数でなく環境変数で渡す。
        rm -f "${CONFIG_FILE}.new"
        if EDR_ENROLLMENT_TOKEN="$(enroll_value ENROLLMENT_TOKEN)" \
           EDR_CA_CERT_PATH="$(enroll_value EDR_CA_CERT_PATH)" \
           EDR_CA_FINGERPRINT="$(enroll_value EDR_CA_FINGERPRINT)" \
           EDR_INGESTION_TLS="$(enroll_value EDR_INGESTION_TLS)" \
               /usr/local/bin/edr-agent -write-config -config "${CONFIG_FILE}.new" -server "$server_url"; then
            mv -f "${CONFIG_FILE}.new" "$CONFIG_FILE"
            # 初回登録は edr として agent.toml を書き換え、トークンと CA を読む。
            # **シンボリックリンクは辿らない**（-h、かつリンクは飛ばす）。edr はこの
            # ディレクトリに書けるので、リンクに差し替えられると root の chown が
            # 別のファイル（/etc/shadow など）を edr に渡してしまう。
            for f in "$CONFIG_FILE" "${CONFIG_DIR}/enrollment.token" "${CONFIG_DIR}/ca.crt"; do
                [ -f "$f" ] && [ ! -L "$f" ] || continue
                chown -h "${AGENT_USER}:${AGENT_GROUP}" "$f" 2>/dev/null || true
                chmod 0600 "$f" 2>/dev/null || true
            done
            log "configured for ${server_url}"
        else
            rm -f "${CONFIG_FILE}.new"
            log "edr-agent -write-config refused (see above); the agent is installed but will NOT be started."
            log "put ENROLLMENT_TOKEN and EDR_CA_CERT_PATH (or EDR_INGESTION_TLS=0 for a plaintext server)"
            log "in ${ENROLL_ENV}, then reinstall the package."
        fi
    else
        log "no SERVER_URL found in ${ENROLL_ENV}"
        log "the agent is installed but will NOT be started."
        log "set SERVER_URL in ${ENROLL_ENV} and run: systemctl enable --now ${SERVICE}"
    fi

    # -write-config で作った設定は edr に渡してある（初回登録が書き換える）。
    # それ以外（雛形のまま）は従来どおり root:edr 0640。
    if [ ! -L "$CONFIG_FILE" ] && [ "$(stat -c %U "$CONFIG_FILE" 2>/dev/null)" != "$AGENT_USER" ]; then
        chown -h root:"$AGENT_GROUP" "$CONFIG_FILE" 2>/dev/null || true
        chmod 0640 "$CONFIG_FILE" 2>/dev/null || true
    fi
fi

# ─── Service ─────────────────────────────────────────────────────────────────
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true

    # Start only when there is a server to talk to. Starting an agent with an
    # empty URL produces a service that is "active" while connecting to nothing
    # — the failure mode most likely to be mistaken for a working install.
    if grep -q '^url[[:space:]]*=[[:space:]]*""' "$CONFIG_FILE" 2>/dev/null; then
        log "leaving ${SERVICE} stopped until a server URL is configured"
    else
        systemctl enable "$SERVICE" >/dev/null 2>&1 || true
        # restart, not start: on upgrade the old binary is still running.
        systemctl restart "$SERVICE" || {
            log "failed to start ${SERVICE}; check: journalctl -u ${SERVICE} -n 50"
        }
    fi
else
    log "systemd not detected; start the watchdog manually:"
    log "  /usr/local/bin/edr-watchdog --agent /usr/local/bin/edr-agent --config ${CONFIG_FILE}"
fi

exit 0
