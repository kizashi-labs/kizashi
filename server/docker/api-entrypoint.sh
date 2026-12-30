#!/bin/sh
# api コンテナの入口。**root で起動し、自分が書く場所の所有者だけを直して、
# uid 10001（edr）へ降りてから api-server を exec する。**
#
# なぜ compose の `user:` で最初から非 root にしないのか（2026-12-20、見直し B8）:
#
#   compose は api を `user: "0:0"` で動かしていた。書き込む先がどれも root 所有
#   だからで、ここを外すだけだと既存の配備で次の形で壊れる:
#
#     /certs (certs_data)          ca.key が root 0600。読めない → 端末の登録と
#                                  証明書の更新が止まる（api 自体は healthy のまま）
#     /run/edr-signer (ca_signer)  署名口の共有鍵と edr_ingest のパスワードを書けない
#     /run/edr-detect-db           edr_detect のパスワードを書けない
#     /var/backups/db              夜間の pg_dump が書けない
#     /downloads (/srv/downloads)  配布物の展開（.staged）ができない
#
#   別の init サービスで chown する形も考えたが、**検証 EC2 の入れ替えは
#   `up -d --no-deps api` で、依存先の init は走らない。** 入口で直せば、
#   どの経路で作り直しても同じになる。
#
# 起動時に root で動くのはこのスクリプトだけで、api-server は 10001 で動く
# （su-exec は setuid/setgid で降りてから exec するので、権限は残らない）。
# compose は cap_drop: ALL に CHOWN / DAC_READ_SEARCH / SETUID / SETGID だけを足して渡す
# （DAC_READ_SEARCH は、既に 10001 の 0700 になった置き場の中を読むため。書けはしない）。
#
# root 以外で起動されたとき（k8s の runAsUser など）は何もせずに exec する。
set -eu

APP_USER=edr
APP_UID=10001
APP_GID=10001

if [ "$(id -u)" != "0" ]; then
	exec /api-server "$@"
fi

warn() { echo "api-entrypoint: $*" >&2; }

# 中身ごと持ち主を直す。既に正しいものには触れない（毎回の起動で ctime を
# 動かさない。/srv/downloads は auditd が見張っている）。
own_tree() {
	d=$1
	[ -n "$d" ] && [ -d "$d" ] || return 0
	case "$d" in /|/proc*|/sys*|/dev*|/etc*|/usr*|/bin*|/sbin*|/lib*)
		warn "所有者を直しません（危険な場所です）: $d"; return 0 ;;
	esac
	# 読み取り専用で載っている場所では chown が失敗する。止めずに言うだけにする
	# （その場合、読めなければ api 側が大きく言って止まる）。
	#
	# ★**-depth で子を先に直す。** この root は DAC_OVERRIDE を持たない（読み・探索の
	# DAC_READ_SEARCH だけ。compose の cap_add）。root 0700 の /certs を先に 10001 へ渡すと、
	# 持ち主でなくなった root はもう中へ入れず、ca.key が root 0600 のまま残る
	# （Codex の指摘。再起動しても入れないので直らない）。
	find "$d" -xdev -depth \( ! -user "$APP_UID" -o ! -group "$APP_GID" \) \
		-exec chown -h "$APP_UID:$APP_GID" {} + 2>/dev/null ||
		warn "所有者を直せないものがあります: $d"
}

# ディレクトリそのものだけ直す（中身は他の書き手のもの）。
own_dir() {
	d=$1
	[ -n "$d" ] && [ -d "$d" ] || return 0
	[ "$(stat -c %u:%g "$d")" = "$APP_UID:$APP_GID" ] && return 0
	chown "$APP_UID:$APP_GID" "$d" 2>/dev/null || warn "所有者を直せません: $d"
}

# ファイル 1 つ（運用者が別の場所に置いた CA など）。
own_file() {
	f=$1
	[ -n "$f" ] && [ -f "$f" ] || return 0
	[ "$(stat -c %u:%g "$f")" = "$APP_UID:$APP_GID" ] && return 0
	chown "$APP_UID:$APP_GID" "$f" 2>/dev/null || warn "所有者を直せません: $f"
}

# 環境変数が指すファイルの置き場。"off" と空は飛ばす。
dir_of() {
	case "$1" in "" | off) ;; *) dirname "$1" ;; esac
}

# 置き場が無ければ root のうちに作る。降りた後の MkdirAll は / の直下に作れない
# （公開版の compose は BACKUP_DIR を渡さず、既定の ./backups = /backups を使う。
# Codex の指摘）。
make_dir() {
	d=$1
	case "$d" in "" | / | .) return 0 ;; esac
	[ -e "$d" ] || mkdir -p "$d" 2>/dev/null || warn "置き場を作れません: $d"
}
make_dir "${CERT_DIR:-./certs}"
make_dir "$(dir_of "${CA_SIGNER_TOKEN_FILE:-/run/edr-signer/token}")"
make_dir "$(dir_of "${INGEST_DB_PASSWORD_FILE:-/run/edr-signer/ingest-db-password}")"
make_dir "$(dir_of "${DETECT_DB_PASSWORD_FILE:-/run/edr-detect-db/detect-db-password}")"
make_dir "${BACKUP_DIR:-./backups}"
make_dir "${AGENT_BIN_DIR:-./downloads}"

# api だけが書く置き場。既定値は Go 側（getEnv の第 2 引数）と同じ。
own_tree "${CERT_DIR:-./certs}"
own_tree "$(dir_of "${CA_SIGNER_TOKEN_FILE:-/run/edr-signer/token}")"
own_tree "$(dir_of "${INGEST_DB_PASSWORD_FILE:-/run/edr-signer/ingest-db-password}")"
own_tree "$(dir_of "${DETECT_DB_PASSWORD_FILE:-/run/edr-detect-db/detect-db-password}")"
own_tree "${BACKUP_DIR:-./backups}"
own_file "${CA_CERT_FILE:-}"
own_file "${CA_KEY_FILE:-}"

# 配布ディレクトリ。**中身（バイナリ・release.json・.sig）の持ち主は変えない** ——
# それらは scripts/release/publish-remote.sh が root で置く。api が要るのは
# ディレクトリへの書き込み（一時ファイル → rename で置き換える）と、
# 自分が作る署名待ちの置き場（.staged）だけ。
AGENT_DIR=${AGENT_BIN_DIR:-./downloads}
own_dir "$AGENT_DIR"
own_tree "$AGENT_DIR/.staged"

exec su-exec "$APP_USER" /api-server "$@"
