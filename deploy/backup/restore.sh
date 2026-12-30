#!/usr/bin/env bash
# EDR Platform — PostgreSQL Restore Script
# 使用法: ./restore.sh [--force] [--recreate-db] [--create-missing-roles] <backup_file>
#   backup_file: ローカルパスまたは s3://bucket/key または gs://bucket/key
# 環境変数:
#   DATABASE_URL   PostgreSQL接続URL (必須。DB の所有者ロールで接続すること)
#   BACKUP_DIR     作業ディレクトリ (デフォルト: /tmp/edr-restore)
#
# 終了コード:
#   0  リストアと事後の検査がすべて通った
#   1  前提・入力の誤り、バックアップの破損、ロール不足、戻し先が空でない
#      （いずれも DB には触れていない）
#   2  pg_restore がエラーを出した（DB は途中の状態。ログを見てやり直すこと）
#   3  pg_restore は通ったが、事後の検査で欠けが見つかった
#
# ★このスクリプトは「失敗を失敗として返す」ことを最優先にしている（2026-12-19）。
#   以前は pg_restore の非 0 を WARN に落として「リストア正常完了」・exit 0 で
#   終わっていた。TimescaleDB の hypertable は timescaledb_pre_restore() 無しで
#   戻すと chunk の COPY が「could not find hypertable with id 1」で落ちるので、
#   **events の 1 chunk 分が黙って欠けた DB が「正常完了」になっていた**
#   （手元の実測: 500 行 → 450 行、pg_restore の errors ignored: 3、exit 0）。
#   さらに --no-privileges で GRANT を捨てていたので、api が接続する edr_app
#   （migration 325/327/329）は戻した DB の表を 1 つも読めなかった。
#
# ★TimescaleDB のバックアップは**空の DB へ**戻す（公式の手順もそう）。
#   中身のある DB へ pg_restore --clean で戻すと、拡張のカタログ
#   （_timescaledb_catalog.hypertable / chunk …）が重複キーで落ち、連続集計の
#   実体表は依存で消せず、**表のデータだけが消えて失敗する**（手元の実測:
#   エラー 20 件、events_raw 500 行 → 0 行）。だから戻し先に表があれば、
#   DB に触れる前に止める。作り直してよいなら --recreate-db を付ける。

set -euo pipefail

# ---------------------------------------------------------------------------
# 定数 / デフォルト値
# ---------------------------------------------------------------------------
BACKUP_DIR="${BACKUP_DIR:-/tmp/edr-restore}"
LOG_PREFIX="[$(date '+%Y-%m-%d %H:%M:%S')] [restore]"
FORCE=false
RECREATE_DB=false
CREATE_MISSING_ROLES=false
BACKUP_SOURCE=""

# 後片付け用（trap から読む）
WORK_DIR=""
TIMESCALE_PRE_RESTORED=false

# ---------------------------------------------------------------------------
# ヘルパー関数
# ---------------------------------------------------------------------------
log_info()  { echo "${LOG_PREFIX} [INFO]  $*"; }
log_warn()  { echo "${LOG_PREFIX} [WARN]  $*"; }
log_error() { echo "${LOG_PREFIX} [ERROR] $*" >&2; }

die() {
    log_error "$*"
    exit 1
}

# psql を 1 文ずつ・エラーで止まる形で呼ぶ。結果は区切りなしのタプルで返す。
psql_q() {
    psql --no-password --no-psqlrc -v ON_ERROR_STOP=1 -X -q -t -A \
        --dbname="${DATABASE_URL}" "$@"
}

# 事後の検査の SQL は標準入力で渡す。検査は目録の表・chunk・GRANT を VALUES に
# 積むので、`-c` の 1 引数にすると Linux の 1 引数の上限（MAX_ARG_STRLEN、
# 128 KiB）を超え、psql が起動できずに `Argument list too long`（exit 126）で
# 落ちる。実測（2026-12-19）: chunk 3,000 個・GRANT 6,002 件のダンプで、
# 最初の表の検査の時点で落ちた —— 検査の「欠けあり」（exit 3）でも成功でもない。
#
# VALUES の行（1 行 1 タプル）のファイルを受け、
#   <前置き> (VALUES 行,行,…) <後置き>
# を組み立てる。行は awk の 1 回の走査で作る（シェルのループで 1 件ずつ sed を
# 起こして文字列に足すと、GRANT 6,002 件で 10 分を超えた。同日実測）。
psql_values() {
    local rows_file="$1" head="$2" tail="$3"
    { printf '%s (VALUES ' "${head}"; paste -s -d, "${rows_file}"; printf ') %s\n' "${tail}"; } \
        | psql_q -f -
}

# awk の中で SQL の文字列リテラルを作る関数（' を '' に）。
AWK_LIT='function lit(x) { gsub(/\047/, "\047\047", x); return "\047" x "\047" }'

usage() {
    cat <<EOF
使用法: $(basename "$0") [--force] [--recreate-db] [--create-missing-roles] <backup_file>

引数:
  backup_file   ローカルファイルパス、s3://bucket/key、または gs://bucket/key

オプション:
  --force                 確認プロンプトをスキップして自動的に復元を実行
  --recreate-db           戻し先の DB を DROP DATABASE ... WITH (FORCE) で消して
                          作り直してから戻す。TimescaleDB のバックアップを
                          中身のある DB へ戻すときに要る（付けなければ止まる）。
                          接続中のセッションは切られる。CREATEDB 権限が要る
  --create-missing-roles  バックアップの GRANT が参照するロール（edr_app など）が
                          接続先のクラスタに無ければ NOLOGIN で作る。
                          パスワードとログイン許可は作った後に運用者が付ける
                          (ALTER ROLE edr_app WITH LOGIN PASSWORD '...')。
                          付けなければ、ロール不足を一覧して DB に触れずに止まる
  --help, -h              このヘルプを表示

環境変数:
  DATABASE_URL   PostgreSQL接続URL (必須。DB の所有者ロールで接続すること)
  BACKUP_DIR     作業ディレクトリ (デフォルト: /tmp/edr-restore)

終了コード:
  0 成功 / 1 入力・前提の誤り（DB は無傷）/ 2 pg_restore のエラー / 3 事後検査の失敗

例:
  ./restore.sh /var/backups/edr/edr_backup_20260101_120000.dump.gz
  ./restore.sh s3://my-bucket/edr-backups/edr_backup_20260101_120000.dump.gz
  ./restore.sh --force gs://my-gcs-bucket/edr-backups/edr_backup_20260101_120000.dump.gz
EOF
    exit 0
}

# ---------------------------------------------------------------------------
# 引数解析
# ---------------------------------------------------------------------------
while [[ $# -gt 0 ]]; do
    case "$1" in
        --force)                FORCE=true;                shift ;;
        --recreate-db)          RECREATE_DB=true;          shift ;;
        --create-missing-roles) CREATE_MISSING_ROLES=true; shift ;;
        --help|-h)              usage ;;
        -*)                     die "不明なオプション: $1" ;;
        *)
            if [[ -z "${BACKUP_SOURCE}" ]]; then
                BACKUP_SOURCE="$1"
                shift
            else
                die "引数が多すぎます: $1"
            fi
            ;;
    esac
done

[[ -z "${BACKUP_SOURCE}" ]] && { log_error "backup_file が指定されていません。"; usage; }

# ---------------------------------------------------------------------------
# 後片付け: 途中で落ちても TimescaleDB を復元モードのまま残さない
# ---------------------------------------------------------------------------
on_exit() {
    local rc=$?
    if [[ "${TIMESCALE_PRE_RESTORED}" == "true" ]]; then
        # timescaledb_pre_restore() は ALTER DATABASE で timescaledb.restoring=on を
        # 立て、バックグラウンドワーカ（圧縮・保持・連続集計の更新）を止める。
        # 失敗の経路でも戻さないと、DB はジョブが一切走らない状態で残る。
        log_info "timescaledb_post_restore() を実行中..."
        if ! psql_q -c "SELECT timescaledb_post_restore();" >/dev/null; then
            log_error "timescaledb_post_restore() に失敗しました。手で実行してください: SELECT timescaledb_post_restore();"
            [[ "${rc}" -eq 0 ]] && rc=3
        fi
        TIMESCALE_PRE_RESTORED=false
    fi
    if [[ -n "${WORK_DIR}" && -d "${WORK_DIR}" ]]; then
        rm -rf "${WORK_DIR}"
    fi
    exit "${rc}"
}
trap on_exit EXIT

# ---------------------------------------------------------------------------
# 前提条件チェック
# ---------------------------------------------------------------------------
check_prerequisites() {
    log_info "前提条件を確認中..."

    [[ -z "${DATABASE_URL:-}" ]] && die "DATABASE_URL が設定されていません。"

    local tool
    for tool in pg_restore psql gunzip awk; do
        command -v "${tool}" &>/dev/null || die "${tool} が見つかりません。PostgreSQL クライアントをインストールしてください。"
    done

    if ! command -v sha256sum &>/dev/null && ! command -v shasum &>/dev/null; then
        die "sha256sum / shasum が見つかりません。"
    fi

    # S3 / GCS ツールチェック
    case "${BACKUP_SOURCE}" in
        s3://*)
            command -v aws &>/dev/null || die "AWS CLI が見つかりません。docker-compose.backup.yml のイメージ（Dockerfile.backup）には入っています。ホストで直に流すなら aws CLI を入れてください。"
            ;;
        gs://*)
            command -v gsutil &>/dev/null || die "gsutil が見つかりません。docker-compose.backup.yml のイメージには入れていません（Dockerfile.backup の注記）。gsutil の入ったホストで直に流してください。"
            ;;
    esac

    log_info "前提条件チェック完了。"
}

# ---------------------------------------------------------------------------
# S3 / GCS からダウンロード（ログは stderr へ。stdout はパスだけを返す）
# ---------------------------------------------------------------------------
download_from_s3() {
    local s3_uri="$1"
    local dest_dir="$2"
    local filename
    filename="$(basename "${s3_uri%%\?*}")"
    local local_path="${dest_dir}/${filename}"

    log_info "S3 からダウンロード: ${s3_uri}" >&2
    aws s3 cp "${s3_uri}" "${local_path}" >&2 \
        || die "S3 からのダウンロードに失敗: ${s3_uri}"

    if aws s3 cp "${s3_uri}.sha256" "${local_path}.sha256" &>/dev/null; then
        log_info "チェックサムファイルもダウンロードしました。" >&2
    else
        log_warn "チェックサムファイルが見つかりません (スキップ): ${s3_uri}.sha256" >&2
    fi

    echo "${local_path}"
}

download_from_gcs() {
    local gcs_uri="$1"
    local dest_dir="$2"
    local filename
    filename="$(basename "${gcs_uri}")"
    local local_path="${dest_dir}/${filename}"

    log_info "GCS からダウンロード: ${gcs_uri}" >&2
    gsutil cp "${gcs_uri}" "${local_path}" >&2 \
        || die "GCS からのダウンロードに失敗: ${gcs_uri}"

    if gsutil cp "${gcs_uri}.sha256" "${local_path}.sha256" &>/dev/null; then
        log_info "チェックサムファイルもダウンロードしました。" >&2
    else
        log_warn "チェックサムファイルが見つかりません (スキップ): ${gcs_uri}.sha256" >&2
    fi

    echo "${local_path}"
}

# ---------------------------------------------------------------------------
# SHA-256 チェックサム検証
# ---------------------------------------------------------------------------
# `sha256sum --check` は使わない。2 つの理由で落ちる:
#   - compose の restore は postgres:16-alpine で、busybox の sha256sum は
#     長いオプションを知らない（"unrecognized option: check"）。
#   - backup.sh は .sha256 に**バックアップした側の絶対パス**を書くので、
#     S3/GCS から別のディレクトリへ落としたファイルは名前で引けない。
# ハッシュ値だけを取り出して比べる。
verify_checksum() {
    local backup_file="$1"
    local checksum_file="${backup_file}.sha256"

    if [[ ! -f "${checksum_file}" ]]; then
        log_warn "チェックサムファイルが存在しません。検証をスキップします: ${checksum_file}"
        return 0
    fi

    log_info "チェックサムを検証中: ${checksum_file}"

    local expected actual
    expected="$(awk 'NR==1 {print tolower($1)}' "${checksum_file}")"
    if command -v sha256sum &>/dev/null; then
        actual="$(sha256sum "${backup_file}" | awk '{print tolower($1)}')"
    else
        actual="$(shasum -a 256 "${backup_file}" | awk '{print tolower($1)}')"
    fi

    if [[ -z "${expected}" || "${expected}" != "${actual}" ]]; then
        die "チェックサム検証に失敗しました (期待 ${expected:-空} / 実際 ${actual})。バックアップファイルが破損している可能性があります。"
    fi

    log_info "チェックサム検証OK。"
}

# ---------------------------------------------------------------------------
# データベース情報を DATABASE_URL から取得（表示用）
# ---------------------------------------------------------------------------
parse_database_url() {
    # postgresql://user:pass@host:port/dbname
    local url="${DATABASE_URL}"
    DB_NAME="$(echo "${url}" | sed 's|.*://[^/]*/||' | sed 's|[?#].*||')"
    DB_HOST="$(echo "${url}" | sed 's|.*@||' | sed 's|:.*||' | sed 's|/.*||')"
    DB_PORT="$(echo "${url}" | sed 's|.*@[^:]*:||' | sed 's|/.*||')"
    DB_USER="$(echo "${url}" | sed 's|.*://||' | sed 's|:.*||')"

    if [[ "${DB_PORT}" == "${DB_NAME}" ]] || [[ -z "${DB_PORT}" ]]; then
        DB_PORT="5432"
    fi
}

# ---------------------------------------------------------------------------
# バックアップを展開して目録を読む（DB には触れない）
# ---------------------------------------------------------------------------
# gzip の展開とアーカイブの目録の読み出しを、DB に触る前に済ませる。
# 壊れたバックアップはここで止まり、既存の DB を --clean で消してから
# 気づく、という順番にならない。
prepare_dump() {
    local gz_file="$1"
    DUMP_FILE="${WORK_DIR}/restore.dump"
    TOC_FILE="${WORK_DIR}/toc.txt"
    SCHEMA_SQL="${WORK_DIR}/schema.sql"

    log_info "gzip を展開中: ${gz_file}"
    gunzip -c "${gz_file}" > "${DUMP_FILE}" \
        || die "gzip の展開に失敗しました。バックアップファイルが壊れています: ${gz_file}"

    pg_restore --list "${DUMP_FILE}" > "${TOC_FILE}" \
        || die "pg_restore がアーカイブの目録を読めません。バックアップファイルが壊れています: ${gz_file}"

    # GRANT が参照するロールを集めるため、スキーマ部分だけを SQL にする（データは出さない）。
    pg_restore --schema-only --file="${SCHEMA_SQL}" "${DUMP_FILE}" \
        || die "pg_restore がアーカイブのスキーマを読めません: ${gz_file}"

    local n_entries
    n_entries="$(grep -c -E '^[0-9]+;' "${TOC_FILE}" || true)"
    [[ "${n_entries}" -gt 0 ]] || die "アーカイブの目録が空です: ${gz_file}"

    HAS_TIMESCALE=false
    if grep -q -E '^[0-9]+; [0-9]+ [0-9]+ EXTENSION - timescaledb( |$)' "${TOC_FILE}"; then
        HAS_TIMESCALE=true
    fi

    log_info "目録: ${n_entries} 項目 / TimescaleDB: ${HAS_TIMESCALE}"
}

# ---------------------------------------------------------------------------
# GRANT が参照するロールが接続先に在るか
# ---------------------------------------------------------------------------
# ロールはクラスタ単位で、pg_dump の出力には入らない。edr_app などが無い
# クラスタへ戻すと GRANT が 1 つずつエラーになる（= 以前の --no-privileges が
# 捨てていたもの）。DB に触る前に足りないロールを一覧して止める。
collect_referenced_roles() {
    # GRANT ... TO a, b [WITH GRANT OPTION];  REVOKE ... FROM a;
    # ALTER DEFAULT PRIVILEGES FOR ROLE x IN SCHEMA s GRANT ... TO y;
    awk '
        function emit(list,   n, i, parts, r) {
            sub(/ WITH GRANT OPTION.*$/, "", list)
            sub(/ GRANTED BY .*$/, "", list)
            sub(/ CASCADE$/, "", list)
            n = split(list, parts, /, */)
            for (i = 1; i <= n; i++) {
                r = parts[i]
                gsub(/^ +| +$/, "", r)
                if (r ~ /^".*"$/) { r = substr(r, 2, length(r) - 2); gsub(/""/, "\"", r) }
                if (r != "" && toupper(r) != "PUBLIC") print r
            }
        }
        /^(GRANT|REVOKE|ALTER DEFAULT PRIVILEGES) / {
            line = $0
            sub(/;[[:space:]]*$/, "", line)
            if (match(line, /^ALTER DEFAULT PRIVILEGES FOR ROLE [^ ]+/)) {
                emit(substr(line, 35, RLENGTH - 34))
            }
            if (match(line, / (TO|FROM) .*$/)) {
                rest = substr(line, RSTART + 1)
                sub(/^(TO|FROM) /, "", rest)
                emit(rest)
            }
        }
    ' "${SCHEMA_SQL}" | sort -u
}

ensure_roles() {
    local roles missing=() role exists
    roles="$(collect_referenced_roles)"

    if [[ -z "${roles}" ]]; then
        log_info "バックアップの GRANT が参照するロールはありません。"
        return 0
    fi

    while IFS= read -r role; do
        [[ -z "${role}" ]] && continue
        exists="$(psql_q -c "SELECT count(*) FROM pg_roles WHERE rolname = $(sql_literal "${role}");")"
        [[ "${exists}" == "1" ]] || missing+=("${role}")
    done <<<"${roles}"

    log_info "GRANT が参照するロール: $(echo "${roles}" | tr '\n' ' ')"

    if [[ "${#missing[@]}" -eq 0 ]]; then
        return 0
    fi

    if [[ "${CREATE_MISSING_ROLES}" != "true" ]]; then
        log_error "接続先のクラスタに次のロールがありません: ${missing[*]}"
        log_error "このまま戻すと GRANT が失敗し、api（edr_app）が表を読めない DB になります。"
        log_error "ロールを作ってから再実行するか、--create-missing-roles を付けてください"
        log_error "（NOLOGIN で作ります。パスワードは後で ALTER ROLE ... WITH LOGIN PASSWORD で付ける）。"
        die "ロールが足りないので DB に触れずに止めました。"
    fi

    for role in "${missing[@]}"; do
        log_warn "ロールを NOLOGIN で作成します: ${role}（パスワードとログイン許可は後で付けること）"
        # migration 325 の edr_app と同じ属性。権限の昇格を伴う属性は付けない。
        psql_q -c "CREATE ROLE \"$(printf '%s' "${role}" | sed 's/"/""/g')\" NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;" >/dev/null \
            || die "ロールの作成に失敗しました: ${role}"
    done
}

# ---------------------------------------------------------------------------
# 戻し先が空か（TimescaleDB のバックアップは空の DB へ戻す）
# ---------------------------------------------------------------------------
# 拡張に属するもの（timescaledb を入れた直後の DB にある _timescaledb_catalog の
# 表など）は数えない。それ以外の表・ビュー・マテビュー・シーケンスがあれば
# 「空でない」。
count_user_relations() {
    psql_q -c "
        SELECT count(*)
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE c.relkind IN ('r', 'p', 'v', 'm', 'S', 'f')
          AND n.nspname NOT IN ('pg_catalog', 'information_schema')
          AND n.nspname NOT LIKE 'pg_toast%'
          AND n.nspname NOT LIKE 'pg_temp%'
          AND NOT EXISTS (SELECT 1 FROM pg_depend d
                          WHERE d.classid = 'pg_class'::regclass AND d.objid = c.oid
                            AND d.deptype = 'e');"
}

check_target_empty() {
    [[ "${HAS_TIMESCALE}" == "true" ]] || return 0
    [[ "${RECREATE_DB}" == "true" ]] && return 0

    local n
    n="$(count_user_relations)"
    if [[ "${n}" -ne 0 ]]; then
        log_error "戻し先の DB に表などが ${n} 件あります。TimescaleDB のバックアップは空の DB へ戻す必要があります。"
        log_error "中身のある DB へ --clean で戻すと、拡張のカタログが重複して失敗し、表のデータだけが消えます。"
        log_error "DB を作り直してよければ --recreate-db を付けて再実行してください（DROP DATABASE ... WITH (FORCE)）。"
        die "戻し先が空でないので DB に触れずに止めました。"
    fi
    log_info "戻し先の DB は空です。"
}

# DATABASE_URL の DB 名だけを postgres に替えた URL（DROP/CREATE DATABASE 用）
maintenance_url() {
    local body="${DATABASE_URL%%\?*}" query=""
    case "${DATABASE_URL}" in *\?*) query="?${DATABASE_URL#*\?}" ;; esac
    echo "${body%/*}/postgres${query}"
}

recreate_database() {
    [[ "${RECREATE_DB}" == "true" ]] || return 0

    local db admin
    db="$(psql_q -c "SELECT current_database();")"
    admin="$(maintenance_url)"
    [[ "${db}" != "postgres" ]] || die "postgres（保守用の DB）は作り直せません。"

    log_warn "DB を作り直します: ${db}（接続中のセッションは切られます）"
    local qdb
    qdb="\"$(printf '%s' "${db}" | sed 's/"/""/g')\""
    psql --no-password --no-psqlrc -X -q -v ON_ERROR_STOP=1 --dbname="${admin}" \
        -c "DROP DATABASE IF EXISTS ${qdb} WITH (FORCE);" \
        -c "CREATE DATABASE ${qdb};" \
        || die "DB の作り直しに失敗しました: ${db}"
    log_info "DB を作り直しました: ${db}"
}

# ---------------------------------------------------------------------------
# 既存 DB の確認プロンプト
# ---------------------------------------------------------------------------
confirm_restore() {
    parse_database_url

    log_warn "=========================================="
    log_warn "警告: 既存のデータベースにリストアします"
    log_warn "  データベース : ${DB_NAME}"
    log_warn "  ホスト       : ${DB_HOST}:${DB_PORT}"
    log_warn "  ユーザー     : ${DB_USER}"
    log_warn "  バックアップ : ${BACKUP_SOURCE}"
    log_warn "=========================================="

    if [[ "${RECREATE_DB}" == "true" ]]; then
        log_warn "  --recreate-db: DB を DROP して作り直します（中身はすべて消えます）"
        log_warn "=========================================="
    fi

    if [[ "${FORCE}" == "true" ]]; then
        log_info "--force フラグが指定されているため、自動的に続行します。"
        return 0
    fi

    echo ""
    read -r -p "本当に続行しますか？ [yes/N]: " answer
    case "${answer}" in
        yes|YES) log_info "ユーザーが承認しました。続行します。" ;;
        *)        die "ユーザーによってキャンセルされました。" ;;
    esac
}

# ---------------------------------------------------------------------------
# TimescaleDB の復元モード（公式の手順: pre_restore → pg_restore → post_restore）
# ---------------------------------------------------------------------------
timescale_pre_restore() {
    [[ "${HAS_TIMESCALE}" == "true" ]] || return 0

    log_info "TimescaleDB: 拡張を用意して timescaledb_pre_restore() を実行中..."
    psql_q -c "CREATE EXTENSION IF NOT EXISTS timescaledb;" >/dev/null \
        || die "timescaledb 拡張を作れません。接続先に TimescaleDB が入っているか確かめてください。"
    # 先に印を立てる: pre_restore が途中で落ちても post_restore で戻す。
    TIMESCALE_PRE_RESTORED=true
    psql_q -c "SELECT timescaledb_pre_restore();" >/dev/null \
        || die "timescaledb_pre_restore() に失敗しました。"
}

# ---------------------------------------------------------------------------
# pg_restore 実行
# ---------------------------------------------------------------------------
run_pg_restore() {
    local log_file="${WORK_DIR}/pg_restore.log"

    log_info "pg_restore を実行中..."

    # --no-privileges は付けない。api は edr_app で接続し、その権限は
    # migration 325/327/329 の GRANT（表・シーケンス・hypertable・連続集計・
    # ALTER DEFAULT PRIVILEGES）でしか付かない。GRANT を捨てて戻すと、
    # migration は「適用済み」なので二度と流れず、権限は戻らない。
    # --no-owner は残す: 所有者は接続したロール（= DB の所有者）になる。
    local rc=0
    set +e
    pg_restore \
        --no-password \
        --clean \
        --if-exists \
        --no-owner \
        --dbname="${DATABASE_URL}" \
        --verbose \
        "${DUMP_FILE}" 2>&1 | tee "${log_file}" | while IFS= read -r line; do
            log_info "pg_restore: ${line}"
        done
    rc="${PIPESTATUS[0]}"
    set -e

    if [[ "${rc}" -ne 0 ]]; then
        log_error "pg_restore が終了コード ${rc} で終わりました。出たエラー（無ければ末尾 10 行）:"
        # grep が 0 件でも set -e で落ちないこと。壊れたアーカイブでは
        # "pg_restore: out of memory" のように error: の付かない 1 行で終わる
        # ことがある（実測）。そのときも exit 2 を返す。
        local errors
        errors="$(grep -E 'error:|ERROR:|errors ignored' "${log_file}" | head -50 || true)"
        [[ -n "${errors}" ]] || errors="$(tail -n 10 "${log_file}" || true)"
        while IFS= read -r line; do
            log_error "  ${line}"
        done <<<"${errors}"
        log_error "DB は途中まで戻った状態です。原因を直してから、もう一度このスクリプトを流してください。"
        exit 2
    fi

    log_info "pg_restore 完了（エラー 0 件）。"
}

# ---------------------------------------------------------------------------
# 事後の検査: 目録にあるものが本当に戻ったか
# ---------------------------------------------------------------------------
# pg_restore の終了コードだけでは足りない（以前はそれすら見ていなかった）。
# 目録の表がすべて在ること、TimescaleDB の chunk がカタログに繋がっていること、
# バックアップにあった表への GRANT が効いていることを、DB に聞いて確かめる。
sql_literal() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/''/g")"; }

verify_restore() {
    log_info "事後の検査を実行中..."
    local failed=0 line

    # (1) 目録の TABLE がすべて在るか
    #     目録の行: "<id>; <oid> <oid> TABLE <schema> <name> <owner>"
    #     （"TABLE DATA <schema> <name>" はデータの行なので数えない）
    local rows="${WORK_DIR}/values.txt" n_tables
    awk "${AWK_LIT}"' $4 == "TABLE" && $5 != "DATA" && $6 != "" {print "(" lit($5) "," lit($6) ")"}' \
        "${TOC_FILE}" > "${rows}"
    n_tables="$(wc -l < "${rows}" | tr -d ' ')"

    if [[ "${n_tables}" -gt 0 ]]; then
        local missing
        missing="$(psql_values "${rows}" "SELECT s || '.' || n FROM" \
                   "v(s, n) WHERE to_regclass(format('%I.%I', s, n)) IS NULL;")"
        if [[ -n "${missing}" ]]; then
            log_error "目録にある表が戻っていません:"
            head -20 <<<"${missing}" | while IFS= read -r line; do log_error "  ${line}"; done
            failed=1
        else
            log_info "  表: 目録の ${n_tables} 件がすべて在ります。"
        fi
    fi

    # (2) TimescaleDB: 復元モードが解けていて、目録の chunk がすべて hypertable に
    #     繋がっているか。pre_restore 無しで戻すと、chunk の表は作られても
    #     hypertable のカタログと結びつかず、COPY が「could not find hypertable」で
    #     落ちる（= 以前の黙った欠落）。カタログの表の形は版で変わるので
    #     （2.32 は chunk.relid、古い版は schema_name/table_name）、公開ビュー
    #     timescaledb_information.chunks で聞く。
    if [[ "${HAS_TIMESCALE}" == "true" ]]; then
        local n_chunks_toc unattached n_hyper restoring
        awk "${AWK_LIT}"' $4 == "TABLE" && $5 == "_timescaledb_internal" && $6 ~ /^_hyper_[0-9]+_[0-9]+_chunk$/ {print "(" lit($6) ")"}' \
            "${TOC_FILE}" > "${rows}"
        n_chunks_toc="$(wc -l < "${rows}" | tr -d ' ')"

        restoring="$(psql_q -c "SELECT coalesce(current_setting('timescaledb.restoring', true), 'off');")"
        n_hyper="$(psql_q -c "SELECT count(*) FROM timescaledb_information.hypertables;")"
        if [[ "${restoring}" == "on" ]]; then
            log_error "  TimescaleDB が復元モード（timescaledb.restoring=on）のままです。"
            failed=1
        fi
        if [[ "${n_chunks_toc}" -gt 0 ]]; then
            unattached="$(psql_values "${rows}" "SELECT n FROM" \
                          "v(n) EXCEPT SELECT chunk_name::text FROM timescaledb_information.chunks
                                WHERE chunk_schema = '_timescaledb_internal';")"
            if [[ -n "${unattached}" ]]; then
                log_error "  TimescaleDB: hypertable に繋がっていない chunk があります:"
                head -20 <<<"${unattached}" | while IFS= read -r line; do log_error "    ${line}"; done
                failed=1
            fi
        fi
        if [[ "${failed}" -eq 0 ]]; then
            log_info "  TimescaleDB: hypertable ${n_hyper} 件 / 目録の chunk ${n_chunks_toc} 件がすべて hypertable に繋がっています。"
        fi
    fi

    # (3) バックアップにあった表・ビューへの GRANT が効いているか
    #     "GRANT SELECT,INSERT ON TABLE public.alerts TO edr_app;" を拾い、
    #     各（表, ロール, 最初の権限）を has_table_privilege で聞く。
    local grants n_grants
    sed -nE 's/^GRANT ([A-Z]+)[A-Z, ]* ON TABLE (.+) TO (.+);$/\1\t\2\t\3/p' "${SCHEMA_SQL}" \
        | awk -F '\t' "${AWK_LIT}"'
            {
                priv = $1; obj = $2; roles = $3
                sub(/ WITH GRANT OPTION$/, "", roles)
                # has_table_privilege は ALL を受けない。ALL なら SELECT で代表させる。
                if (priv == "ALL") priv = "SELECT"
                n = split(roles, parts, /,/)
                for (i = 1; i <= n; i++) {
                    r = parts[i]; gsub(/^ +| +$/, "", r)
                    if (r ~ /^".*"$/) { r = substr(r, 2, length(r) - 2); gsub(/""/, "\"", r) }
                    if (r == "" || r == "PUBLIC") continue
                    print "(" lit(r) "," lit(obj) "," lit(priv) ")"
                }
            }' > "${rows}"
    n_grants="$(wc -l < "${rows}" | tr -d ' ')"

    if [[ "${n_grants}" -gt 0 ]]; then
        grants="$(psql_values "${rows}" "SELECT r || ' ' || p || ' ' || o FROM" \
                  "v(r, o, p) WHERE NOT has_table_privilege(r, o, p);")"
        if [[ -n "${grants}" ]]; then
            log_error "  バックアップにあった GRANT が効いていません:"
            head -20 <<<"${grants}" | while IFS= read -r line; do log_error "    ${line}"; done
            failed=1
        else
            log_info "  権限: バックアップの表への GRANT ${n_grants} 件がすべて効いています。"
        fi
    fi

    if [[ "${failed}" -ne 0 ]]; then
        log_error "事後の検査で欠けが見つかりました。リストアは完了していません。"
        exit 3
    fi
    log_info "事後の検査OK。"
}

# ---------------------------------------------------------------------------
# メイン処理
# ---------------------------------------------------------------------------
main() {
    log_info "=========================================="
    log_info "EDR Platform PostgreSQL リストア開始"
    log_info "=========================================="

    check_prerequisites

    mkdir -p "${BACKUP_DIR}"
    WORK_DIR="$(mktemp -d "${BACKUP_DIR%/}/restore.XXXXXX")"

    local local_backup_file=""

    # ソースに応じてダウンロードまたはローカルファイルを使用
    case "${BACKUP_SOURCE}" in
        s3://*)
            local_backup_file="$(download_from_s3 "${BACKUP_SOURCE}" "${WORK_DIR}")"
            ;;
        gs://*)
            local_backup_file="$(download_from_gcs "${BACKUP_SOURCE}" "${WORK_DIR}")"
            ;;
        *)
            local_backup_file="${BACKUP_SOURCE}"
            [[ -f "${local_backup_file}" ]] \
                || die "バックアップファイルが見つかりません: ${local_backup_file}"
            ;;
    esac

    # ここまでと、次の 2 つは DB に触れない。壊れたバックアップ・足りないロールは
    # 既存の DB を消す前に止まる。
    verify_checksum "${local_backup_file}"
    prepare_dump "${local_backup_file}"

    psql_q -c "SELECT 1;" >/dev/null || die "DATABASE_URL に接続できません。"
    ensure_roles
    check_target_empty

    confirm_restore

    recreate_database
    timescale_pre_restore
    run_pg_restore

    # 検査の前に復元モードを解く（検査は通常の状態の DB を見る）。
    if [[ "${TIMESCALE_PRE_RESTORED}" == "true" ]]; then
        log_info "timescaledb_post_restore() を実行中..."
        psql_q -c "SELECT timescaledb_post_restore();" >/dev/null \
            || { log_error "timescaledb_post_restore() に失敗しました。"; exit 3; }
        TIMESCALE_PRE_RESTORED=false
    fi

    verify_restore

    log_info "=========================================="
    log_info "リストア正常完了"
    log_info "  ソース     : ${BACKUP_SOURCE}"
    log_info "=========================================="
}

main "$@"
