#!/usr/bin/env bash
# =============================================================================
# go test -exec 用: パッケージごとに DB を複製してから試験バイナリを走らせる
# =============================================================================
#
# **なぜ要るか（負債台帳 P4-37）。** CI は migration 済みの DB を 1 つ作り、
# 全パッケージに同じ TEST_DATABASE_URL を渡して `-p=2` で 2 パッケージ同時に
# 走らせていた。表全体を数える検査（`internal/store` の
# `TestAlertsOfGoneAgentsAreHiddenFromListAndStats` の `AlertStats` など）は、
# 隣のパッケージが同じ表に書くと数が動いて**偽の赤**になる。
#
# ここでは試験バイナリ 1 本（＝ 1 パッケージ）ごとに
#
#	CREATE DATABASE <元>_p<パッケージの指紋>_<pid> TEMPLATE <元>
#
# を作り、TEST_DATABASE_URL / DATABASE_URL / TEST_DB_URL のうち元の URL と
# **同じ値のもの**をその複製へ差し替えてから走らせ、終わったら消す。
# 試験コード（TEST_DATABASE_URL を直に読む所が 150 か所以上ある）には
# 1 行も触らずに済む。
#
# 使い方:
#
#	scripts/go-test-pkgdb.sh seal <URL>       # 元の DB を「鋳型専用」にする（1 回）
#	go test -exec "$PWD/../scripts/go-test-pkgdb.sh" ./...
#
# ★**元の DB は seal して接続を断つ。** `CREATE DATABASE … TEMPLATE` は、元に
# 他の接続が 1 本でもあると `source database "…" is being accessed by other
# users` で断る。timescaledb の背景ワーカーは拡張の入った DB へ自分から
# つなぎに来るので、接続を許したままでは複製が当てにならない
# （ci-selfhosted.yml の鋳型が `ALLOW_CONNECTIONS false` にしているのと同じ理由）。
# seal の副作用として、**元の DB へ直につなぐ試験は「接続できない」で落ちる** ——
# 共有 DB へ黙って戻る経路を残さないための、意図した挙動である。
#
# ★**複製に失敗したら、共有 DB へ黙って戻らずに落とす。** 戻すと、分離が
# 外れたことが「たまに偽の赤が出る」以外の形では見えなくなる（この台帳項目が
# 直そうとしている状態そのもの）。
#
# 環境変数:
#	PKGDB_ADMIN_URL   CREATE/DROP を打つ接続。既定は元の URL の DB 名を
#	                  `postgres` に替えたもの
#	PKGDB_DISABLE=1   複製せずにそのまま走らせる（比較の実測用）
#	PKGDB_KEEP=1      終わっても複製を消さない（調べる用）
# =============================================================================
set -uo pipefail

die() { echo "go-test-pkgdb: $*" >&2; exit 2; }

# URL を「DB 名より前」「DB 名」「? 以降」に割る。
# postgres://u:p@h:5432/db?sslmode=disable → prefix=postgres://u:p@h:5432 db=db query=?sslmode=disable
split_url() {
  local url="$1" rest
  _query=""
  case "$url" in *\?*) _query="?${url#*\?}"; url="${url%%\?*}" ;; esac
  rest="${url#*://}"
  case "$rest" in */*) ;; *) return 1 ;; esac
  _prefix="${url%/*}"
  _db="${url##*/}"
  [ -n "$_db" ]
}

admin_url_for() {
  if [ -n "${PKGDB_ADMIN_URL:-}" ]; then echo "$PKGDB_ADMIN_URL"; return; fi
  echo "${_prefix}/postgres${_query}"
}

psql_admin() { psql "$1" -v ON_ERROR_STOP=1 -qtAX -c "$2"; }

# ---------------------------------------------------------------- seal
if [ "${1:-}" = "seal" ]; then
  url="${2:-${TEST_DATABASE_URL:-}}"
  [ -n "$url" ] || die "seal: URL がありません"
  split_url "$url" || die "seal: URL を読めません"
  admin="$(admin_url_for)"
  psql_admin "$admin" "ALTER DATABASE \"$_db\" WITH ALLOW_CONNECTIONS false" >/dev/null \
    || die "seal: $_db の接続を止められません"
  psql_admin "$admin" "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity
                       WHERE datname = '$_db' AND pid <> pg_backend_pid()" >/dev/null || true
  echo "go-test-pkgdb: $_db を鋳型専用にしました（以後は複製だけがつながる）"
  exit 0
fi

# ---------------------------------------------------------------- exec
[ $# -ge 1 ] || die "使い方: go test -exec $0 …"
bin="$1"; shift

base_url="${TEST_DATABASE_URL:-${DATABASE_URL:-}}"
if [ -z "$base_url" ] || [ "${PKGDB_DISABLE:-}" = "1" ]; then
  exec "$bin" "$@"
fi
split_url "$base_url" || die "TEST_DATABASE_URL を読めません"
base_db="$_db"
admin="$(admin_url_for)"

# go test は試験バイナリをパッケージのディレクトリで走らせる。名前（store.test）
# はパッケージ間で衝突し得るので、ディレクトリから指紋を取る。
fp="$(printf %s "$PWD" | sha256sum | cut -c1-10)"
clone="${base_db}_p${fp}_$$"
[ ${#clone} -le 63 ] || die "複製の名前が 63 文字を超えます: $clone"
clone_url="${_prefix}/${clone}${_query}"

created=0
cleanup() {
  [ "$created" = 1 ] || return 0
  if [ "${PKGDB_KEEP:-}" = "1" ]; then
    echo "go-test-pkgdb: 複製 $clone を残しました（PKGDB_KEEP=1）" >&2
    return 0
  fi
  psql_admin "$admin" "DROP DATABASE IF EXISTS \"$clone\" WITH (FORCE)" >/dev/null 2>&1 \
    || echo "go-test-pkgdb: 複製 $clone を消せませんでした" >&2
}
trap cleanup EXIT

# 鋳型からの複製は、他の複製と同時に打っても通る（元へつなぐわけではない）。
# 元に接続が残っているときだけ断られるので、そのときは少し待ってから落とす。
err=""
t0="${EPOCHREALTIME/./}"
for i in 1 2 3 4 5; do
  if err="$(psql_admin "$admin" "CREATE DATABASE \"$clone\" TEMPLATE \"$base_db\"" 2>&1)"; then
    created=1; break
  fi
  case "$err" in *"being accessed by other users"*) sleep "$i" ;; *) break ;; esac
done
if [ "$created" != 1 ]; then
  echo "go-test-pkgdb: $base_db から $clone を作れませんでした:" >&2
  echo "$err" >&2
  case "$err" in *"being accessed by other users"*)
    echo "go-test-pkgdb: 元の DB に接続が残っています。先に '$0 seal' を打ってください" >&2 ;;
  esac
  exit 2
fi
# 費用を見えるようにする（複製はパッケージ数だけ打つので、遅ければ CI 時間に効く）
echo "go-test-pkgdb: $(date -u +%H:%M:%S) ${PWD##*/server/} → $clone（$(( (${EPOCHREALTIME/./} - t0) / 1000 )) ms）" >&2

for v in TEST_DATABASE_URL DATABASE_URL TEST_DB_URL; do
  if [ "${!v:-}" = "$base_url" ]; then export "$v=$clone_url"; fi
done

# exec しない: 終わった後に複製を消すため。シグナルは子へ渡す。
"$bin" "$@" &
child=$!
trap 'kill -TERM "$child" 2>/dev/null' TERM INT
wait "$child"; rc=$?
# シグナルで wait が早く戻ったときは、子の本当の終わりを待つ
if kill -0 "$child" 2>/dev/null; then wait "$child"; rc=$?; fi
exit "$rc"
