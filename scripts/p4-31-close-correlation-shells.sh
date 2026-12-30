#!/usr/bin/env bash
# p4-31-close-correlation-shells.sh — 構成アラートがすべて閉じられた相関インシデントを
# 戻せる形で閉じる（負債台帳 P4-31 の「既存の開いたままの分」）。
#
# 検証 EC2 の上で動かす（手元からは scripts/verify-ec2.sh --script で送る）。
#
#	p4-31-close-correlation-shells.sh                 判定だけ（既定。何も書かない）
#	p4-31-close-correlation-shells.sh --apply         控えを取ってから閉じる
#	p4-31-close-correlation-shells.sh --undo <控え>   控えの値へ戻し、印を説明欄から外す
#
# ★**対象の条件**（すべて満たすもの）:
#
#	題名が '[相関]'                                   相関エンジンが立てたもの
#	status = 'open'                                   'investigating' は人が触っているので除く
#	assigned_to IS NULL                               担当者が付いているものも除く
#	created_at < $CUTOFF（既定 2026-12-08）            これから立つものは対象にしない
#	紐付いたアラートに、閉じていないものが 1 件も無い   ClosedSQL = resolved / auto_resolved /
#	                                                  false_positive / closed
#
# 構成アラートがすべて閉じられている＝人（または 2026-11-24 の一括クローズ）が
# 中身を見終えている。インシデントだけが重大度 9-10 のまま開いているのは、
# 旧式の重大度（`6 + 技術数`）で StaleIncidentCloser の対象外になっていたため。
#
# 閉じ方は StaleIncidentCloser と同じ（status='closed'・resolved_at・説明欄へ追記）。
# **'resolved' にはしない** —— 人が対応して解決したという記録に混ぜない。
#
# ★**戻し方**: --apply は書く前に対象の (id, status, severity, updated_at, resolved_at) を
# CSV に控える（$BACKUP_DIR）。--undo はその値へ戻し、説明欄の印の行だけを外す。
# インシデントには状態の履歴表が無いので、**この控えが唯一の戻し鍵**である。
set -euo pipefail

MODE=dry
UNDO_FILE=
case "${1:-}" in
  --apply) MODE=apply ;;
  --undo) MODE=undo; UNDO_FILE="${2:?--undo には控えの CSV を渡してください}" ;;
  ""|--dry-run) MODE=dry ;;
  *) echo "使い方: $0 [--dry-run|--apply|--undo <控え.csv>]" >&2; exit 2 ;;
esac

CUTOFF="${CUTOFF:-2026-12-08}"
BACKUP_DIR="${BACKUP_DIR:-$HOME/edr-platform/backups}"
MARK='[一括クローズ P4-31]'
PG=(docker exec -i "${PG_CONTAINER:-kizashi-postgres}" psql -U edr_app -d edrplatform -v ON_ERROR_STOP=1 -P pager=off)

TARGET="
  i.title LIKE '[相関]%'
  AND i.status = 'open'
  AND i.assigned_to IS NULL
  AND i.created_at < '${CUTOFF}'::date
  AND NOT EXISTS (
        SELECT 1 FROM incident_alerts ia
        JOIN alerts a ON a.id = ia.alert_id::uuid
       WHERE ia.incident_id = i.id
         AND a.status NOT IN ('resolved','auto_resolved','false_positive','closed'))"

summary() {
  "${PG[@]}" -c "SET app.tenant_id='system';
    SELECT 'target' AS what, i.severity, count(*) FROM incidents i WHERE ${TARGET} GROUP BY 2
    UNION ALL
    SELECT 'open_corr_total', i.severity, count(*) FROM incidents i
     WHERE i.title LIKE '[相関]%' AND i.status NOT IN ('resolved','closed') GROUP BY 2
    ORDER BY 1, 2;"
}

case "$MODE" in
dry)
  echo "## 判定だけ（書き込みなし）。CUTOFF=${CUTOFF}"
  summary
  ;;
apply)
  mkdir -p "$BACKUP_DIR"
  ts=$(date -u +%Y%m%dT%H%M%SZ)
  out="$BACKUP_DIR/p4-31-incidents-$ts.csv"
  # 控えを取るのと閉じるのを 1 つのトランザクションにする。控えだけ取れて
  # 閉じる前に別の走行が状態を変えると、控えが実際に変えた行と食い違う。
  # 失敗したら控えを消す。半端な控え（psql のエラー前の行だけ）を残すと、
  # 後から --undo に渡されて「戻したつもり」になる。
  trap 'rm -f "$out" "$out.tmp"; echo "失敗しました。何も閉じていません（トランザクションごと戻ります）" >&2' ERR
  "${PG[@]}" -q >"$out" <<SQL
SET app.tenant_id='system';
BEGIN;
CREATE TEMP TABLE p431 ON COMMIT DROP AS
  SELECT i.id, i.status, i.severity, i.updated_at, i.resolved_at FROM incidents i WHERE ${TARGET};
\copy (SELECT * FROM p431 ORDER BY id) TO STDOUT WITH CSV HEADER
UPDATE incidents i
   SET status      = 'closed',
       resolved_at = COALESCE(i.resolved_at, NOW()),
       description = COALESCE(i.description, '') || E'\n\n${MARK} ' || to_char(NOW(), 'YYYY-MM-DD HH24:MI:SS') ||
                     ': 構成アラートがすべて閉じられているため閉じました。旧式の重大度（6 + 技術数）で自動クローズの対象外になっていた分です。戻し方は scripts/p4-31-close-correlation-shells.sh --undo。',
       updated_at  = NOW()
  FROM p431 WHERE i.id = p431.id;
COMMIT;
SQL
  # psql の SET / BEGIN / UPDATE / COMMIT の行が CSV に混ざるので落とす。
  grep -vE '^(SET|BEGIN|SELECT [0-9]+|COPY [0-9]+|UPDATE [0-9]+|COMMIT)$' "$out" >"$out.tmp" && mv "$out.tmp" "$out"
  trap - ERR
  n=$(($(wc -l <"$out") - 1))
  echo "閉じました: ${n} 件。控え: $out"
  echo "戻すとき: $0 --undo $out"
  ;;
undo)
  [ -s "$UNDO_FILE" ] || { echo "控えが読めません: $UNDO_FILE" >&2; exit 2; }
  {
    echo "SET app.tenant_id='system';"
    echo "BEGIN;"
    echo "CREATE TEMP TABLE p431 (id uuid, status text, severity int, updated_at timestamptz, resolved_at timestamptz) ON COMMIT DROP;"
    echo "\\copy p431 FROM STDIN WITH CSV HEADER"
    cat "$UNDO_FILE"
    echo '\.'
    cat <<SQL
UPDATE incidents i
   SET status      = p431.status,
       severity    = p431.severity,
       updated_at  = p431.updated_at,
       resolved_at = p431.resolved_at,
       -- 印の行だけを外す。元が NULL なら追記で '' になっているので NULL へ戻す
       -- （相関インシデントは説明を必ず持つので、元が '' だった行は無い）。
       description = NULLIF(regexp_replace(i.description, E'\n\n\\\\[一括クローズ P4-31\\\\][^\n]*', '', 'g'), '')
  FROM p431 WHERE i.id = p431.id;
COMMIT;
SQL
  } | "${PG[@]}" -q
  echo "戻しました（$UNDO_FILE）"
  ;;
esac
