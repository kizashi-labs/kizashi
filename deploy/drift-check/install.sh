#!/usr/bin/env bash
# install.sh — 反映状態のずれを 1 時間ごとに測る systemd タイマーを入れる。
#
# 使い方（compose を動かすホストで、root で）:
#   sudo deploy/drift-check/install.sh <作業ツリー> [持ち主]
#   例: sudo deploy/drift-check/install.sh /home/ubuntu/edr-platform ubuntu
#
# 持ち主を省くと作業ツリーの持ち主で動かす。持ち主は docker を使え（docker グループ）、
# 作業ツリーで git fetch できること。
#
# 入れるもの:
#   /usr/local/lib/edr/{drift-textfile,config-drift,service-build-drift,bind-mount-drift,agent-rest-auth-drift,audit-textfile,
#                       dist-reconcile-textfile,dist-alert-reconcile}.sh  本体（scripts/ の写し）
#   /etc/systemd/system/edr-drift-check.{service,timer}
#   /etc/systemd/system/edr-drift-check.service.d/repo.conf                 作業ツリー・持ち主
#   /var/lib/edr-drift/                                                     textfile の置き場所
#
# **node-exporter が /var/lib/edr-drift を読む設定は compose 側にある**
# （`--collector.textfile.directory=/host/var/lib/edr-drift`。ルートを /host に載せている）。
#
# 作業ツリーのスクリプトを直接指さないのは、ツリーが別の枝に切り替わると
# タイマーが黙って消えた・古い版を指すようになるため（deploy/geoip と同じ）。
# 道具を直したら、もう一度これを流して写し直す。
set -euo pipefail

REPO=${1:?usage: install.sh <作業ツリー> [持ち主]}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
OUT_DIR=/var/lib/edr-drift
[ "$(id -u)" -eq 0 ] || { echo "root で実行してください" >&2; exit 1; }
[[ "$REPO" = /* ]] || { echo "作業ツリーは絶対パスで: $REPO" >&2; exit 1; }
[ -f "$REPO/docker-compose.yml" ] || { echo "作業ツリーではありません（docker-compose.yml が無い）: $REPO" >&2; exit 1; }
OWNER=${2:-$(stat -c %U "$REPO")}
id "$OWNER" >/dev/null
# 持ち主が docker を使えなければ、毎時黙って「読めない」になる。いま止める。
runuser -u "$OWNER" -- docker version --format '{{.Server.Version}}' >/dev/null || { echo "$OWNER は docker を使えません（docker グループに入れてください）" >&2; exit 1; }

install -d -o "$OWNER" -g "$(id -gn "$OWNER")" -m 0755 "$OUT_DIR"
for s in drift-textfile.sh config-drift.sh service-build-drift.sh bind-mount-drift.sh agent-rest-auth-drift.sh audit-textfile.sh \
         dist-reconcile-textfile.sh dist-alert-reconcile.sh; do
  install -D -m 0755 "$repo/scripts/$s" "/usr/local/lib/edr/$s"
done
install -m 0644 "$here/edr-drift-check.service" /etc/systemd/system/edr-drift-check.service
install -m 0644 "$here/edr-drift-check.timer" /etc/systemd/system/edr-drift-check.timer
mkdir -p /etc/systemd/system/edr-drift-check.service.d
cat > /etc/systemd/system/edr-drift-check.service.d/repo.conf <<CONF
# deploy/drift-check/install.sh が書いた（$(date -u +%FT%TZ)）
[Service]
User=$OWNER
Environment=EDR_REPO=$REPO
Environment=EDR_DRIFT_OUT=$OUT_DIR/edr_drift.prom
CONF
systemctl daemon-reload
systemctl enable --now edr-drift-check.timer
systemctl start edr-drift-check.service
cat "$OUT_DIR/edr_drift.prom"
[ -f "$OUT_DIR/edr_audit.prom" ] && cat "$OUT_DIR/edr_audit.prom"
[ -f "$OUT_DIR/edr_dist_reconcile.prom" ] && cat "$OUT_DIR/edr_dist_reconcile.prom"
systemctl list-timers edr-drift-check.timer --no-pager
