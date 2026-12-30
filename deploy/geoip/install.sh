#!/usr/bin/env bash
# install.sh — GeoIP の mmdb を月に 1 回取り直す systemd タイマーを入れる。
#
# 使い方（compose を動かすホストで、root で）:
#   sudo deploy/geoip/install.sh <置き場所> [持ち主]
#   例: sudo deploy/geoip/install.sh /home/ubuntu/edr-platform/data/geoip ubuntu
#
# 置き場所は .env の GEOIP_DIR_HOST と同じ場所（compose が /geoip に載せる）。
# 持ち主を省くと置き場所の今の持ち主で動かす。
#
# 入れるもの:
#   /usr/local/lib/edr/geoip-fetch.sh                       取ってくる本体（scripts/geoip-fetch.sh の写し）
#   /etc/systemd/system/edr-geoip-fetch.{service,timer}
#   /etc/systemd/system/edr-geoip-fetch.service.d/dest.conf 置き場所と持ち主
#
# 作業ツリーのスクリプトを直接指さないのは、ツリーが別の枝に切り替わると
# タイマーが黙って消えた・古い版を指すようになるため。
set -euo pipefail

DEST=${1:?usage: install.sh <置き場所> [持ち主]}
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
[ "$(id -u)" -eq 0 ] || { echo "root で実行してください" >&2; exit 1; }
[[ "$DEST" = /* ]] || { echo "置き場所は絶対パスで: $DEST" >&2; exit 1; }
if [ -d "$DEST" ]; then
  OWNER=${2:-$(stat -c %U "$DEST")}
  id "$OWNER" >/dev/null
else
  # 無ければ持ち主のものとして作る。root で mkdir すると root のものになり、
  # 持ち主で動くサービスが一時置き場（.fetch.XXXXXX）を作れずに毎月失敗する。
  OWNER=${2:-root}
  id "$OWNER" >/dev/null
  install -d -o "$OWNER" -g "$(id -gn "$OWNER")" -m 0755 "$DEST"
fi
# 既にある置き場所でも、持ち主が書けなければ入れない（毎月黙って失敗するより、いま止まる方がよい）。
runuser -u "$OWNER" -- test -w "$DEST" || { echo "$OWNER は $DEST に書けません（持ち主か権限を直してください）" >&2; exit 1; }

install -D -m 0755 "$repo/scripts/geoip-fetch.sh" /usr/local/lib/edr/geoip-fetch.sh
install -m 0644 "$here/edr-geoip-fetch.service" /etc/systemd/system/edr-geoip-fetch.service
install -m 0644 "$here/edr-geoip-fetch.timer" /etc/systemd/system/edr-geoip-fetch.timer
mkdir -p /etc/systemd/system/edr-geoip-fetch.service.d
cat > /etc/systemd/system/edr-geoip-fetch.service.d/dest.conf <<EOF
# deploy/geoip/install.sh が書いた（$(date -u +%FT%TZ)）
[Service]
User=$OWNER
Environment=GEOIP_DEST=$DEST
ReadWritePaths=$DEST
EOF
systemctl daemon-reload
systemctl enable --now edr-geoip-fetch.timer
systemctl list-timers edr-geoip-fetch.timer --no-pager
echo "今すぐ取るなら: sudo systemctl start edr-geoip-fetch.service && journalctl -u edr-geoip-fetch -n 20"
