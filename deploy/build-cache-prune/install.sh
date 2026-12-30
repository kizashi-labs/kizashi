#!/usr/bin/env bash
# install.sh — ビルドキャッシュを 1 日 1 回剪定する systemd タイマーを入れる。
#
# ★**手で入っていた cron を置き換えるもの。** 検証 EC2 の ubuntu の crontab には
# `0 4 * * * docker builder prune -af --filter until=48h` が入っていた。両方
# 走らせても害は無いが（後の方は何も見つけない）、**同じ主体が意図より多く流す**
# 形になるので（CLAUDE.md「印は『何回触ったか』を見ていない」）、入れる前に
# 見つけて止める。残したまま入れたいときだけ ALLOW_LEGACY_CRON=1 を付ける。
#
# 使い方（compose を動かすホストで、root で）:
#   sudo deploy/build-cache-prune/install.sh <作業ツリー> [持ち主]
#   例: sudo deploy/build-cache-prune/install.sh /home/ubuntu/edr-platform ubuntu
#
# 持ち主を省くと作業ツリーの持ち主で動かす。持ち主は docker を使え（docker グループ）、
# edr-change を打てること。
#
# 入れるもの:
#   /usr/local/lib/edr/build-cache-prune.sh                      本体（scripts/ の写し）
#   /etc/systemd/system/edr-build-cache-prune.{service,timer}
#   /etc/systemd/system/edr-build-cache-prune.service.d/repo.conf 作業ツリー・持ち主
#
# **textfile の置き場所は drift-check と同じ /var/lib/edr-drift。** node-exporter が
# そこを読む設定は既に compose 側にあるので、こちらでは compose を触らない
# （`--collector.textfile.directory=/host/var/lib/edr-drift`）。
# **drift-check の install.sh を先に流しておくこと**（置き場所を作るのはあちら）。
#
# 作業ツリーのスクリプトを直接指さないのは、ツリーが別の枝に切り替わるとタイマーが
# 黙って消えた・古い版を指すようになるため（deploy/drift-check と同じ）。
# 道具を直したら、もう一度これを流して写し直す。
#
# **入れた直後に 1 回走らせるのは list（消さない）だけ。** 入れた人が意図していない
# 剪定を、入れた瞬間に打たないため。本番の apply は timer の初回に任せる。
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
# 持ち主が docker を使えなければ、毎週黙って「読めない」になる。いま止める。
runuser -u "$OWNER" -- docker version --format '{{.Server.Version}}' >/dev/null || { echo "$OWNER は docker を使えません（docker グループに入れてください）" >&2; exit 1; }
# textfile の置き場所は drift-check が作る。無ければ指標がどこにも出ない。
[ -d "$OUT_DIR" ] || { echo "$OUT_DIR がありません。先に deploy/drift-check/install.sh を流してください" >&2; exit 1; }

# 手で入っていた日次 cron が残っていないか。両方走ると二重に流れる。
legacy=$(crontab -l -u "$OWNER" 2>/dev/null | grep -nE '^[^#].*builder[[:space:]]+prune' || true)
if [ -n "$legacy" ] && [ "${ALLOW_LEGACY_CRON:-0}" != 1 ]; then
  cat >&2 <<MSG
$OWNER の crontab に、手で入れたビルドキャッシュの剪定が残っています:
$legacy
この行を外してから入れ直してください（置き換えるものなので、両方は要りません）:
  crontab -u $OWNER -e      # 上の行を消す
記録（~/docker-prune.log）は残しておくと経緯が辿れます。
残したまま入れるなら ALLOW_LEGACY_CRON=1 を付けてください。
MSG
  exit 3
fi

install -D -m 0755 "$repo/scripts/build-cache-prune.sh" /usr/local/lib/edr/build-cache-prune.sh
install -m 0644 "$here/edr-build-cache-prune.service" /etc/systemd/system/edr-build-cache-prune.service
install -m 0644 "$here/edr-build-cache-prune.timer" /etc/systemd/system/edr-build-cache-prune.timer
mkdir -p /etc/systemd/system/edr-build-cache-prune.service.d
cat > /etc/systemd/system/edr-build-cache-prune.service.d/repo.conf <<CONF
# deploy/build-cache-prune/install.sh が書いた（$(date -u +%FT%TZ)）
[Service]
User=$OWNER
Environment=EDR_REPO=$REPO
Environment=EDR_BUILD_CACHE_OUT=$OUT_DIR/edr_build_cache.prom
CONF
systemctl daemon-reload
systemctl enable --now edr-build-cache-prune.timer

# 入れた確認は list で。指標の系列もこれで立つ（警報が「系列なし」で黙らない）。
echo "--- list（消しません）"
runuser -u "$OWNER" -- env EDR_REPO="$REPO" EDR_BUILD_CACHE_OUT="$OUT_DIR/edr_build_cache.prom" \
  bash /usr/local/lib/edr/build-cache-prune.sh list
echo "--- 指標"
cat "$OUT_DIR/edr_build_cache.prom"
systemctl list-timers edr-build-cache-prune.timer --no-pager
