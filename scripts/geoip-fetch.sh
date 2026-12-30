#!/usr/bin/env bash
# geoip-fetch.sh — GeoIP の mmdb（DB-IP Lite）を取ってきて置く。
#
# 使い方（compose を動かすホストで）:
#   scripts/geoip-fetch.sh [置き場所]        # 既定 ./data/geoip（.env の GEOIP_DIR_HOST と合わせる）
#
# 置いたら .env に:
#   GEOIP_CITY_DB=/geoip/dbip-city-lite.mmdb
#   GEOIP_ASN_DB=/geoip/dbip-asn-lite.mmdb
# を書いて api と detection を作り直す（環境変数は起動時に読む）。
# 2 回目からは置き換えるだけでよい。api / detection は 1 時間以内に新しい版を
# 開き直す（internal/geoip の mmdbReloadEvery）。
#
# データ: DB-IP「IP to City Lite」「IP to ASN Lite」。CC BY 4.0 で、商用でも使えるが
# **帰属表示が要る**（"IP Geolocation by DB-IP" と https://db-ip.com へのリンク）。
# 毎月更新されるので、月に 1 回流す。systemd のタイマーは deploy/geoip/install.sh で入る。
#
# 以前は ip-api.com へ平文で IP を送っていた（無料枠は非商用）。mmdb なら IP は外へ出ない。
# 取ってくるのはこのスクリプトだけで、api・detection は外へ問い合わせない。
set -euo pipefail

DEST=${1:-./data/geoip}
mkdir -p "$DEST"
# 一時置き場は置き場所の中に作る。/tmp が別のファイルシステムだと、下の mv が
# 「コピーして消す」になり、読み途中の半端なファイルを api に見せる。
tmp=$(mktemp -d "$DEST/.fetch.XXXXXX")
trap 'rm -rf "$tmp"' EXIT

fetch() { # $1 = city|asn
  local kind=$1 out="$DEST/dbip-$1-lite.mmdb" ym url
  # 当月分がまだ出ていないことがあるので、当月 → 先月の順に試す。
  for ym in "$(date -u +%Y-%m)" "$(date -u -d "$(date -u +%Y-%m-01) -1 month" +%Y-%m 2>/dev/null || date -u -v-1m +%Y-%m)"; do
    url="https://download.db-ip.com/free/dbip-${kind}-lite-${ym}.mmdb.gz"
    if curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/$kind.gz" "$url"; then
      gunzip -c "$tmp/$kind.gz" > "$tmp/$kind.mmdb"
      # mmdb はファイル末尾近くに必ず "\xab\xcd\xefMaxMind.com" の印を持つ。
      # HTML のエラーページなどを mmdb として置かない。
      if ! LC_ALL=C grep -aq 'MaxMind.com' "$tmp/$kind.mmdb"; then
        echo "NG  $url は mmdb ではありませんでした" >&2
        return 1
      fi
      mv -f "$tmp/$kind.mmdb" "$out"   # 置き換えは一発で（読み途中の半端なファイルを見せない）
      echo "OK  $out  ($ym, $(wc -c < "$out") bytes)"
      return 0
    fi
  done
  echo "NG  dbip-${kind}-lite を取れませんでした" >&2
  return 1
}

fetch city
fetch asn || echo "    ASN（ISP・組織名）は無くても国・都市は引けます" >&2
echo "帰属表示: IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"
