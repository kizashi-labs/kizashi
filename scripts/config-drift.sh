#!/usr/bin/env bash
# config-drift.sh — 検証サーバの「設定」が main に追いついていて、Prometheus がそれを
# 本当に読んでいるかを突き合わせる。報告だけで、何も書き換えない。
#
# 使い方（検証サーバなど、コンテナを動かしているホストで。手元からは SSM で）:
#   scripts/config-drift.sh
#   SSM_COMMENT="<名前> 設定の遅れ" scripts/verify-ec2.sh --script scripts/config-drift.sh
#
# 終了コード: 0 = 揃っている / 1 = ずれている・読めない / 2 = 使い方の誤り
#
# 環境変数: EDR_REPO（既定: このスクリプトの親が作業ツリーならそこ、違えば ~/edr-platform）
#           PROM_CONTAINER（既定: edr-prometheus）
#
# なぜ要るか（2026-11-12 実測、検証 EC2）:
#   - 配備（deploy/scripts/ci-deploy-remote.sh）が入れ替えるのは**イメージだけ**で、
#     作業ツリーは動かさない。作業ツリーは 2026-10-21 のまま **617 コミット遅れ**ていて、
#     main で直した警報ルール・compose（ヘルスチェックの間隔など）が効いていなかった。
#     scripts/service-build-drift.sh はイメージの世代しか見ないので、どこにも出なかった。
#   - 作業ツリーを揃えた後も、Prometheus は古い設定のままだった。
#     prometheus.yml は**ファイル単体の bind mount** なので、git checkout がファイルを
#     置き換える（新しい inode）と、コンテナは古い中身を見続ける。`up -d` は設定ファイルの
#     変化を見ないので作り直さず、/-/reload しても古い中身を読み直すだけ。
#     **コンテナの中から見えるファイルとホストのファイルを比べる**しか分からない。
#   - 検知ルールの正（rulepacks/*.json）は、api が起動のたびに DB へ入れる。検証 EC2 の
#     api はそれを作業ツリーではなく **.env の EDR_RULEPACK_DIR_HOST（/opt/edr/rulepacks）**
#     から読む。#1899 を入れたとき、イメージも作業ツリーも新しいのに、そこだけ古い
#     core.json のままで、ルールの修正が DB に入っていなかった（ログは「読み込みました
#     updated=341」で、失敗には見えない）。**api の中から見えるルールパックを比べる。**
#
# 環境変数（続き）: API_CONTAINER（既定: kizashi-api）
set -u

case "${1:-}" in
  "") ;;
  -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
  *) echo "不明な引数: $1（--help を参照）" >&2; exit 2 ;;
esac

here="$(cd "$(dirname "$0")/.." 2>/dev/null && pwd)"
if [ -n "${EDR_REPO:-}" ]; then
  REPO="$EDR_REPO"
elif [ -f "$here/docker-compose.yml" ] && git -C "$here" rev-parse --git-dir >/dev/null 2>&1; then
  REPO="$here"
else
  REPO="$HOME/edr-platform"
fi
PROM="${PROM_CONTAINER:-edr-prometheus}"
API="${API_CONTAINER:-kizashi-api}"
status=0
# 定期実行（drift-textfile.sh）のときは区切りごとに間を空ける。まとめて走らせると
# 3 秒で約 200 プロセスを起動し、検証サーバ自身の EDR の「短時間の大量プロセス生成」
# （5 秒で 100 件）を**毎時 1 件**鳴らしていた（2026-11-14〜15 実測）。手で流すときは 0。
pace() { [ "${DRIFT_PACE_SEC:-0}" -gt 0 ] 2>/dev/null && sleep "$DRIFT_PACE_SEC"; return 0; }

# main で変わると、検証サーバで「効いていない」ことになる設定。
CONFIG_PATHS="docker-compose.yml docker-compose.prod.yml deploy/prometheus/config deploy/prometheus/rules rulepacks"

cd "$REPO" 2>/dev/null || { echo "NG  作業ツリーがありません: $REPO"; exit 1; }

# ─── 1. 作業ツリーの設定は main に追いついているか ───────────────────
head_short=$(git rev-parse --short HEAD 2>/dev/null || echo "?")
# 取り込み設定が main を含まない作業ツリーでも origin/main を確実に進める
# （ec2-change-log.sh と同じ。素の `fetch origin main` は FETCH_HEAD だけ進める）
if git fetch -q origin +refs/heads/main:refs/remotes/origin/main 2>/dev/null; then
  behind=$(git rev-list --count HEAD..origin/main 2>/dev/null || echo "?")
  main_short=$(git rev-parse --short origin/main)
  # shellcheck disable=SC2086
  changed=$(git diff --name-only HEAD origin/main -- $CONFIG_PATHS 2>/dev/null)
  n_changed=$(printf '%s' "$changed" | grep -c . || true)
  if [ "$n_changed" -gt 0 ]; then
    echo "NG  作業ツリー $head_short は main $main_short から $behind コミット遅れ、設定 $n_changed 本が main と違います（効いていません）:"
    printf '%s\n' "$changed" | head -10 | sed 's/^/      /'
    [ "$n_changed" -gt 10 ] && echo "      …ほか $((n_changed - 10)) 本"
    echo "    揃えるときは作業ツリーを main へ（docs: CLAUDE.md の検証サーバの節。印と edr-change を通す）"
    status=1
  else
    echo "OK  作業ツリー $head_short の設定は main $main_short と同じです（遅れ $behind コミットは設定以外）"
  fi
else
  echo "NG  git fetch に失敗し、main と比べられません（作業ツリー $head_short）"
  status=1
fi

# shellcheck disable=SC2086
local_mods=$(git status --porcelain -- $CONFIG_PATHS 2>/dev/null | grep -v '^??' || true)
if [ -n "$local_mods" ]; then
  echo "NG  設定に手元の書き換えがあります（main に揃えると消えます。先に控えること）:"
  printf '%s\n' "$local_mods" | sed 's/^/      /'
  status=1
fi

pace
# ─── 1b. api が読むルールパックは作業ツリーと同じか ──────────────────
# api の中から見えるファイルを読む（どこから mount しているか・イメージに焼いたかを
# 問わない）。違えばルール名まで出す。
if ! docker inspect "$API" >/dev/null 2>&1; then
  echo "NG  $API を読めません（動いていない？ API_CONTAINER で名前を変えられます）"
  status=1
else
  rp_dir=$(docker exec "$API" printenv EDR_RULEPACK_DIR 2>/dev/null)
  rp_dir=${rp_dir:-/opt/edr/rulepacks}
  rp_src=$(docker inspect "$API" --format "{{range .Mounts}}{{if eq .Destination \"$rp_dir\"}}{{.Source}}{{end}}{{end}}" 2>/dev/null)
  rp_where="$API:$rp_dir${rp_src:+（ホストの $rp_src）}"
  rp_ng=0
  for f in rulepacks/*.json; do
    name=$(basename "$f")
    tmp=$(mktemp)
    if ! docker exec "$API" cat "$rp_dir/$name" >"$tmp" 2>/dev/null; then
      echo "NG  ルールパック $name が $rp_where にありません"
      rp_ng=1
    elif ! cmp -s "$f" "$tmp"; then
      diffs=$(python3 - "$f" "$tmp" <<'PY' 2>&1
import json, sys
want = {r["name"]: r for r in json.load(open(sys.argv[1], encoding="utf-8"))["rules"]}
have = {r["name"]: r for r in json.load(open(sys.argv[2], encoding="utf-8"))["rules"]}
names = sorted([n for n in want if n not in have] + [n for n in want if n in have and want[n] != have[n]])
print(f"{len(names)} 本: " + " / ".join(names[:5]) + (" …" if len(names) > 5 else ""))
PY
)
      echo "NG  api が読むルールパック $name が作業ツリーと違います（$rp_where）。違うルール ${diffs}"
      rp_ng=1
    fi
    rm -f "$tmp"
  done
  # 余分なパック。api（internal/rulepack/loader.go）はその場所の *.json を**全部**読むので、
  # 作業ツリーに無い .json（古いパック、core.old.json のような控え）は不要なルールを
  # 入れるか、壊れていれば全パックの読み込みを止める。控えは *.json 以外の名前にすること。
  extra=$(docker exec "$API" sh -c "cd '$rp_dir' && ls -1 -- *.json" 2>/dev/null | while read -r n; do
    [ -f "rulepacks/$n" ] || printf '%s ' "$n"
  done)
  if [ -n "$extra" ]; then
    echo "NG  api が読む場所に、作業ツリーに無いルールパックがあります（$rp_where）: $extra"
    echo "    api はその場所の *.json を全部読みます。不要なら *.json 以外の名前へ退避すること"
    rp_ng=1
  fi
  if [ "$rp_ng" = 1 ]; then
    echo "    api は起動のたびにここから DB へ入れます。控えを取って作業ツリーの版を置き、api と"
    echo "    detection を再起動すること（edr-change で記録。root 所有なら sudo cp）"
    status=1
  else
    echo "OK  api が読むルールパックは作業ツリーと同じです（$rp_where）"
  fi
fi

pace
# ─── 2. Prometheus が見ているファイルはホストと同じか ─────────────────
if ! docker inspect "$PROM" >/dev/null 2>&1; then
  echo "NG  $PROM を読めません（動いていない？ PROM_CONTAINER で名前を変えられます）"
  exit 1
fi

# 設定本体は deploy/prometheus/config/ をディレクトリごと配る（P4-25）。以前は
# 単一ファイルの mount（/etc/prometheus/prometheus.yml）で、作り直す前のコンテナは
# まだその形なので、コンテナ側は在る方を読む。イメージ既定の
# /etc/prometheus/prometheus.yml も在るので、config/ を先に見ること。
ctr_cfg_path=$(docker exec "$PROM" sh -c 'for p in /etc/prometheus/config/prometheus.yml /etc/prometheus/prometheus.yml; do [ -f "$p" ] && { echo "$p"; break; }; done' 2>/dev/null)
host_cfg=$(sha256sum deploy/prometheus/config/prometheus.yml 2>/dev/null | cut -d' ' -f1)
ctr_cfg=$(docker exec "$PROM" sha256sum "${ctr_cfg_path:-/etc/prometheus/config/prometheus.yml}" 2>/dev/null | cut -d' ' -f1)
if [ -z "$host_cfg" ] || [ -z "$ctr_cfg" ]; then
  echo "NG  prometheus.yml の中身を読めません（ホスト: ${host_cfg:-なし} / コンテナ: ${ctr_cfg:-なし}）"
  status=1
elif [ "$host_cfg" != "$ctr_cfg" ]; then
  echo "NG  $PROM の中の prometheus.yml がホストと違います。ファイル単体の bind mount が古いファイルを"
  echo "    見ています。**再読み込みでは直りません。** コンテナの再起動が要ります:"
  echo "      edr-change run --by <名前> --service prometheus --why '<理由>' -- docker restart $PROM"
  status=1
else
  echo "OK  prometheus.yml はホストとコンテナで同じです"
fi

host_rules=$(cd deploy/prometheus/rules 2>/dev/null && find . -type f -name '*.yml' | sort | xargs -r sha256sum)
ctr_rules=$(docker exec "$PROM" sh -c 'cd /etc/prometheus/rules && find . -type f -name "*.yml" | sort | xargs sha256sum' 2>/dev/null)
if [ "$host_rules" != "$ctr_rules" ]; then
  echo "NG  $PROM の中の警報ルールがホストと違います（再起動が要ります。上と同じ手順）"
  status=1
else
  echo "OK  警報ルール $(printf '%s\n' "$host_rules" | grep -c .) 本はホストとコンテナで同じです"
fi

pace
# ─── 3. Prometheus は今のファイルを読み込んだ後か ────────────────────
metrics=$(docker exec "$PROM" wget -qO- http://localhost:9090/metrics 2>/dev/null)
reload_ok=$(printf '%s\n' "$metrics" | awk '/^prometheus_config_last_reload_successful /{print $2}')
reload_ts=$(printf '%s\n' "$metrics" | awk '/^prometheus_config_last_reload_success_timestamp_seconds /{printf "%d", $2}')
newest=$(docker exec "$PROM" sh -c 'stat -c %Y '"${ctr_cfg_path:-/etc/prometheus/config/prometheus.yml}"'; find /etc/prometheus/rules -type f -name "*.yml" -exec stat -c %Y {} +' 2>/dev/null | sort -n | tail -1)
if [ -z "$reload_ts" ] || [ -z "$newest" ]; then
  echo "NG  Prometheus の読み込み時刻か、ファイルの更新時刻を読めません"
  status=1
elif [ "$reload_ok" != "1" ]; then
  echo "NG  Prometheus の直近の設定の読み込みが失敗しています（古い設定のまま動いています）。"
  echo "    docker logs $PROM で理由を見ること"
  status=1
elif [ "$newest" -gt "$reload_ts" ]; then
  echo "NG  設定ファイルが、Prometheus が最後に読み込んだ後に変わっています（$(date -u -d "@$reload_ts" +%FT%TZ) に読込、$(date -u -d "@$newest" +%FT%TZ) に更新）。"
  echo "    中身がホストと同じなら再読み込みで足ります:"
  echo "      edr-change run --by <名前> --service prometheus --why '<理由>' -- docker exec $PROM wget -qO- --post-data= http://localhost:9090/-/reload"
  status=1
else
  echo "OK  Prometheus は今のファイルを読み込み済みです（$(date -u -d "@$reload_ts" +%FT%TZ)）"
fi

exit $status
