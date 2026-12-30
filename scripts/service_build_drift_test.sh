#!/usr/bin/env bash
# service-build-drift.sh の `.env` の読み方を測る。
#
# 使い方: bash scripts/service_build_drift_test.sh [service-build-drift.sh のパス]
#
# なぜ要るか: `.env` の値の形は 1 つではない。Codex のレビュー (#1993) が
# `API_IMAGE_TAG="local-abcdef12"` を指摘した —— 引用符を残すと
# `repo:"local-abcdef12"` を探して**実体が無いと誤報する**。この repo は
# 引用符付きを実際に使える形として扱っている（server/internal/updater/
# image_tags.go が `strings.Trim(..., "\"'")` で外し、image_tags_test.go が
# 固定している）。
#
# compose は `${API_IMAGE_TAG:-${IMAGE_TAG:-latest}}` なので、共通の
# IMAGE_TAG だけを置く構成もある。サービスごとの変数が空のときに黙って
# 飛ばすと、**共通タグが実体の無い世代を指していても照合せずに OK を出す。**
set -u

SH="${1:-$(cd "$(dirname "$0")" && pwd)/service-build-drift.sh}"
if [ ! -r "$SH" ]; then
  echo "FAIL $SH を読めません" >&2
  exit 1
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

# 本体から read_env_tag の定義だけを抜き出して読み込む。本体を丸ごと走らせると
# docker を触るので、読み方だけを切り離して測る。
sed -n '/^read_env_tag() {/,/^}/p' "$SH" > "$TMP/fn.sh"
if [ ! -s "$TMP/fn.sh" ]; then
  echo "FAIL $SH から read_env_tag を抜き出せません（関数名が変わった？）" >&2
  exit 1
fi
# shellcheck source=/dev/null
. "$TMP/fn.sh"

fail=0
check() { # name want got
  if [ "$2" = "$3" ]; then
    printf 'ok   %-28s -> %q\n' "$1" "$3"
  else
    printf 'FAIL %-28s want=%q got=%q\n' "$1" "$2" "$3"
    fail=$((fail + 1))
  fi
}

ENV_FILE="$TMP/.env"

printf 'API_IMAGE_TAG=local-abcdef12\n' > "$ENV_FILE"
check 'bare' 'local-abcdef12' "$(read_env_tag API_IMAGE_TAG)"

printf 'API_IMAGE_TAG="local-abcdef12"\n' > "$ENV_FILE"
check 'double-quoted' 'local-abcdef12' "$(read_env_tag API_IMAGE_TAG)"

printf "API_IMAGE_TAG='local-abcdef12'\n" > "$ENV_FILE"
check 'single-quoted' 'local-abcdef12' "$(read_env_tag API_IMAGE_TAG)"

printf 'API_IMAGE_TAG=local-abcdef12\r\n' > "$ENV_FILE"
check 'CRLF' 'local-abcdef12' "$(read_env_tag API_IMAGE_TAG)"

printf 'API_IMAGE_TAG=  local-abcdef12  \n' > "$ENV_FILE"
check 'surrounding spaces' 'local-abcdef12' "$(read_env_tag API_IMAGE_TAG)"

printf '\tAPI_IMAGE_TAG\t=\tlocal-abcdef12\n' > "$ENV_FILE"
check 'tabs around the key' 'local-abcdef12' "$(read_env_tag API_IMAGE_TAG)"

printf 'API_IMAGE_TAG=old\nAPI_IMAGE_TAG=new\n' > "$ENV_FILE"
check 'last line wins' 'new' "$(read_env_tag API_IMAGE_TAG)"

printf 'IMAGE_TAG=common-1\n' > "$ENV_FILE"
check 'common IMAGE_TAG' 'common-1' "$(read_env_tag IMAGE_TAG)"
check 'service var empty' '' "$(read_env_tag API_IMAGE_TAG)"

# ★接尾辞で取り違えないこと。`IMAGE_TAG` を探して `API_IMAGE_TAG` の行に
# 当たると、共通タグと個別タグが入れ替わる。
printf 'API_IMAGE_TAG=svc-1\nIMAGE_TAG=common-1\n' > "$ENV_FILE"
check 'common is not the service one' 'common-1' "$(read_env_tag IMAGE_TAG)"
check 'service one is itself' 'svc-1' "$(read_env_tag API_IMAGE_TAG)"

printf 'OTHER=1\n' > "$ENV_FILE"
check 'absent key is empty' '' "$(read_env_tag API_IMAGE_TAG)"

# 落ちる順（compose と同じ）を本体が持っていること。
if ! grep -q 'tag=$(read_env_tag IMAGE_TAG)' "$SH"; then
  echo 'FAIL 本体が IMAGE_TAG への落ちを持っていない（compose は ${X_IMAGE_TAG:-${IMAGE_TAG:-latest}}）'
  fail=$((fail + 1))
fi

# ─── 照合したことが出力に残るか（本体を docker の替え玉で通して測る） ──
#
# ★**合っていたときに何も出さないと、出力からは次の 2 つが区別できない。**
#
#   (a) この版が照合して、合っていた
#   (b) `.env` を見ない旧版が写されたまま動いている（install.sh の流し忘れ）
#
# 実測 (2026-11-19): 検証 EC2 で #1993 の版が走った後の `[build]` は
# `OK  4 サービスとも同じ世代です（ラベルで確認）` の 1 行だけで、(a) と
# 言うには /usr/local/lib/edr の md5 を取る必要があった。**出力の外に証拠を
# 探さないと読めない**のは、この道具が塞いでいる型そのもの。
BIN="$TMP/bin"
mkdir -p "$BIN"

# docker の替え玉。環境変数で「何が在るか」を変える。
#   STUB_CONTAINERS  在るコンテナ（名前:タグ:リビジョン を空白区切り）
#   STUB_IMAGES      在るイメージ（参照=ID を空白区切り）
cat > "$BIN/docker" <<'STUB'
#!/usr/bin/env bash
sub=$1; shift
if [ "$sub" = image ]; then
  [ "$1" = inspect ] || exit 1
  shift
  ref=$1
  for e in $STUB_IMAGES; do
    [ "${e%%=*}" = "$ref" ] || continue
    printf '%s\n' "${e#*=}"
    exit 0
  done
  exit 1
fi
[ "$sub" = inspect ] || exit 1
name=$1; shift
fmt=""
[ "${1:-}" = "--format" ] && fmt=$2
found=""
for e in $STUB_CONTAINERS; do
  [ "${e%%:*}" = "$name" ] || continue
  found=$e
done
[ -n "$found" ] || exit 1
rest=${found#*:}
tag=${rest%%:*}
rev=${rest#*:}
case "$fmt" in
  '') exit 0 ;;
  *Config.Image*)   printf 'ghcr.io/x/%s:%s\n' "$name" "$tag" ;;
  *image.revision*) printf '%s\n' "$rev" ;;
  *State.StartedAt*) printf '2026-11-19T00:00:00.000000000Z\n' ;;
  *'{{.Image}}'*)   printf 'sha256:img-%s\n' "$tag" ;;
  *) printf '\n' ;;
esac
exit 0
STUB
chmod +x "$BIN/docker"

REV=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
ALL="kizashi-api:t1:$REV kizashi-ingestion:t1:$REV kizashi-detection:t1:$REV
     kizashi-updater:t1:$REV edr-frontend:t1:$REV"
IMAGES="ghcr.io/x/kizashi-api:t1=sha256:img-t1 ghcr.io/x/kizashi-ingestion:t1=sha256:img-t1
        ghcr.io/x/kizashi-detection:t1=sha256:img-t1 ghcr.io/x/kizashi-updater:t1=sha256:img-t1
        ghcr.io/x/edr-frontend:t1=sha256:img-t1"

run_tool() { # <.env の中身（空なら .env を置かない）>
  envfile="$TMP/run.env"
  rm -f "$envfile"
  [ -n "${1:-}" ] && printf '%s\n' "$1" > "$envfile"
  PATH="$BIN:$PATH" STUB_CONTAINERS="$STUB_CONTAINERS" STUB_IMAGES="$STUB_IMAGES" \
    EDR_ENV_FILE="$envfile" bash "$SH" > "$TMP/run.out" 2>&1
  TOOL_RC=$?
  out=$(cat "$TMP/run.out")
}

has() { # name haystack needle
  case "$2" in
    *"$3"*) printf 'ok   %-28s -> %s\n' "$1" "$3" ;;
    *) printf 'FAIL %-28s 出力に %q がありません\n--- 出力 ---\n%s\n' "$1" "$3" "$2"; fail=$((fail + 1)) ;;
  esac
}
hasnt() { # name haystack needle
  case "$2" in
    *"$3"*) printf 'FAIL %-28s 出力に %q が出ています\n--- 出力 ---\n%s\n' "$1" "$3" "$2"; fail=$((fail + 1)) ;;
    *) printf 'ok   %-28s （%s は出ていない）\n' "$1" "$3" ;;
  esac
}

STUB_CONTAINERS="$ALL"; STUB_IMAGES="$IMAGES"
run_tool 'IMAGE_TAG=t1'
check 'all ok: 終了コード' '0' "$TOOL_RC"
has 'all ok: 内訳' "$out" '集計 env_tag checked=5/5'
has 'all ok: api' "$out" 'api=ok'
has 'all ok: frontend' "$out" 'frontend=ok'
has 'all ok: 成功の 1 行' "$out" '照合: 5/5 件で一致を確かめました'
hasnt 'all ok: 注意書きは出ない' "$out" '一部できていません'

# ★**frontend が「世代の照合」にも入ったこと**（2026-11-20）。
#
# それまで frontend は `.env` のタグとの照合にしか出ていなかった。
# **「.env が指すタグで動いている」と「そのタグの中身がどの世代か」は別**で、
# 後者を誰も見ていなかった。この 2 行が無いと、`OPTIONAL` から frontend を
# 外す変異が緑のまま通る。
has 'all ok: 世代に frontend が出る' "$out" 'edr-frontend'
has 'all ok: 5 サービスとも' "$out" '5 サービスとも同じ世代です'

# ★**frontend にラベルが無いと、世代が分からないこと。**
#
# 最初はここで「タグからの推定になる」を測るつもりだったが、**実際の挙動は
# 違った**: スタブのタグ `t1` は `local-<sha>` の形でないので推定もできず、
# この道具は `(不明)` を出して **NG（終了コード 1）** にする。
#
# **推定に落ちるのはタグが `local-<sha>` のときだけ**で、`t1` では「分からない」
# が正しい。期待を実際の挙動に合わせる —— 自分が想像した挙動で測ると、
# **正しい実装を落とす検査になる**（今日 6 回踏んだ形）。
#
# 測っているのは「ラベルが無いときに黙って OK にしないこと」。
STUB_CONTAINERS="kizashi-api:t1:$REV kizashi-ingestion:t1:$REV kizashi-detection:t1:$REV
                 kizashi-updater:t1:$REV edr-frontend:t1:"
run_tool 'IMAGE_TAG=t1'
check 'frontend ラベル無し: NG になる' '1' "$TOOL_RC"
has 'frontend ラベル無し: 不明と言う' "$out" '(不明)'
hasnt 'frontend ラベル無し: ラベルで確認と言わない' "$out" '（ラベルで確認）'

# ★**タグが `local-<sha>` なら推定に落ちること**（ラベルが無いとき）。
# ここが「タグは付け替えられるので証拠にならない」を出力に現す経路。
STUB_CONTAINERS="kizashi-api:local-aaaaaaaa:$REV kizashi-ingestion:local-aaaaaaaa:$REV
                 kizashi-detection:local-aaaaaaaa:$REV kizashi-updater:local-aaaaaaaa:$REV
                 edr-frontend:local-aaaaaaaa:"
STUB_IMAGES="ghcr.io/x/kizashi-api:local-aaaaaaaa=sha256:img-t1
             ghcr.io/x/kizashi-ingestion:local-aaaaaaaa=sha256:img-t1
             ghcr.io/x/kizashi-detection:local-aaaaaaaa=sha256:img-t1
             ghcr.io/x/kizashi-updater:local-aaaaaaaa=sha256:img-t1
             ghcr.io/x/edr-frontend:local-aaaaaaaa=sha256:img-t1"
run_tool 'IMAGE_TAG=local-aaaaaaaa'
# ★**まとめの 1 行ではなく、世代の行を見る。** まとめ（`タグからの推定です`）は
# `.env` の照合も成功しないと印字されない枝にあり、スタブの digest を噛み合わせ
# ないと NG に落ちる。**測りたいのは「frontend の世代をラベルではなくタグから
# 得たと出力に現れること」**なので、そこを直接見る。
has 'frontend 推定: 世代の行に出る' "$out" '(タグから推定)'
hasnt 'frontend 推定: ラベルと言わない' "$out" 'edr-frontend           aaaaaaaaaaaa   (ラベル)'
STUB_IMAGES="$IMAGES"

STUB_CONTAINERS="$ALL"

# frontend が居ない。**「5 件とも」と出さないこと**（見ていない 1 件が隠れる）。
STUB_CONTAINERS="kizashi-api:t1:$REV kizashi-ingestion:t1:$REV kizashi-detection:t1:$REV kizashi-updater:t1:$REV"
run_tool 'IMAGE_TAG=t1'
check 'frontend 不在: 終了コード' '0' "$TOOL_RC"
has 'frontend 不在: 内訳' "$out" '集計 env_tag checked=4/5'
has 'frontend 不在: 状態' "$out" 'frontend=unchecked'
has 'frontend 不在: 成功の 1 行' "$out" '照合: 4/5 件で一致を確かめました'
has 'frontend 不在: 注意書き' "$out" '一部できていません'
hasnt 'frontend 不在: 5 件と言わない' "$out" '5/5 件で一致'

# `.env` が読めない。**1 件も照合できなくても内訳を出すこと。**
# 出さないと「全部 unchecked」と「この版ではない」が textfile 側で同じ形になる。
STUB_CONTAINERS="$ALL"
run_tool ''
check '.env なし: 終了コード' '0' "$TOOL_RC"
has '.env なし: 内訳' "$out" '集計 env_tag checked=0/5'
has '.env なし: 状態' "$out" 'api=unchecked'
has '.env なし: 照合していないと言う' "$out" '照合はしていません'

# 実体が無い（焼く前に `.env` を書き換えた形）。
STUB_IMAGES="ghcr.io/x/kizashi-ingestion:t2=sha256:img-t2 ghcr.io/x/kizashi-detection:t2=sha256:img-t2
             ghcr.io/x/kizashi-updater:t2=sha256:img-t2 ghcr.io/x/edr-frontend:t2=sha256:img-t2"
run_tool 'IMAGE_TAG=t2'
check '実体なし: 終了コード' '1' "$TOOL_RC"
has '実体なし: 状態' "$out" 'api=missing'
has '実体なし: 内訳は照合済みに数える' "$out" '集計 env_tag checked=5/5'
has '実体なし: NG' "$out" '実体がありません'

# ─── textfile 側（内訳が系列になるか・出ていなければ 0 を出すか） ────────
TF="$(cd "$(dirname "$SH")" && pwd)/drift-textfile.sh"
if [ ! -r "$TF" ]; then
  echo "FAIL drift-textfile.sh を読めません（$TF）"
  fail=$((fail + 1))
else
  W="$TMP/wrap"
  mkdir -p "$W"
  cp "$TF" "$W/drift-textfile.sh"
  for s in config-drift bind-mount-drift; do
    printf '#!/usr/bin/env bash\necho "OK  替え玉"\n' > "$W/$s.sh"
    chmod +x "$W/$s.sh"
  done
  # 内訳を出す版。
  printf '#!/usr/bin/env bash\necho "OK  替え玉"\necho "集計 env_tag checked=4/5 api=ok ingestion=missing detection=ahead updater=ok frontend=unchecked"\n' \
    > "$W/service-build-drift.sh"
  chmod +x "$W/service-build-drift.sh"
  # ★**替え玉を PATH に置き、EDR_REPO も空のディレクトリにする。**
  # 皮は最後に「反映の遅れ」で本物の docker と git を触るので、これを渡さないと
  # **試験が本物の docker デーモンを待つ**（Windows の手元で 8 秒 → 95 秒に
  # なった原因がこれ）。
  wrap() { # <出力先>
    PATH="$BIN:$PATH" STUB_CONTAINERS="$ALL" STUB_IMAGES="$IMAGES"       EDR_REPO="$TMP/norepo" DRIFT_PACE_SEC=0       bash "$W/drift-textfile.sh" "$1" >/dev/null 2>&1
  }
  wrap "$TMP/out.prom"
  prom=$(cat "$TMP/out.prom" 2>/dev/null)
  has 'textfile: reported=1' "$prom" 'kizashi_drift_env_tag_reported 1'
  has 'textfile: ok は 1' "$prom" 'kizashi_drift_env_tag_checked{service="api"} 1'
  has 'textfile: missing も 1' "$prom" 'kizashi_drift_env_tag_checked{service="ingestion"} 1'
  has 'textfile: ahead も 1' "$prom" 'kizashi_drift_env_tag_checked{service="detection"} 1'
  has 'textfile: unchecked は 0' "$prom" 'kizashi_drift_env_tag_checked{service="frontend"} 0'
  hasnt 'textfile: 件数は系列にしない' "$prom" 'service="checked'

  # ★**内訳を出さない版（＝写し忘れ）で reported=0 になること。**
  # ここが 0 にならないと、この PR が足した系列が「古い道具でも緑」になる。
  printf '#!/usr/bin/env bash\necho "OK  4 サービスとも同じ世代です（ラベルで確認）"\n' \
    > "$W/service-build-drift.sh"
  wrap "$TMP/out2.prom"
  prom2=$(cat "$TMP/out2.prom" 2>/dev/null)
  has 'textfile: 旧版で reported=0' "$prom2" 'kizashi_drift_env_tag_reported 0'
  hasnt 'textfile: 旧版で系列を作らない' "$prom2" 'kizashi_drift_env_tag_checked{'
fi

echo "--- 失敗 $fail 件 ---"
exit $((fail > 0))
