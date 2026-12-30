#!/usr/bin/env bash
# =============================================================================
# 重いパッケージの試験を n 個に分け、その i 番目だけを走らせる
# =============================================================================
#
# **なぜ要るか。** セルフホストの Targeted checks は `internal/api/handlers` と
# `internal/store` を 1 段で回していて、PC が混むと 1 パッケージ 20 分の上限に
# 当たった。2026-12-23 の main 2 本と PR 1 本では、失敗した試験は 0 件、
# 時間切れの瞬間に動いていた試験は毎回別もの（1 本が止まっているのではなく、
# 全体が遅い）。上限は上げず、仕事のほうを分ける。
#
# 使い方（server/ で）:
#
#	export SPLIT_DIR=…                               # 試験バイナリと記録の置き場
#	go-test-split.sh run   <i> <n> ./internal/store …   # i 番目（1 始まり）
#	go-test-split.sh check <n> ./internal/store …       # n 個の和が全試験か
#
# - 渡したパッケージどうしは**同時に**走らせ、同じパッケージの分割どうしは
#   同時に走らせない（別々の段で呼ぶ）。NATS や DB のロールはパッケージの中で
#   共有しているので、同じパッケージを 2 つ並べると新しい競合を作る。
# - `check` は、分けた段が 1 つ落ちたり途中で打ち切られたりして**走らなかった
#   試験**を名指しで赤にする。走らなかった試験は、緑に見えるから。
#
# 環境変数:
#	SPLIT_DIR      必須。実行ごとに空であること（古いバイナリを使い回さない）
#	SPLIT_FLAGS    ビルドの旗。既定は -race
#	SPLIT_TIMEOUT  試験バイナリ 1 本の上限。既定は 1200s
#	SPLIT_EXEC     試験バイナリを包むスクリプト（go test -exec と同じ役）
# =============================================================================
set -uo pipefail

die() { echo "::error::go-test-split: $*" >&2; exit 2; }

mode="${1:-}"; shift || true
case "$mode" in
  run)   i="${1:-}"; n="${2:-}"; shift 2 || die "使い方: run <i> <n> <pkg>…" ;;
  check) i=1; n="${1:-}"; shift || die "使い方: check <n> <pkg>…" ;;
  *)     die "run か check を指定してください" ;;
esac
[[ "$i" =~ ^[1-9][0-9]*$ && "$n" =~ ^[1-9][0-9]*$ && "$i" -le "$n" ]] || die "分け方を読めません（i=$i n=$n）"
[ $# -ge 1 ] || die "パッケージがありません"
: "${SPLIT_DIR:?SPLIT_DIR がありません}"
mkdir -p "$SPLIT_DIR" || die "$SPLIT_DIR を作れません"
SPLIT_DIR="$(cd "$SPLIT_DIR" && pwd)"

key_of() { local k="${1#./}"; echo "${k//\//_}"; }
# 直前の試験が改行なしで出力していても拾えるよう、行頭には固定しない。
# サブテスト（名前に / が入る）は数えない。
ran_names() { grep -ohE '=== RUN   (Test|Example|Fuzz)[^/[:space:]]*[[:space:]]*$' "$@" | awk '{print $3}' | sort; }

if [ "$mode" = check ]; then
  rc=0
  for pkg in "$@"; do
    k="$(key_of "$pkg")"; want="$SPLIT_DIR/$k.list"
    [ -s "$want" ] || { echo "::error::$pkg は 1 件も走っていません（一覧がありません）"; rc=1; continue; }
    logs=(); for ((j = 1; j <= n; j++)); do
      f="$SPLIT_DIR/$k.$j-$n.log"
      if [ -f "$f" ]; then logs+=("$f"); else echo "::error::$pkg の $j/$n が走っていません"; rc=1; fi
    done
    [ ${#logs[@]} -gt 0 ] || continue
    ran_names "${logs[@]}" > "$SPLIT_DIR/$k.ran"
    missing="$(comm -23 <(sort -u "$want") <(sort -u "$SPLIT_DIR/$k.ran"))"
    dup="$(uniq -d "$SPLIT_DIR/$k.ran")"
    if [ -n "$missing" ]; then
      echo "::error::$pkg で走らなかった試験が $(wc -l <<<"$missing") 件あります"; echo "$missing" | head -50; rc=1
    fi
    if [ -n "$dup" ]; then
      echo "::error::$pkg で 2 回走った試験があります"; echo "$dup" | head -50; rc=1
    fi
    echo "$pkg: 全 $(sort -u "$want" | wc -l) 件のうち $(sort -u "$SPLIT_DIR/$k.ran" | wc -l) 件が走りました"
  done
  exit "$rc"
fi

# 走らせている途中で止められたら、子も止める（複製 DB を消させる）
pids=(); names=(); rc=0
trap 'for p in "${pids[@]}"; do kill -TERM "$p" 2>/dev/null; done' TERM INT

for pkg in "$@"; do
  k="$(key_of "$pkg")"; bin="$SPLIT_DIR/$k.test"
  if [ ! -f "$bin" ]; then
    # shellcheck disable=SC2086  # 旗は語に分ける
    go test ${SPLIT_FLAGS--race} -c -o "$bin" "$pkg" || { echo "::error::$pkg の試験をビルドできません"; rc=1; continue; }
  fi
  if [ ! -s "$SPLIT_DIR/$k.list" ]; then
    (cd "$pkg" && "$bin" -test.list '.*') | tr -d '\r' | grep -E '^(Test|Example|Fuzz)' > "$SPLIT_DIR/$k.list"
    [ -s "$SPLIT_DIR/$k.list" ] || { echo "::error::$pkg の試験の一覧が空です"; rc=1; continue; }
  fi
  # 1 件おきに取る。同じファイルに固まっている重い試験が片側に寄らない。
  picked="$(awk -v i="$i" -v n="$n" 'NR % n == i % n' "$SPLIT_DIR/$k.list")"
  [ -n "$picked" ] || { echo "::error::$pkg の $i/$n に入る試験が 0 件です"; rc=1; continue; }
  re="^($(paste -sd'|' <<<"$picked"))\$"
  echo "$pkg $i/$n: $(wc -l <<<"$picked") 件"
  (
    cd "$pkg" || exit 2
    cmd=("$bin"); [ -z "${SPLIT_EXEC:-}" ] || cmd=(bash "$SPLIT_EXEC" "$bin")
    exec "${cmd[@]}" -test.paniconexit0 -test.v -test.count=1 \
      -test.timeout="${SPLIT_TIMEOUT:-1200s}" -test.run "$re"
  ) > "$SPLIT_DIR/$k.$i-$n.log" 2>&1 &
  pids+=("$!"); names+=("$pkg")
done

for idx in "${!pids[@]}"; do
  wait "${pids[$idx]}"; got=$?
  # 合図で wait が早く戻ったときは、子の本当の終わりを待つ
  if kill -0 "${pids[$idx]}" 2>/dev/null; then wait "${pids[$idx]}"; got=$?; fi
  pkg="${names[$idx]}"; log="$SPLIT_DIR/$(key_of "$pkg").$i-$n.log"
  if [ "$got" = 0 ]; then
    echo "ok    $pkg $i/$n（$(ran_names "$log" | wc -l) 件）"
  else
    rc=1
    echo "::group::$pkg $i/$n の出力（通った試験の行は除く）"
    grep -vE '^(=== (RUN|PAUSE|CONT|NAME) |[[:space:]]*--- (PASS|SKIP): )' "$log"
    echo "::endgroup::"
    echo "::error::$pkg $i/$n が落ちました（終了コード $got）"
    grep -hE -A3 '^[[:space:]]*--- FAIL: |^panic: ' "$log" | head -80
  fi
done
exit "$rc"
