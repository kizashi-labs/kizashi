#!/usr/bin/env bash
# Prometheus のアラートルールを promtool の単体試験に通す。
#
#   bash scripts/check-prometheus-rule-tests.sh
#
# 試験は deploy/prometheus/tests/*.test.yml。promtool は本番と同じ版
# （docker-compose.monitoring.yml の prom/prometheus:v2.52.0）を Docker で使う。
# 手元に promtool があればそれを使う（PROMTOOL=promtool で明示もできる）。
#
# **scripts/check_prometheus_rules.py とは見ているものが違う。** あちらは
# 「読まれるか・材料の exporter が居るか」という配線、こちらは「その式が
# 本当に鳴るべきときに鳴り、鳴るべきでないときに黙るか」という中身。
#
# 終了コード: 0=全部通った / 1=試験が落ちた / 2=試験を走らせられなかった
# （promtool も Docker も無い、試験ファイルが 1 本も無い）。**2 を「通った」と
# 読まないこと** —— 走っていない試験は判定ではない。
#
# **tests/ に置いたファイルは全部ここを通る。** 名前が *.test.yml でない
# ファイルがあれば、走らせる前に 1 で落とす。2026-10-22 までは
# `*_test.yml` と綴った 4 本（scheduler_never_ran ほか）がこの glob から
# 漏れていて、うち 3 本はどこからも走っていなかった（CI は
# scheduler_never_ran だけを名指しで回していた）。置き場所にあることと、
# 走っていることは別。CI・ci-local.sh・verify.sh は名前を持たず、
# このスクリプトだけを呼ぶこと。
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${PROMTOOL_IMAGE:-prom/prometheus:v2.52.0}"
TESTS_DIR="deploy/prometheus/tests"

cd "$ROOT" || exit 2

shopt -s nullglob dotglob

# 走らない置き方を先に断る。名前の綴りが違う試験は glob から黙って漏れる。
stray=()
for f in "$TESTS_DIR"/*; do
  case "$(basename "$f")" in
    *.test.yml) [ -f "$f" ] || stray+=("$f（通常ファイルではない）") ;;
    *) stray+=("$f") ;;
  esac
done
if [ ${#stray[@]} -gt 0 ]; then
  echo "$TESTS_DIR に、このスクリプトが走らせないファイルがあります:" >&2
  printf '  %s\n' "${stray[@]}" >&2
  echo "試験なら名前を *.test.yml に、試験でないなら tests/ の外へ。" >&2
  exit 1
fi

tests=("$TESTS_DIR"/*.test.yml)
if [ ${#tests[@]} -eq 0 ]; then
  echo "試験ファイルがありません: $TESTS_DIR/*.test.yml" >&2
  exit 2
fi

# 試験は rule_files を相対パス（../rules/...）で持つので、tests/ から走らせる。
# Docker には deploy/ ごと渡す。以前 1 本だけ `../../prometheus_alerts.yml` を
# 指しており（deploy の外へ出る）、deploy/prometheus だけを渡すと
# 「no file match pattern」で落ちていた。そのファイルは
# deploy/prometheus/rules/edr-infra-alerts.yml に移したので、**いまはどの試験も
# deploy/prometheus の中で閉じている**。渡す範囲は deploy/ のままにしてある
# （狭めると、また外を指す試験が足されたときに静かに落ちる）。
names=()
for t in "${tests[@]}"; do names+=("$(basename "$t")"); done

# ★**1 本ずつ別の promtool で、CPU の上限の数だけ並べ、各々を GOMAXPROCS で
# 1 スレッド分に絞って走らせる。** 試験の評価は 1 本の中では順番に進むので、
# 1 本に CPU を何個渡しても速くはならない（下の実測）。並べて CPU を埋める。
#
# **実測 (2026-12-17、手元の Docker、他のジョブと同居)**: 1 本ずつの所要の
# 合計は 1,989 秒。重いのは image_prune 431 秒・agent_build_awaiting_signature
# 236 秒・scheduler_never_ran 222 秒で、残り 21 本は 5〜170 秒。CI では
# Mutation Harness のこの step が 20 分で打ち切られていた（12-15 の main・
# #2489・#2494・#2503、12-17 の #2526。どれも警報ルールに触れていない PR）。
#
# 上限（ci.yml の timeout-minutes: 20）は上げない —— 遅くなったのを隠すの
# ではなく、取り合いで潰れていた CPU を試験に渡す。試験の中身（interval・窓）にも
# 触らない（5 分を超える interval は for: の計時を壊す。ci.yml の注記）。
#
# 並べる数は PROMTOOL_JOBS で変えられる（既定は使える CPU の数。1 で以前と
# 同じ直列）。走らせる順は大きいファイルから。待ち行列なので、重い 1 本が
# 最後に残って全体を延ばすことを減らせる。
#
# ★**`nproc` はコンテナの CPU 上限を見ない。** 自前の slow ランナー
# （deploy/ci-runner/compose.yml の `cpus: 2`、mem_limit 768m）の中で
# `nproc` は 8 を返し、cgroup の cpu.max は `200000 100000`（＝2 CPU）だった
# （2026-12-17 実測）。8 本並べるとメモリ 768m を取り合うだけで速くならない
# ので、cgroup の上限があればそちらで切る。promtool 1 本は 128 MB の上限でも
# 通った（scheduler_never_ran・image_prune、同日実測）。
cpu_limit() {
  local q p
  if read -r q p 2>/dev/null </sys/fs/cgroup/cpu.max && [ "$q" != max ]; then
    echo $(( (q + p - 1) / p )); return
  fi
  if read -r q 2>/dev/null </sys/fs/cgroup/cpu/cpu.cfs_quota_us && [ "$q" -gt 0 ] \
     && read -r p 2>/dev/null </sys/fs/cgroup/cpu/cpu.cfs_period_us; then
    echo $(( (q + p - 1) / p )); return
  fi
  nproc 2>/dev/null || getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2
}
cpus="$(cpu_limit)"
case "$cpus" in ''|*[!0-9]*) cpus=2 ;; esac
[ "$cpus" -lt 1 ] && cpus=1
jobs="${PROMTOOL_JOBS:-$cpus}"
case "$jobs" in ''|*[!0-9]*) jobs=$cpus ;; esac
[ "$jobs" -lt 1 ] && jobs=1
# 試験は 24 本。それより多く並べても意味は無い。
[ "$jobs" -gt "${#names[@]}" ] && jobs=${#names[@]}

# ★**並べるだけでは速くならない。GOMAXPROCS も合わせる。** promtool
# v2.52.0 は Go 1.22 で建てられていて、コンテナの CPU 上限を知らず、
# ホストの CPU の数（8）だけスレッドを回す。2 CPU の箱では 1 本で上限を
# 食い合い、並べても取り合いが増えるだけだった。
#
# **実測 (2026-12-17、`--cpus 2 --memory 768m` の箱、24 本すべて緑)**:
#
#	1 本ずつ・GOMAXPROCS 指定なし（以前と同じ）    787 秒
#	2 本並べ・GOMAXPROCS 指定なし                   724 秒
#	1 本ずつ・GOMAXPROCS=2                          700 秒
#	2 本並べ・GOMAXPROCS=1                          390 秒   ← これにした
#
# だから 1 本あたりの GOMAXPROCS を「CPU の上限 ÷ 並べる数」（最低 1）に
# する。呼び出し側が GOMAXPROCS を渡していれば、そちらを使う。
gomaxprocs="${GOMAXPROCS:-$(( cpus / jobs ))}"
[ "$gomaxprocs" -lt 1 ] 2>/dev/null && gomaxprocs=1

if [ -n "${PROMTOOL:-}" ] || command -v promtool >/dev/null 2>&1; then
  mode=local
elif command -v docker >/dev/null 2>&1; then
  # ★**デーモンに繋がるかを先に測る。** `docker` が PATH に在ることと、
  # デーモンが動いていることは別。繋がらないまま走らせると、下の 125 の
  # 守りを通り抜けて**「試験が落ちた」（終了コード 1）として出る** ——
  # 冒頭が戒めている「走っていない」と「落ちた」の混同そのもの。
  #
  # **実測 (2026-11-23、クラウドのセッション)**: デーモンの無い環境で
  # `docker run` は **1** を返した（125 ではない）。
  #   failed to connect to the docker API at unix:///var/run/docker.sock
  # 125 は「デーモンは居るがコンテナを起動できない」ときの番号で、
  # 接続できない場合には使われない。だから番号ではなく疎通を測る。
  if ! docker version --format '{{.Server.Version}}' >/dev/null 2>&1; then
    echo "Docker のデーモンに繋がりません（試験は走っていません）" >&2
    echo "  手元に promtool を入れるか、デーモンを起動してください。" >&2
    echo "  PROMTOOL=<パス> で明示もできます。" >&2
    exit 2
  fi
  mode=docker
  # Git Bash では $PWD が /c/... になり Docker に渡らない。pwd -W は Git Bash
  # にしか無いので、無ければ素の pwd を使う。
  host_dir="$(cd deploy && (pwd -W 2>/dev/null || pwd))"
else
  echo "promtool も docker もありません。試験は走っていません" >&2
  exit 2
fi

out_dir="$(mktemp -d)" || exit 2
trap 'rm -rf "$out_dir"' EXIT

# 1 本を走らせ、出力と終了コードをファイルに残す（並べると出力が混ざるので、
# 表示は全部終わってから名前の順に出す）。
run_one() {
  local name="$1" rc
  if [ "$mode" = local ]; then
    (cd "$TESTS_DIR" && GOMAXPROCS="$gomaxprocs" "${PROMTOOL:-promtool}" test rules "$name") >"$out_dir/$name.log" 2>&1
    rc=$?
  else
    MSYS_NO_PATHCONV=1 docker run --rm \
      -v "$host_dir:/d:ro" -w /d/prometheus/tests -e GOMAXPROCS="$gomaxprocs" \
      --entrypoint promtool "$IMAGE" test rules "$name" >"$out_dir/$name.log" 2>&1
    rc=$?
  fi
  echo "$rc" >"$out_dir/$name.rc"
}

echo "promtool の試験 ${#names[@]} 本を ${jobs} 本ずつ並べて走らせます（$mode、CPU 上限 ${cpus}、GOMAXPROCS=${gomaxprocs}）"
started=$(date +%s)

# 大きいファイルから順に、空いた枠へ 1 本ずつ入れる。
mapfile -t queue < <(cd "$TESTS_DIR" && ls -S -- "${names[@]}")
running=0
for name in "${queue[@]}"; do
  run_one "$name" &
  running=$((running + 1))
  if [ "$running" -ge "$jobs" ]; then
    wait -n
    running=$((running - 1))
  fi
done
wait

rc=0
not_run=()
failed=()
for name in "${names[@]}"; do
  echo "== $name"
  cat "$out_dir/$name.log" 2>/dev/null
  one="$(cat "$out_dir/$name.rc" 2>/dev/null)"
  case "$one" in
    0) ;;
    # docker 自体が動かない（デーモン停止など）は 125、promtool が見つからない・
    # 実行できないは 127・126。どれも試験の失敗ではない。rc が無いのは、
    # 走らせる前に止まった。
    125|126|127|'') not_run+=("$name") ;;
    *) failed+=("$name") ;;
  esac
done
echo "所要 $(( $(date +%s) - started )) 秒"

if [ ${#not_run[@]} -gt 0 ]; then
  echo "promtool を起動できなかった試験があります（試験は走っていません）:" >&2
  printf '  %s\n' "${not_run[@]}" >&2
  exit 2
fi
if [ ${#failed[@]} -gt 0 ]; then
  echo "落ちた試験:" >&2
  printf '  %s\n' "${failed[@]}" >&2
  rc=1
fi

[ $rc -eq 0 ] && exit 0
exit 1
