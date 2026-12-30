#!/usr/bin/env bash
# aws-sdk-go-v2/service/ec2 を並列数 1 で先にコンパイルし、Go のビルドキャッシュに入れる。
#
#   bash scripts/ci-warm-ec2.sh                     通常用（go vet・staticcheck・go test）
#   bash scripts/ci-warm-ec2.sh race <パッケージ>…   -race 用。引数が ec2 を引くときだけ
#
# なぜ要るか: このパッケージのコンパイルは 1 本で 2.8GB 近く使う。キャッシュが無効に
# なった直後（gcc・Go・AWS ライブラリの版が変わったとき）に他のコンパイルと並列で走ると、
# 自前ランナー runner の上限 3g を超えて kill される。**kill されるとキャッシュに
# 残らないので、次の run も同じ所で落ち続ける**（2026-12-22 に 4 本続けて落ちた）。
#
# GOMAXPROCS / GOGC / -p はキャッシュの鍵に入らない。-tags / -trimpath / CGO_ENABLED は
# 入るので足さないこと（別のキャッシュになり、後ろの段に効かない）。
# export はこのスクリプトの中だけで、後ろの段の並列数は変わらない。
set -euo pipefail

pkg=github.com/aws/aws-sdk-go-v2/service/ec2
cd "$(dirname "$0")/../server"

mode="${1:-}"
flags=(-p 1)
case "$mode" in
  '') label=通常用 ;;
  race)
    shift
    [ $# -gt 0 ] || { echo "::error::race にはパッケージを渡してください"; exit 2; }
    label='-race 用'; flags+=(-race)
    # 変数に受けてから照合する。パイプだと go list の失敗が「引かない」に化ける。
    deps="$(go list -deps -test "$@")" \
      || { echo "::error::go list が失敗し、$pkg を引くかを判定できません。上の go の出力を見てください"; exit 1; }
    if ! grep -qxF "$pkg" <<<"$deps"; then
      echo "変更パッケージは $pkg を引かないので、-race 用は温めません"
      exit 0
    fi ;;
  *) echo "::error::使い方: ci-warm-ec2.sh [race <パッケージ>…]"; exit 2 ;;
esac

log="$(mktemp)"
trap 'rm -f "$log"' EXIT
start=$SECONDS
rc=0
GOMAXPROCS=1 GOGC=50 go build "${flags[@]}" "$pkg" >"$log" 2>&1 || rc=$?
cat "$log"
if [ "$rc" -ne 0 ]; then
  if grep -q 'signal: killed' "$log"; then
    echo "::error::$pkg（$label）のコンパイルが kill されました。メモリ不足の疑いです（runner の上限は 3g）。再実行だけでは直らないことがあります。deploy/ci-runner/README.md の「runner だけは、キャッシュを温めて Targeted checks を通すまでが入れ替え」を見てください"
  else
    echo "::error::$pkg（$label）を先にコンパイルできませんでした（終了コード $rc）。メモリ不足ではない失敗です。上の go の出力を見てください"
  fi
  exit "$rc"
fi
echo "$pkg（$label）はキャッシュに在ります（$((SECONDS - start)) 秒）"
