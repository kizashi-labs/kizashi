#!/usr/bin/env bash
# scripts/go-test-split.sh の挙動を、使い捨ての Go モジュールで測る。
# `Server Tests (Go)` から TestSplitGoTestsRunEveryTest（envcheck）が呼ぶ。
set -uo pipefail
script="$(cd "$(dirname "$0")/.." && pwd)/go-test-split.sh"
w="$(mktemp -d)"; trap 'rm -rf "$w"' EXIT
export SPLIT_FLAGS="" GOFLAGS="" GOWORK=off
mkdir -p "$w/m/a" "$w/m/b"; cd "$w/m" || exit 1
printf 'module split.example\n\ngo 1.21\n' > go.mod
cat > a/a_test.go <<'GO'
package a

import (
	"fmt"
	"os"
	"testing"
	"time"
)

func TestOne(t *testing.T)   { t.Run("sub", func(t *testing.T) {}) }
func TestTwo(t *testing.T)   { fmt.Print("改行なし") }
func TestThree(t *testing.T) {
	if os.Getenv("SPLIT_FAIL") != "" {
		t.Fatal("わざと落とす")
	}
}
func TestFour(t *testing.T) {
	if os.Getenv("SPLIT_SLOW") != "" {
		time.Sleep(20 * time.Second)
	}
}
func TestFive(t *testing.T) {}
GO
cat > b/b_test.go <<'GO'
package b

import "testing"

func TestOnly(t *testing.T) {}
func TestPair(t *testing.T) {}
GO
n=0; bad=0
ok() { n=$((n + 1)); if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "NG   $1（$2 のはずが $3）"; bad=$((bad + 1)); sed 's/^/     /' "$w/out"; fi; }
has() { grep -qF -- "$1" "$w/out" && echo yes || echo no; }
go_split() { bash "$script" "$@" > "$w/out" 2>&1; }

export SPLIT_DIR="$w/d1"
go_split run 1 2 ./a ./b; ok "前半が通る" 0 $?
go_split check 2 ./a ./b; ok "後半を流していないと赤" 1 $?
ok "走らなかった試験を名指しする" yes "$(has TestFour)"
go_split run 2 2 ./a ./b; ok "後半が通る" 0 $?
go_split check 2 ./a ./b; ok "両方流せば通る" 0 $?
ok "全件が 1 回ずつ走った" yes "$(has '全 5 件のうち 5 件が走りました')"
go_split check 2 ./a ./c; ok "一覧の無いパッケージは赤" 1 $?

export SPLIT_DIR="$w/d2"
SPLIT_FAIL=1 go_split run 1 2 ./a ./b; ok "落ちた試験があれば赤" 1 $?
ok "落ちた試験の中身を出す" yes "$(has わざと落とす)"
SPLIT_SLOW=1 SPLIT_TIMEOUT=1s go_split run 2 2 ./a; ok "時間切れは赤" 1 $?
ok "時間切れだと分かる" yes "$(has 'test timed out')"

export SPLIT_DIR="$w/d3"
printf 'package b\n\nfunc broken( {\n' > b/b_test.go
go_split run 1 2 ./a ./b; ok "ビルドできなければ赤" 1 $?
go_split run 3 2 ./a; ok "範囲外の分け方は断る" 2 $?

[ "$bad" = 0 ] || { echo "$n 件中 $bad 件が意図と違います"; exit 1; }
echo "$n 件すべて意図どおりです"
