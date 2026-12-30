#!/bin/bash
# 強制版（防御を持つ variant）の 2 本を、渡したソースの木から焼く。
#
#   build-forced.sh <リポジトリの根> <出力先>
#
#   edr-agent-linux-amd64-ebpf                -tags "ebpf prevention"（LSM 強制・改ざん防止）
#   edr-agent-windows-amd64-prevention.exe    -tags prevention（カーネルドライバ連携）
#
# 版は <根>/server/VERSION から焼く（-X main.version）。各ファイルに .sha256 を付ける。
#
# ── 呼ぶ所は 2 つ ─────────────────────────────────────────────────────────
#
#   scripts/release/prepare-remote.sh   配る一式を組むとき（検証 EC2 の上、ubuntu:24.04 の
#                                       コンテナの中）。**配る物はここで焼いたもの**
#   .github/workflows/shipped-binaries.yml
#                                       PR と週次。同じスクリプトで焼いて、版・タグ・
#                                       埋め込まれた第三者モジュールの許諾を測る
#
# 以前は agent-ebpf.yml / agent-windows-prevention.yml が焼いて main の downloads/ に
# コミットし、prepare はそれを `git show <SHA>:downloads/…` で取り出していた
# （2 週間で 84 コミット。リポジトリが太る原因の一部）。しかも両ワークフローは
# ホストのランナーでしか動かないので、**Actions の予算が切れている間は次の版を
# 組めなかった**（2026-12-14 から。1.4.59 が最後）。いまはどちらも起きない。
#
# ★**焼く手順は agent-ebpf.yml / agent-windows-prevention.yml と同じにしてある。**
#   あちらは今も PR と main で「焼けること」を確かめる検査として残っている。
#   片方だけ変えないこと（bpf2go の一覧・タグ・ldflags）。
#
# ★**eBPF の生成物は、焼いた機械のカーネルの BTF から作る vmlinux.h に依る。**
#   CO-RE なので型の配置の差は読み込み時に解決されるが、生成物のバイト列は
#   機械ごとに変わる。焼く場所を変えたら、最初の版で実機に読み込まれることを
#   確かめること（docs/ops/リリース一式の組み立て.md）。
#
# 要るもの: go（agent/go.mod の版。GOTOOLCHAIN=auto で取りに行ってよい）、clang、
#           bpftool（BPFTOOL で場所を渡せる）、/sys/kernel/btf/vmlinux
set -euo pipefail

[ $# -eq 2 ] || { echo "使い方: $0 <リポジトリの根> <出力先>" >&2; exit 2; }
ROOT=$(cd "$1" && pwd)
mkdir -p "$2"
OUT=$(cd "$2" && pwd)
BPFTOOL=${BPFTOOL:-bpftool}

VERSION=$(tr -d '[:space:]' < "$ROOT/server/VERSION")
[ -n "$VERSION" ] || { echo "server/VERSION が空です" >&2; exit 2; }

# 道具が無ければ、何も焼かずに止める（半端な一式を出さない）。
test -r /sys/kernel/btf/vmlinux || {
  echo "このカーネルに BTF がありません (/sys/kernel/btf/vmlinux)。vmlinux.h を作れないので eBPF を生成できません" >&2
  exit 2
}
for c in go clang "$BPFTOOL"; do
  command -v "$c" >/dev/null || { echo "$c がありません" >&2; exit 2; }
done
echo "焼き込む版: $VERSION" >&2
go version >&2
clang --version | head -1 >&2

cd "$ROOT/agent"

# ── eBPF の生成（agent-ebpf.yml の「Generate vmlinux.h + prevention/tamper bpf objects」と同じ）
"$BPFTOOL" btf dump file /sys/kernel/btf/vmlinux format c > ebpf/vmlinux.h
gen() { # gen <build タグ> <識別子> <ソース>
  (cd internal/platform/linux && GOPACKAGE=linux go run github.com/cilium/ebpf/cmd/bpf2go \
    -tags "$1" -cc clang \
    -cflags "-O2 -g -target bpf -D__TARGET_ARCH_x86" \
    "$2" "../../../ebpf/$3")
}
gen "ebpf prevention" PreventionLSM        prevention_lsm.bpf.c
gen "ebpf prevention" TamperLSM            tamper_lsm.bpf.c
gen "ebpf prevention" CredAccessLSM        credaccess_lsm.bpf.c
gen "ebpf prevention" NetworkMonitor       network_monitor.bpf.c
gen "ebpf prevention" FilelessMonitor      fileless_monitor.bpf.c
gen "ebpf"            FileMonitor          file_monitor.bpf.c
gen "ebpf prevention" HostIntegrityMonitor hostintegrity_monitor.bpf.c
gen "ebpf prevention" TLSMonitor           tls_monitor.bpf.c

# ── 焼く（行の形はワークフローと同じ。agentdist の試験が `-o <名前>` の行を読んで
#    `-X main.version=${VERSION}` が渡っていることを確かめる）
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags "ebpf prevention" -ldflags="-s -w -X main.version=${VERSION}" \
  -o edr-agent-linux-amd64-ebpf ./cmd/agent/...
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -tags prevention -ldflags="-s -w -X main.version=${VERSION}" \
  -o edr-agent-windows-amd64-prevention.exe ./cmd/agent/...
mv -f edr-agent-linux-amd64-ebpf edr-agent-windows-amd64-prevention.exe "$OUT/"

# ── 焼けた物を確かめる（どれか 1 つでも外れたら、一式を出さない）
rc=0
for f in edr-agent-linux-amd64-ebpf edr-agent-windows-amd64-prevention.exe; do
  info=$(go version -m "$OUT/$f")
  case "$info" in
    *"-X main.version=${VERSION}"*) ;;
    *) echo "✗ $f: 版 $VERSION が焼けていません" >&2; rc=1 ;;
  esac
  tags=$(printf '%s\n' "$info" | sed -n 's/.*-tags=\([^ ]*\).*/\1/p' | head -1)
  case ",$tags," in
    *,prevention,*) ;;
    *) echo "✗ $f: build タグに prevention がありません（tags=$tags）" >&2; rc=1 ;;
  esac
done
# 既定ビルドを prevention 版の名前で配ると、防御が入っていないことが外形から分からない
# （agent-windows-prevention.yml の「Assert the binary really is the prevention variant」と同じ）。
grep -qa 'KizashiPrevention' "$OUT/edr-agent-windows-amd64-prevention.exe" || {
  echo "✗ edr-agent-windows-amd64-prevention.exe に KizashiPrevention の参照がありません" >&2; rc=1; }
[ $rc -eq 0 ] || { rm -f "$OUT/edr-agent-linux-amd64-ebpf" "$OUT/edr-agent-windows-amd64-prevention.exe"; exit 1; }

(cd "$OUT" && for f in edr-agent-linux-amd64-ebpf edr-agent-windows-amd64-prevention.exe; do
  sha256sum "$f" > "$f.sha256"
done)
echo "焼けました: $OUT/edr-agent-linux-amd64-ebpf, $OUT/edr-agent-windows-amd64-prevention.exe（版 $VERSION）" >&2
