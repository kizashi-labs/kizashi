# 強制版（-ebpf / -prevention.exe）を焼くための道具だけの image。
# scripts/release/prepare-remote.sh が検証 EC2 の上で建て、build-forced.sh をこの中で流す。
#
# ubuntu:24.04 にしてあるのは、これまで強制版を焼いていた GitHub のランナー
# （agent-ebpf.yml の ubuntu-24.04）と clang・libbpf を揃えるため。BTF だけは
# 焼く機械のカーネルから読む（コンテナはホストのカーネルを使う）。
# 道具の一覧は agent-ebpf.yml の「Install eBPF toolchain」と同じ。
FROM ubuntu:24.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      clang llvm libbpf-dev libelf-dev zlib1g-dev pkg-config libssl-dev gcc make git \
      ca-certificates golang-go \
 && rm -rf /var/lib/apt/lists/*
# bpftool はソースから（agent-ebpf.yml と同じ取り方）。
RUN git clone --depth 1 --recurse-submodules https://github.com/libbpf/bpftool.git /tmp/bpftool \
 && make -C /tmp/bpftool/src \
 && install -m 0755 /tmp/bpftool/src/bpftool /usr/local/bin/bpftool \
 && rm -rf /tmp/bpftool
# apt の go は古い。agent/go.mod が求める版を取りに行かせる（取った物は GOMODCACHE に残る）。
ENV GOTOOLCHAIN=auto
# 作業ツリーはホストの uid、ここは root。git の所有者検査で vcs の刻印が落ちないように。
RUN git config --system --add safe.directory '*'
