# Actions の予算ブロック中に、軽い検査だけを回すセルフホストランナー。
# 使い方と権限の考え方は README.md。
#
# 第三者のランナーイメージは使わない。公式 tarball を sha256 で照合して入れる。
FROM ubuntu:24.04

# ★**この版には期限がある。** GitHub は古い版にジョブを渡さなくなり、`--disableupdate`
# なので自動では上がらない。期限は CI の注釈「Runner Version … will no longer be able
# to run jobs」に出る。見方と上げ方は README.md の「ランナーの版には期限がある」。
ARG RUNNER_VERSION=2.339.1
ARG RUNNER_SHA256=54f810059f43463d2caf9d57fec2fc04fab8f57fd207c6d77be57ff7f07ba11f

# build-essential は `go test -race` のため（cgo が要る）。素の ubuntu には
# gcc が無く、-race 無しで通っても「競合が無い」証拠にならない（2026-08-18 実測）。
# python3-yaml は workflow-lint、postgresql-client は migration の適用と
# ジョブごとの DB の作成・削除、jq/curl は Merge Gate の radar が使う。
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ca-certificates curl git jq tar xz-utils unzip \
      build-essential python3 python3-yaml postgresql-client \
 && rm -rf /var/lib/apt/lists/*

# ★**eBPF の道具は image に入れる。ジョブ側では入れられない。**
#
# `agent-ebpf.yml` は GitHub ホストでは `sudo apt-get install` で clang などを
# 入れ、bpftool をソースから建てている。**このランナーではそれができない** ——
# 下の `USER runner`（uid 1001）で動き、**sudo は入っていない**（入れると
# ジョブが root を取れることになるので、入れない）。だから `runs-on` を
# この label に差し替えるだけでは、`Install eBPF toolchain` の段で落ちる。
#
# パッケージ名は、`agent-ebpf.yml` が ubuntu-24.04 で実際に使っているものと
# 同じ並び（gcc / make / git は上の層に入っている）。bpftool も同じ手順で
# 建てる —— apt の `bpftool` はランナーのカーネルに対する候補が無く、
# カーネル非依存のものをソースから建てるのが既に実績のある形。
#
# ★**手元ではこの層のビルドを確かめていません**（このコンテナに docker の
# デーモンが無い）。パッケージ名と bpftool の建て方がワークフローの実績と
# 同じであることは確認しましたが、**image が建つかは運用側の
# `up -d --build` が最初の実測**になります。
#
# ★ bpftool は版を固定していません。上の runner / gh は tarball を sha256 で
# 照合していますが、bpftool はソースからなので同じ形にできません。既定枝の
# 先端を建てます（ワークフローが実績として使っているのと同じ）。**固定するなら
# ここに `--branch <tag>` を足してください**（この環境からは tag の存在を
# 確かめられなかったので、実績のある形を据え置きました）。
#
# ★★**`libssl-dev` が要ります。実測 2026-10-28、これが無くてビルドが落ちました:**
#
#	sign.c:16:10: fatal error: openssl/opensslv.h: No such file or directory
#	make: *** [Makefile:294: /tmp/bpftool/src/bootstrap/sign.o] Error 1
#
# 上の「版を固定していない」の帰結です。bpftool の既定枝が署名機能
# （`src/sign.c`）を持つようになり、**コードを 1 行も変えずに必要な
# パッケージが増えました。** GitHub ホストでは気づけません —— あちらの
# ランナー image は OpenSSL の開発ヘッダを最初から持っているので、
# 同じ `make` が通ります。**この層が薄いから出た**（`--no-install-recommends`
# の最小構成）。
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      clang llvm libbpf-dev libelf-dev zlib1g-dev pkg-config libssl-dev \
 && rm -rf /var/lib/apt/lists/* \
 && git clone --depth 1 --recurse-submodules https://github.com/libbpf/bpftool.git /tmp/bpftool \
 && make -C /tmp/bpftool/src -j"$(nproc)" \
 && install -m 0755 /tmp/bpftool/src/bpftool /usr/local/bin/bpftool \
 && rm -rf /tmp/bpftool \
 && clang --version | head -1 \
 && bpftool version

# gh は #1372 の radar（scripts/migration_collision_radar.py が `gh api` を呼ぶ）のため。
# GitHub ホストのランナーには最初から入っているが、ここに無いと radar が
# 「判定できない」(終了 2) になり、PR 上でも main への push でも毎回赤くなる。
ARG GH_VERSION=2.101.0
ARG GH_SHA256=9bca2d1c16825f109907a23307628a2f0698fbf99662b73a5cf0b020293072b8
RUN curl -fsSL -o /tmp/gh.tgz \
      "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_amd64.tar.gz" \
 && echo "${GH_SHA256}  /tmp/gh.tgz" | sha256sum -c - \
 && tar xzf /tmp/gh.tgz -C /tmp \
 && install -m 0755 "/tmp/gh_${GH_VERSION}_linux_amd64/bin/gh" /usr/local/bin/gh \
 && rm -rf /tmp/gh.tgz "/tmp/gh_${GH_VERSION}_linux_amd64"

# ★**aws CLI は image に入れる。ジョブ側では入れられない**（上の eBPF と同じ理由。
# `sudo` が無く、`USER runner` で動く）。
#
# `heartbeat.yml` の `notify-path` は `deploy/scripts/ssm-run.sh` 越しに SSM を
# 叩く。**ジョブの `run:` に `aws` の字は出てこない**ので、ワークフローを読んだ
# だけでは必要だと分からない。
#
# ★★**実測 2026-11-24〜29、毎時の Heartbeat が 5 日間赤でした:**
#
#	deploy/scripts/ssm-run.sh: line 172: aws: command not found
#
# 最後の緑は 11-24 05:15Z で、**ランナーは GitHub ホスト**だった
# （`runs-on` は `${{ vars.CI_RUNNER_LIGHT || vars.CI_RUNNER || 'ubuntu-latest' }}`。
# 変数が空のあいだは `ubuntu-latest` に落ち、あちらには aws CLI が最初から
# 入っている）。11-24 09:16Z に `CI_RUNNER_LIGHT` が設定された瞬間、このジョブは
# ここへ移り、**道具が無いので検査そのものが走らなくなりました**。後段の
# 「検知そのものが壊れていないか」は skipped。**赤は出ていたが、通知経路が
# 壊れているかどうかは 5 日間誰も測っていない**状態でした（「未実行は判定で
# はない」）。#1596 で Heartbeat を自前へ退避させた時点では変数が空だったので、
# この穴は出ていませんでした。
#
# ★ ubuntu 24.04 に `awscli` の apt パッケージはありません（実測:
# `Package 'awscli' has no installation candidate`）。公式 zip を入れます。
#
# ★ sha256 は**こちらで測った値**です（2026-11-29、版つき URL から取得）。
# 上の gh / runner はリリースページが公表している値を写していますが、AWS は
# 版ごとの sha256 を公表していないので同じ形にできません。**署名（.sig）の
# 照合はしていません。** 役目は「バイトが変わったら気づく」ところまでです。
ARG AWSCLI_VERSION=2.33.9
ARG AWSCLI_SHA256=fdf377b9c5bf0caeb25965276d92c86728e395003b857cc92a61dd936f35cec2
RUN curl -fsSL -o /tmp/awscli.zip \
      "https://awscli.amazonaws.com/awscli-exe-linux-x86_64-${AWSCLI_VERSION}.zip" \
 && echo "${AWSCLI_SHA256}  /tmp/awscli.zip" | sha256sum -c - \
 && unzip -q /tmp/awscli.zip -d /tmp \
 && /tmp/aws/install \
 && rm -rf /tmp/awscli.zip /tmp/aws \
 && aws --version

RUN useradd -m -u 1001 runner
WORKDIR /home/runner/actions-runner

# 名前付きボリュームは、イメージ内の同じパスの所有者を引き継ぐ。無いと root 所有で
# 作られ、非 root のランナーが _work/_temp を作れずに全ジョブが steps=0 で落ちる（実測）。
RUN curl -fsSL -o runner.tgz \
      "https://github.com/actions/runner/releases/download/v${RUNNER_VERSION}/actions-runner-linux-x64-${RUNNER_VERSION}.tar.gz" \
 && echo "${RUNNER_SHA256}  runner.tgz" | sha256sum -c - \
 && tar xzf runner.tgz && rm runner.tgz \
 && ./bin/installdependencies.sh \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /home/runner/actions-runner/_work /home/runner/state /home/runner/toolcache /home/runner/.cache /home/runner/go \
 && chown -R runner:runner /home/runner

COPY --chown=runner:runner entrypoint.sh /home/runner/entrypoint.sh
RUN chmod 0755 /home/runner/entrypoint.sh

USER runner
ENTRYPOINT ["/home/runner/entrypoint.sh"]
