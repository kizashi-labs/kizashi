# syntax=docker/dockerfile:1
# EDR Platform — Server multi-stage build
# Build context must be the repo root (parent of server/):
#   docker build -f server/Dockerfile --target api .
# Produces two targets: 'api' and 'ingestion'

FROM golang:1.27.5-alpine AS builder
WORKDIR /build

# GIT_COMMIT is passed via --build-arg or docker-compose args.
# Falls back to "unknown" when building without git context.
ARG GIT_COMMIT=unknown

# VERSION is passed via --build-arg from CI (docker.yml uses metadata-action's
# {{version}} output, which strips the leading "v" from semver tags) or from
# docker-compose. Falls back to the contents of server/VERSION (a checked-in
# file kept in sync with the latest tag) when no build-arg is provided, and
# finally to "dev" if even VERSION is missing. The cascading fallback means
# local `docker compose build` always picks up the right version too.
ARG VERSION=

RUN apk add --no-cache git ca-certificates tzdata

# Copy proto module first (needed for replace directive)
COPY proto/gen/go ./proto/gen/go

# Copy server module and download dependencies
COPY server/go.mod server/go.sum ./server/
WORKDIR /build/server
RUN go mod download

# Copy server source
COPY server/ .

# Build API server
# Version is read from server/VERSION file (update this file to bump the release version).
# BuildDate and Commit are injected at compile time.
RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w \
      -X main.Version=${VERSION:-$(cat VERSION 2>/dev/null | tr -d '[:space:]' || echo dev)} \
      -X main.BuildDate=$(date -u +%Y-%m-%d) \
      -X main.Commit=${GIT_COMMIT}" \
    -o /bin/api-server ./cmd/api/

# Build Ingestion server
# **3 サービスとも同じ印を焼く。** 以前は api だけで、ingestion・detection が
# どの世代かはタグからしか分からなかった（2026-10-26: api だけ作り直していて、
# ingestion は 4 日・detection は 11 日前の世代のまま #1615 が効いていなかった）。
RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w \
      -X main.Version=${VERSION:-$(cat VERSION 2>/dev/null | tr -d '[:space:]' || echo dev)} \
      -X main.BuildDate=$(date -u +%Y-%m-%d) \
      -X main.Commit=${GIT_COMMIT}" \
    -o /bin/ingestion-server ./cmd/ingestion/

# Build Detection server
RUN CGO_ENABLED=0 GOOS=linux go build \
    -ldflags="-s -w \
      -X main.Version=${VERSION:-$(cat VERSION 2>/dev/null | tr -d '[:space:]' || echo dev)} \
      -X main.BuildDate=$(date -u +%Y-%m-%d) \
      -X main.Commit=${GIT_COMMIT}" \
    -o /bin/detection-server ./cmd/detection/

# ── Agent builder ─────────────────────────────
FROM golang:1.27.5-alpine AS agent-builder
WORKDIR /build

# VERSION mirrors the builder stage so the agent reports an accurate version
# (dashboard "agent version" column + update-check comparison). docker.yml
# already passes this build-arg; previously the agent-builder did not declare
# ARG VERSION, so the value was silently dropped and every agent reported 0.1.0.
ARG VERSION=

RUN apk add --no-cache git ca-certificates

# Copy proto module
COPY proto/gen/go ./proto/gen/go

# server/VERSION is the version fallback (kept in sync with the release tag),
# matching the api/ingest/detect builds in the `builder` stage.
COPY server/VERSION /build/VERSION

# Copy agent module and download dependencies
COPY agent/go.mod agent/go.sum ./agent/
WORKDIR /build/agent
RUN go mod download

# Copy agent source
COPY agent/ .

# Cross-compile agent for all major platforms, injecting main.version
# (build-arg VERSION, else server/VERSION file, else "dev").
#
# linux/amd64 は `-tags ebpf` で建てる。これがサーバから配られる Linux エージェントの
# 実体で、タグ無しだと eBPF センサーが丸ごと落ちて /proc ポーリングへの縮退版になる
# (短命プロセスを取りこぼし、eBPF 由来の file / library / LSM テレメトリはゼロになる)。
# ci.yml の配布物は元から `-tags ebpf` 付きなので、ここだけが取り残されていた。
# 生成済みの bpf2go バインディングと .o はリポジトリにあるため、このステージに
# clang も BTF も要らない (CO-RE なのでビルドホストのカーネルにも依存しない)。
# ロードに失敗した端末は runEBPFProcessMonitor が警告を出して /proc 監視へ縮退する
# ので、eBPF の無いカーネルへ配っても安全側に倒れる。
#
# linux/arm64 はタグ無しのまま。バインディングは `-D__TARGET_ARCH_x86` で生成されて
# おり、arm64 向けの .o が無い。ci.yml の配布物も同じ理由で amd64 だけが ebpf 付き。
#
# windows/arm64 は技術的な制約ではなく単に漏れていた。ETW のコレクタはアーキテクチャ
# 非依存で、そのままクロスコンパイルできる。install.ps1 は PROCESSOR_ARCHITECTURE=12 を
# 'arm64' に解決して edr-agent-windows-arm64.exe を要求するため、これが無いと Windows on
# ARM だけはインストールが 404 で失敗していた (linux/arm64 や macOS は縮退版が入るのに対し、
# ここだけ何も入らない)。install.ps1 はサービスとして watchdog を登録するので、
# エージェント本体と watchdog の両方が要る。
# linux/amd64 は `-tags ebpf` で焼き、**同じものを `-ebpf` 付きの名前でも置く。**
#
# エージェントは自分のビルド版を名乗って更新を問い合わせる
# (`update-check?...&variant=ebpf`)。サーバは `edr-agent-linux-amd64-ebpf` を
# 探し、無ければ**更新を提示しない** —— eBPF/LSM の防御を持つ端末を、防御の
# 無いビルドへ黙って落とさないためのフェイルセーフ (update_handler.go)。
#
# ところがここは ebpf 版を default の名前でしか置いていなかった。結果、
# **eBPF 版の端末には更新が永久に案内されない。** 検証EC2 で実測 (2026-08-31):
#
#   WARN [update] 要求されたビルド版のバイナリが無いためアップデートを提示しません
#        variant=ebpf platform=linux arch=amd64 filename=edr-agent-linux-amd64-ebpf
#
# **別々にビルドはしない。** linux/amd64 を ebpf 版として配るのは意図された
# 設計で（他のプラットフォームはタグ無し）、default 名で取得してきた端末は
# これまでも eBPF 版を受け取っていた。そこを変えると、既存の端末が次の更新で
# 防御を失う。ここで要るのは「同じものに、要求される名前も与える」ことだけ。
#
# .sha256 は後段の glob が両方に付ける。
RUN AGENT_VERSION="${VERSION:-$(cat /build/VERSION 2>/dev/null | tr -d '[:space:]' || echo dev)}"; \
    LDFLAGS="-s -w -X main.version=${AGENT_VERSION}"; \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="$LDFLAGS" -o /downloads/edr-agent-windows-amd64.exe ./cmd/agent && \
    CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -ldflags="$LDFLAGS" -o /downloads/edr-agent-windows-arm64.exe ./cmd/agent

# Cross-compile the watchdog.
#
# ★ **版を焼き込む。** `cmd/watchdog` に `version` シンボルが無かった間、
# `-X main.version` はリンカに黙って捨てられていた（存在しないシンボルへの -X は
# エラーにならない）。出荷しているウォッチドッグは版を一切名乗れず、
# 「この端末のウォッチドッグは古いか」を誰も答えられなかった。
# 自動更新の要否判定はダイジェストで行う（版を持たない実体が出回っているため）ので、
# ここは人間とログのためにある。
#
# ★ **エージェントと同じ 6 つを建てる。** linux/arm64 と macOS が抜けていた。
# install.sh はどのプラットフォームでも watchdog を落としてから入れるので、
# 抜けている組み合わせは**インストール自体が 404 で失敗**する。加えて、
# ウォッチドッグの自動更新は署名済みマニフェストに載っている配布物しか引かない
# ので、抜けたままだと該当プラットフォームだけ永久に更新されない。
RUN AGENT_VERSION="${VERSION:-$(cat /build/VERSION 2>/dev/null | tr -d '[:space:]' || echo dev)}"; \
    LDFLAGS="-s -w -X main.version=${AGENT_VERSION}"; \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="$LDFLAGS" -o /downloads/edr-watchdog-windows-amd64.exe ./cmd/watchdog && \
    CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -ldflags="$LDFLAGS" -o /downloads/edr-watchdog-windows-arm64.exe ./cmd/watchdog && \
    CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -ldflags="$LDFLAGS" -o /downloads/edr-watchdog-darwin-amd64      ./cmd/watchdog && \
    CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -ldflags="$LDFLAGS" -o /downloads/edr-watchdog-darwin-arm64      ./cmd/watchdog

# Pre-compute SHA-256 sidecars so the download checksum endpoint and update-check
# read them instead of hashing the (~13MB) binaries on every request (busybox
# sha256sum; format "<hex>  <file>" matches computeOrReadSHA256). The glob is
# expanded before any .sha256 exists, so it matches only the binaries.
RUN cd /downloads && for f in edr-agent-* edr-watchdog-*; do sha256sum "$f" > "$f.sha256"; done

# ── API target ──────────────────────────────
FROM alpine:3.24 AS api
# 動いているコンテナの世代を docker inspect で読めるようにする
# （scripts/service-build-drift.sh が 3 サービスを突き合わせる）。
ARG GIT_COMMIT=unknown
LABEL org.opencontainers.image.revision=$GIT_COMMIT
RUN apk add --no-cache ca-certificates tzdata wget postgresql-client
COPY --from=builder /bin/api-server /api-server
COPY --from=builder /build/server/migrations /migrations
# **配布物はマウントに隠されない場所へ置きます。**
#
# AGENT_BIN_DIR（実際に配るディレクトリ）はホストの永続パスを bind-mount する
# 前提です —— 署名済みマニフェスト (release.json / .sig) はオフラインの鍵で
# 付けるので配布ディレクトリに置くしかなく、そこがイメージの中だと再ビルドの
# たびに消えます。署名しても次のデプロイで自動更新が 404 に戻る、回しようの
# ない運用になっていました。
#
# ここに焼いたものは api の起動時に AGENT_BIN_DIR へ展開されます
# (server/internal/dist)。マウントされていなければ既定の /downloads へ
# そのまま展開されるので、単体で docker run しても今までどおり配れます。
COPY --from=agent-builder /downloads /opt/edr/dist
# **api-server は uid 10001（edr）で動く**（見直し B8、2026-12-20）。
# 10001 にしたのは、ホストに同じ uid の利用者が居ないため。1000 にすると検証 EC2
# では ubuntu と同じ番号になり、/srv/downloads を ubuntu が書ける形になる。
#
# 書き込む置き場はここで 10001 の持ち物として作る。名前付きボリュームは初回の
# 載せ口でこの所有者を写し取るので、新しい配備はそのまま書ける。既存の
# （root 所有の）ボリュームは入口（api-entrypoint.sh）が起動のたびに直す。
RUN apk add --no-cache su-exec && \
    addgroup -S -g 10001 edr && \
    adduser -S -D -H -u 10001 -G edr -h /nonexistent -s /sbin/nologin edr && \
    mkdir -p /certs /downloads /run/edr-signer /run/edr-detect-db /var/backups/db && \
    chown edr:edr /certs /downloads /run/edr-signer /run/edr-detect-db /var/backups/db && \
    chmod 0700 /certs /var/backups/db && \
    chmod 0755 /downloads /run/edr-signer /run/edr-detect-db
COPY server/docker/api-entrypoint.sh /api-entrypoint.sh
RUN chmod 0755 /api-entrypoint.sh
ENV AGENT_BIN_DIR=/downloads
EXPOSE 8080 9090
ENTRYPOINT ["/api-entrypoint.sh"]

# ── Ingestion target ─────────────────────────
FROM alpine:3.24 AS ingestion
# 動いているコンテナの世代を docker inspect で読めるようにする
# （scripts/service-build-drift.sh が 3 サービスを突き合わせる）。
ARG GIT_COMMIT=unknown
LABEL org.opencontainers.image.revision=$GIT_COMMIT
RUN apk add --no-cache ca-certificates tzdata wget
COPY --from=builder /bin/ingestion-server /ingestion-server
EXPOSE 9091
USER nobody:nobody
ENTRYPOINT ["/ingestion-server"]

# ── Detection target ──────────────────────────
FROM alpine:3.24 AS detection
# 動いているコンテナの世代を docker inspect で読めるようにする
# （scripts/service-build-drift.sh が 3 サービスを突き合わせる）。
ARG GIT_COMMIT=unknown
LABEL org.opencontainers.image.revision=$GIT_COMMIT
RUN apk add --no-cache ca-certificates tzdata
COPY --from=builder /bin/detection-server /detection-server
EXPOSE 8083
USER nobody:nobody
ENTRYPOINT ["/detection-server"]

# ── Production target (alias for api) ─────────
# Used by docker-compose.prod.yml (target: production)
FROM api AS production
