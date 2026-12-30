# エージェントのバイナリを組み立てるだけの Dockerfile。`deploy.sh --build-agent` が
# `--target builder` で焼き、/out から取り出す。
#
# コンテナで動かすためのイメージではない。コンテナ版のエージェントは提供していない。
FROM golang:1.27.5-alpine AS builder

WORKDIR /build

# Install build dependencies
RUN apk add --no-cache git make

# Copy go.mod and go.sum first for layer caching
COPY agent/go.mod agent/go.sum ./
COPY proto/gen/go /proto/gen/go

RUN go mod download

# Copy source
COPY agent/ .

# Version injected at build time (e.g. --build-arg AGENT_VERSION=0.2.0)
ARG AGENT_VERSION=0.1.0

# Build agent and watchdog for Linux and Windows
RUN CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 \
    go build -ldflags="-s -w -X main.version=${AGENT_VERSION}" -o /out/edr-agent       ./cmd/agent && \
    CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 \
    go build -ldflags="-s -w"                                  -o /out/edr-watchdog    ./cmd/watchdog && \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
    go build -ldflags="-s -w -X main.version=${AGENT_VERSION}" -o /out/edr-agent.exe   ./cmd/agent && \
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
    go build -ldflags="-s -w"                                  -o /out/edr-watchdog.exe ./cmd/watchdog
