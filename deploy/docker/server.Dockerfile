# EDR Platform Server - Multi-stage Dockerfile
# Build: docker build --build-arg SERVICE=api -t edr-server-api .
#        docker build --build-arg SERVICE=ingestion -t edr-server-ingest .
#        docker build --build-arg SERVICE=detection -t edr-server-detect .

ARG SERVICE=api
ARG GO_VERSION=1.27.5

# ─── Build Stage ──────────────────────────────────────────────
FROM golang:${GO_VERSION}-alpine AS builder

ARG SERVICE

WORKDIR /build

# Install build dependencies
RUN apk add --no-cache \
    git \
    gcc \
    musl-dev \
    ca-certificates \
    tzdata

# Copy proto module (replace directive points to ../proto/gen/go)
COPY proto/gen/go /proto/gen/go

# Download dependencies first (layer caching)
COPY server/go.mod server/go.sum ./
RUN go mod download

# Copy source
COPY server/ .

# Build the specific service
# **-X は大文字の main.Version / main.Commit。** 以前は `-X main.version` で、server の
# main パッケージには小文字の version が無いため、リンカが黙って捨てていた。
# `git describe` も .git を写していないので常に dev だった。server/Dockerfile と同じ印を焼く。
ARG GIT_COMMIT=unknown
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build \
    -ldflags="-w -s \
      -X main.Version=$(cat VERSION 2>/dev/null | tr -d '[:space:]' || echo dev) \
      -X main.BuildDate=$(date -u +%Y-%m-%d) \
      -X main.Commit=${GIT_COMMIT}" \
    -o /app/server \
    ./cmd/${SERVICE}

# ─── Runtime Stage ────────────────────────────────────────────
FROM alpine:3.20

ARG SERVICE
ARG GIT_COMMIT=unknown
LABEL org.opencontainers.image.revision=$GIT_COMMIT
ENV SERVICE_NAME=${SERVICE}

# Security: run as non-root
RUN addgroup -g 1000 edr && \
    adduser -D -u 1000 -G edr edr

# Runtime dependencies
RUN apk add --no-cache \
    ca-certificates \
    tzdata \
    curl

WORKDIR /app

# Copy binary and certs
COPY --from=builder /app/server /app/server
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/

# Timezone
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
ENV TZ=Asia/Tokyo

# Create necessary directories
RUN mkdir -p /app/rules && chown -R edr:edr /app

# api が書き、ingestion / detection が読み取りのみで載せる共有ボリュームの載せ先。
# **イメージの中に edr 所有で作っておくこと。** 空の名前付きボリュームは、載せ先が
# イメージに在ればその所有者と権限を引き継ぎ、無ければ root 所有で作られる。
# この版の api は edr（uid 1000）で動くので、無いと署名口の共有鍵
# （/run/edr-signer/token）も DB ロールのパスワードも書けない。
RUN mkdir -p /run/edr-signer /run/edr-detect-db && \
    chown edr:edr /run/edr-signer /run/edr-detect-db

USER edr

EXPOSE 8080 9090

HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD curl -f http://localhost:8080/health || exit 1

ENTRYPOINT ["/app/server"]
