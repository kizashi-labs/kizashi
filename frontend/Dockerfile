# syntax=docker/dockerfile:1
# EDR Platform — Frontend Next.js build

FROM node:24-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm install --legacy-peer-deps && \
    npm install --no-save @next/swc-linux-x64-musl 2>/dev/null || true

# sharp を出荷物から外す。
#
# sharp のネイティブビルド (@img/sharp-*) は "Apache-2.0 AND
# LGPL-3.0-or-later" で、libvips 由来の LGPL を含む。LGPL は自社ソースの
# 開示までは求めないが、本文の同梱と再リンク可能性の担保を要求する。
# 出荷物にコピーレフトを入れない方針（scripts/gen_notice.py のゲート）と
# 両立しないため、イメージに入れない。
#
# 使っていないものを外しているだけである。next/image はアプリ内で 1 箇所も
# 使われておらず、next.config.js は images.unoptimized: true。したがって
# 最適化経路そのものが動かない。
#
# ここを消すと sharp が復活し、gen_notice.py が LGPL を検出して落ちる。
# 「NOT_SHIPPED に載っているのに実際は入っている」状態を作らないよう、
# gen_notice.py はこの行の存在を確認している。
RUN rm -rf node_modules/sharp node_modules/@img

FROM node:24-alpine AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .

ARG NEXT_PUBLIC_API_URL=http://localhost:8080
ENV NEXT_PUBLIC_API_URL=$NEXT_PUBLIC_API_URL

ARG API_URL=http://localhost:8080
ENV API_URL=$API_URL

# モックデータは**明示的に有効にしたときだけ**入る。
#
# ここは長らく `ENV NEXT_PUBLIC_USE_MOCK=true` の直書きで、「本番リリース時は
# false に変更すること」というコメントだけが添えられていた。ARG ですらない
# ので build-arg で上書きも出来ず、**このファイルから焼いたイメージは全部
# モック有効**だった。検証環境の内部脅威画面が、API が 400 を返している間
# ずっと「田中 健二 / 営業部 / 3月18日」を 6 件出していたのがそれ。
#
# 既定は false。デモ用に欲しいときだけ
# `--build-arg NEXT_PUBLIC_USE_MOCK=true`（compose なら .env）で入れる。
ARG NEXT_PUBLIC_USE_MOCK=false
ENV NEXT_PUBLIC_USE_MOCK=$NEXT_PUBLIC_USE_MOCK
ENV NEXT_TELEMETRY_DISABLED=1

RUN npm run build

FROM node:24-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1

RUN addgroup --system --gid 1001 nodejs && \
    adduser --system --uid 1001 nextjs

COPY --from=builder /app/public ./public
COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./.next/static

# どの世代を焼いたかをイメージに刻む。
#
# ★**frontend にだけ無かった。** server 側（api / ingestion / detection / updater）は
# `LABEL org.opencontainers.image.revision` を持つのに frontend は持たず、
# `scripts/service-build-drift.sh` は frontend の世代を**タグからの推定**に落として
# いた。タグは付け替えられるので世代の証拠にならない（#1986 で updater に入れた
# ときの漏れ）。
#
# compose から `GIT_COMMIT` を渡す。渡されなければ `unknown` が入り、
# 照合側が「ラベルが無い」と同じ扱いで報告する。
ARG GIT_COMMIT=unknown
LABEL org.opencontainers.image.revision=$GIT_COMMIT

USER nextjs
EXPOSE 3000
ENV PORT=3000
ENV HOSTNAME="0.0.0.0"

CMD ["node", "server.js"]

# ── Production target (alias for runner) ─────────
# Used by docker-compose.prod.yml (target: production)
#
# ★`ARG`/`LABEL` はステージごとなので、**ここでも刻み直す**。`FROM runner` は
# ラベルを継がない（継ぐのはファイルシステムと設定の一部だけ）。入れ忘れると
# prod の構成だけラベルが無く、**照合がタグからの推定に落ちる**。
FROM runner AS production
ARG GIT_COMMIT=unknown
LABEL org.opencontainers.image.revision=$GIT_COMMIT
