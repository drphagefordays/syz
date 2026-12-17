# syntax=docker/dockerfile:1.7
#
# M10: base images are pinned by digest (tag kept for readability). Refresh with
#   docker buildx imagetools inspect <image>:<tag>
# Dependency installs are strictly lockfile-based: no fallback that would
# silently resolve new versions.

# Stage 1: Build static Vite SPA (embeds zero demo/mock adapters)
FROM node:20-alpine@sha256:fb4cd12c85ee03686f6af5362a0b0d56d50c58a04632e6c0fb8363f609372293 AS web-builder
RUN corepack enable && corepack prepare pnpm@9.15.4 --activate
WORKDIR /app
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml tsconfig.base.json ./
COPY packages/crypto/package.json packages/crypto/
COPY web/package.json web/
RUN pnpm install --frozen-lockfile
COPY packages/crypto packages/crypto
COPY web web
RUN pnpm --filter @syz/web build

# Stage 2: Build single static Rust release binary embedding web/dist/
FROM rust:1-alpine@sha256:b8769b1979dc43609b76fbdedeef1cf9eab05958d18dea18cf8a73e6f50a4ba8 AS server-builder
RUN apk add --no-cache musl-dev pkgconfig openssl-dev openssl-libs-static perl make
ENV OPENSSL_STATIC=1
ENV OPENSSL_LIB_DIR=/usr/lib
ENV OPENSSL_INCLUDE_DIR=/usr/include
WORKDIR /app/server
COPY server/Cargo.toml server/Cargo.lock ./
COPY server/migrations ./migrations
COPY server/src ./src
COPY --from=web-builder /app/web/dist /app/web/dist
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/server/target \
    cargo build --release --locked \
 && mkdir -p /out \
 && cp /app/server/target/release/syz-server /out/syz-server

# Stage 3: Minimal runtime image (non-root, no shell needed at runtime)
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache ca-certificates tzdata \
 && adduser -D -H -u 10001 syz
USER 10001:10001
WORKDIR /app
COPY --from=server-builder /out/syz-server /usr/local/bin/syz-server
EXPOSE 8080
ENV SYZ_BIND_ADDR=0.0.0.0:8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/api/v1/health || exit 1
ENTRYPOINT ["/usr/local/bin/syz-server"]
CMD ["serve"]
