# syntax=docker/dockerfile:1.7

# Stage 1: Build static Vite SPA (embeds zero demo/mock adapters)
FROM node:20-alpine AS web-builder
RUN corepack enable && corepack prepare pnpm@9.15.4 --activate
WORKDIR /app
COPY package.json pnpm-workspace.yaml pnpm-lock.yaml* tsconfig.base.json ./
COPY packages/crypto/package.json packages/crypto/
COPY web/package.json web/
RUN pnpm install --frozen-lockfile || pnpm install
COPY packages/crypto packages/crypto
COPY web web
RUN pnpm --filter @syz/web build

# Stage 2: Build single static Rust release binary embedding web/dist/
FROM rust:1-alpine AS server-builder
RUN apk add --no-cache musl-dev pkgconfig openssl-dev openssl-libs-static perl make
ENV OPENSSL_STATIC=1
ENV OPENSSL_LIB_DIR=/usr/lib
ENV OPENSSL_INCLUDE_DIR=/usr/include
WORKDIR /app/server
COPY server/Cargo.toml server/Cargo.lock* ./
COPY server/migrations ./migrations
COPY server/src ./src
COPY --from=web-builder /app/web/dist /app/web/dist
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/app/server/target \
    (cargo build --release --locked || cargo build --release) \
 && mkdir -p /out \
 && cp /app/server/target/release/syz-server /out/syz-server

# Stage 3: Minimal distroless-style runtime image
FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata \
 && adduser -D -H -u 10001 syz
USER syz
WORKDIR /app
COPY --from=server-builder /out/syz-server /usr/local/bin/syz-server
EXPOSE 8080
ENV SYZ_BIND_ADDR=0.0.0.0:8080
ENTRYPOINT ["/usr/local/bin/syz-server"]
