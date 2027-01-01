# syntax=docker/dockerfile:1

ARG ZINGO_IMAGE=taz-faucet-zingo-cli:v9.0.0-rc.0
FROM ${ZINGO_IMAGE} AS zingo-bin

FROM golang:1.26-bookworm AS wasm-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/argon2wasm ./cmd/argon2wasm
RUN GOOS=js GOARCH=wasm go build -trimpath -ldflags="-s -w" -o /tmp/argon2id.wasm ./cmd/argon2wasm \
    && cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" /tmp/wasm_exec.js

FROM node:22-bookworm-slim AS web-builder
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/tsconfig.json web/vite.config.ts web/index.html ./
COPY web/src ./src
COPY web/tests ./tests
COPY web/public/robots.txt web/public/sitemap.xml web/public/favicon.svg web/public/og-image.png ./public/
COPY --from=wasm-builder /tmp/argon2id.wasm ./public/argon2id.wasm
COPY --from=wasm-builder /tmp/wasm_exec.js ./public/wasm_exec.js
RUN npm run build

FROM golang:1.26-bookworm AS go-builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY web/embed.go ./web/embed.go
COPY --from=web-builder /web/dist ./web/dist
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/faucet ./cmd/faucet \
    && mkdir -p /tmp/data/zingo \
    && chown -R 65532:65532 /tmp/data

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=go-builder /out/faucet /usr/local/bin/faucet
COPY --from=zingo-bin /usr/local/bin/zingo-cli /usr/local/bin/zingo-cli
COPY --from=go-builder --chown=65532:65532 /tmp/data /data
WORKDIR /
ENV DB_PATH=/data/faucet.db
USER 65532:65532
VOLUME /data
ENTRYPOINT ["/usr/local/bin/faucet"]
