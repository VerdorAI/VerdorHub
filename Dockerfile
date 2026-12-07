# syntax=docker/dockerfile:1

# VerdorHub 纯 Go 零 CGO 多架构生产镜像（内置 //go:embed Web 管理前端，无外部本地上下文依赖）
#
# 本地快速构建：
#   docker build --build-arg VERSION=0.3.0-dev --build-arg COMMIT=$(git rev-parse --short HEAD) -t verdor-hub:local .

FROM --platform=$BUILDPLATFORM node:22-alpine AS web-builder

WORKDIR /workspace/VerdorAI/VerdorHub/web

RUN npm install -g pnpm@11.6.0

COPY web/package.json web/pnpm-lock.yaml ./
RUN --mount=type=cache,target=/root/.local/share/pnpm/store \
    pnpm install --frozen-lockfile

COPY web/ ./
RUN pnpm run build

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS builder

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=0.1.0-dev
ARG COMMIT=dev

WORKDIR /workspace/VerdorAI/VerdorHub

# 先挂载依赖描述，最大化 Docker 层缓存命中。
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod \
    CGO_ENABLED=0 go mod download

COPY . .
COPY --from=web-builder /workspace/VerdorAI/VerdorHub/internal/webui/dist ./internal/webui/dist

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath \
      -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
      -o /out/verdor-hub ./cmd/verdor-hub

FROM alpine:3.21 AS runtime

LABEL org.opencontainers.image.title="VerdorHub" \
      org.opencontainers.image.description="Zero-knowledge Relay, built-in management console & minimal account node center for Verdor (幽篁)" \
      org.opencontainers.image.url="https://verdor.dev" \
      org.opencontainers.image.source="https://github.com/VerdorAI/VerdorHub" \
      org.opencontainers.image.documentation="https://github.com/VerdorAI/VerdorHub#readme" \
      org.opencontainers.image.vendor="VerdorAI" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache ca-certificates tzdata \
    && addgroup -g 10001 -S verdor \
    && adduser -u 10001 -S -G verdor -h /var/lib/verdor-hub -s /sbin/nologin verdor \
    && mkdir -p /var/lib/verdor-hub \
    && chown -R 10001:10001 /var/lib/verdor-hub \
    && chmod 0700 /var/lib/verdor-hub

COPY --from=builder /out/verdor-hub /usr/local/bin/verdor-hub

ENV VERDOR_HUB_DATA_DIR=/var/lib/verdor-hub \
    VERDOR_HUB_LISTEN_ADDR=0.0.0.0:8787 \
    VERDOR_HUB_REGISTRATION_MODE=closed_single_owner \
    VERDOR_HUB_STORAGE_DRIVER=sqlite

VOLUME ["/var/lib/verdor-hub"]
EXPOSE 8787

USER 10001:10001
WORKDIR /var/lib/verdor-hub

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8787/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/verdor-hub"]
CMD ["serve"]
