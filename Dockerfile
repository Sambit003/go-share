# syntax=docker/dockerfile:1

FROM --platform=$BUILDPLATFORM node:22-alpine AS web-builder
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run typecheck && npm run build

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS builder
WORKDIR /src

RUN apk add --no-cache ca-certificates git

ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown
ARG BUILD_TAGS=""
ARG PGX_VERSION=v5.7.5

COPY go.mod ./
COPY . .
COPY --from=web-builder /web/out ./internal/webui/dist
RUN set -eu; \
    if [ -n "${BUILD_TAGS}" ]; then \
      case " $(printf '%s' "${BUILD_TAGS}" | tr ',' ' ') " in \
        *" postgres "*) \
          go get "github.com/jackc/pgx/v5/stdlib@${PGX_VERSION}" ;; \
      esac; \
      CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -tags "${BUILD_TAGS}" -trimpath \
        -ldflags="-s -w -X go-share/internal/buildinfo.Version=${VERSION} -X go-share/internal/buildinfo.Commit=${COMMIT} -X go-share/internal/buildinfo.Date=${BUILD_DATE}" \
        -o /out/go-share ./cmd/server; \
    else \
      CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" go build -trimpath \
        -ldflags="-s -w -X go-share/internal/buildinfo.Version=${VERSION} -X go-share/internal/buildinfo.Commit=${COMMIT} -X go-share/internal/buildinfo.Date=${BUILD_DATE}" \
        -o /out/go-share ./cmd/server; \
    fi

FROM alpine:3.21 AS final
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S goshare && adduser -S goshare -G goshare && \
    mkdir -p /var/lib/go-share/uploads /var/lib/go-share/certs /var/lib/go-share/audit /var/lib/go-share/state && \
    chown -R goshare:goshare /var/lib/go-share

COPY --from=builder /out/go-share /usr/local/bin/go-share

USER goshare
WORKDIR /var/lib/go-share
ENV STORAGE_BASE_PATH=/var/lib/go-share/uploads \
    LOG_FORMAT=json

EXPOSE 8080 8443
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/go-share", "doctor", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/go-share"]
CMD ["serve", "--auto-init", "--config=/var/lib/go-share/go-share.env", "--data-dir=/var/lib/go-share"]
