# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS builder
WORKDIR /src

RUN apk add --no-cache ca-certificates git

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

COPY go.mod ./
COPY . .
RUN go get github.com/jackc/pgx/v5/stdlib@v5.7.5 && \
    CGO_ENABLED=0 GOOS=linux go build -tags postgres -trimpath \
      -ldflags="-s -w -X go-share/internal/buildinfo.Version=${VERSION} -X go-share/internal/buildinfo.Commit=${COMMIT} -X go-share/internal/buildinfo.Date=${BUILD_DATE}" \
      -o /out/go-share ./cmd/server

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && \
    addgroup -S goshare && adduser -S goshare -G goshare && \
    mkdir -p /var/lib/go-share/uploads && \
    chown -R goshare:goshare /var/lib/go-share

COPY --from=builder /out/go-share /usr/local/bin/go-share

USER goshare
WORKDIR /var/lib/go-share
ENV HTTP_ADDR=:8080 \
    STORAGE_BASE_PATH=/var/lib/go-share/uploads \
    LOG_FORMAT=json

EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/go-share"]
