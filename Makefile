.PHONY: web-install web-build build build-postgres build-wan test vet dev dev-web dev-api

PGX_VERSION ?= v5.7.5
TSNET_VERSION ?= v1.82.0

web-install:
	cd web && npm ci

web-build:
	cd web && npm run check:craft && npm run typecheck && npm run build:embed

build: web-build
	CGO_ENABLED=0 go build -trimpath -o bin/go-share ./cmd/server

# Optional PostgreSQL driver build using an isolated temporary -modfile so default go.mod stays zero-dependency.
build-postgres: web-build
	@set -eu; \
	TMP_DIR="$$(mktemp -d)"; \
	trap 'rm -rf "$$TMP_DIR"' EXIT; \
	cp go.mod "$$TMP_DIR/postgres.mod"; \
	go get -modfile="$$TMP_DIR/postgres.mod" "github.com/jackc/pgx/v5/stdlib@$(PGX_VERSION)"; \
	CGO_ENABLED=0 go build -modfile="$$TMP_DIR/postgres.mod" -tags postgres -trimpath -o bin/go-share ./cmd/server

# Optional embedded Tailscale/Headscale WAN binary (`-tags tsnet`) using an isolated temporary -modfile
# so default go.mod and go.sum remain 100% zero third-party dependencies.
build-wan: web-build
	@set -eu; \
	TMP_DIR="$$(mktemp -d)"; \
	trap 'rm -rf "$$TMP_DIR"' EXIT; \
	cp go.mod "$$TMP_DIR/wan.mod"; \
	go get -modfile="$$TMP_DIR/wan.mod" "tailscale.com/tsnet@$(TSNET_VERSION)"; \
	CGO_ENABLED=0 go build -modfile="$$TMP_DIR/wan.mod" -tags tsnet -trimpath -o bin/go-share-wan ./cmd/server

vet:
	go vet ./...

test: web-build
	go vet ./...
	go test -race -count=1 ./...

dev:
	./scripts/dev.sh

dev-web:
	cd web && npm run dev

dev-api:
	go run ./cmd/server serve --auto-init --insecure-http
