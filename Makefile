.PHONY: web-install web-build build test vet dev dev-web dev-api

web-install:
	cd web && npm ci

web-build:
	cd web && npm run check:craft && npm run typecheck && npm run build:embed

build: web-build
	go build -trimpath -o bin/go-share ./cmd/server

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
	go run ./cmd/server serve --auto-init
