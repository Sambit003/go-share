VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo none)
DATE    ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
LDFLAGS := -s -w \
	-X go-share/internal/buildinfo.Version=$(VERSION) \
	-X go-share/internal/buildinfo.Commit=$(COMMIT) \
	-X go-share/internal/buildinfo.Date=$(DATE)

.PHONY: run build build-postgres test test-race vet docker-up docker-lan-up docker-down clean

run:
	go run ./cmd/server

build:
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/go-share ./cmd/server

build-postgres:
	go build -tags postgres -trimpath -ldflags "$(LDFLAGS)" -o bin/go-share ./cmd/server

test:
	go test -v ./...

test-race:
	go test -race -cover ./...

vet:
	go vet ./...

docker-up:
	docker compose up --build -d

docker-lan-up:
	docker compose -f docker-compose.lan.yml up --build -d

docker-down:
	docker compose down -v

clean:
	rm -rf bin uploads coverage.txt
