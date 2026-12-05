.PHONY: run build build-postgres test test-race vet docker-up docker-down clean

run:
	go run ./cmd/server

build:
	go build -o bin/go-share ./cmd/server

build-postgres:
	go build -tags postgres -o bin/go-share ./cmd/server

test:
	go test -v ./...

test-race:
	go test -race -cover ./...

vet:
	go vet ./...

docker-up:
	docker compose up --build -d

docker-down:
	docker compose down -v

clean:
	rm -rf bin uploads coverage.txt
