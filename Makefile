BINARY := mantis
BIN_DIR := bin
VERSION ?= 0.1.0-dev
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS := -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

.PHONY: all build test vet fmt check run clean release

all: check build

build:
	@mkdir -p $(BIN_DIR)
	go build -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY) ./cmd/mantis

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

fmt:
	gofmt -s -w cmd internal tests

check:
	@test -z "$$(gofmt -l cmd internal tests)" || (echo "gofmt needed on:" && gofmt -l cmd internal tests && exit 1)
	go vet ./...
	go test -count=1 ./...
	go build ./...

run: build
	./$(BIN_DIR)/$(BINARY) serve --config configs/config.example.yaml

clean:
	rm -rf $(BIN_DIR) dist coverage.out coverage.html

release:
	./scripts/release.sh $(VERSION)
