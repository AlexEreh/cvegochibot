.PHONY: build build-static run test test-race fmt vet lint sast sca check hooks tidy clean

BINARY := bin/cvegochibot

# Target platform for build-static; override e.g. `make build-static GOOS=linux GOARCH=arm64`.
GOOS ?= linux
GOARCH ?= amd64

build:
	go build -o $(BINARY) ./cmd/bot

# Statically linked, stripped binary for deployment (e.g. via systemd — see
# deploy/systemd/). The project has no cgo dependencies (modernc.org/sqlite
# is pure Go), so CGO_ENABLED=0 alone already yields a fully static Linux
# binary with no runtime library dependencies; this target just makes that
# explicit and reproducible regardless of the host machine's own settings,
# and cross-compiles for the deploy target from any dev machine.
build-static:
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) go build -trimpath -ldflags="-s -w" -o $(BINARY) ./cmd/bot

run: build
	./$(BINARY) -config config/config.yaml

test:
	go test ./...

test-race:
	go test -race ./...

fmt:
	@unformatted="$$(gofmt -l .)"; \
	if [ -n "$$unformatted" ]; then \
		echo "not gofmt-formatted:"; \
		echo "$$unformatted"; \
		exit 1; \
	fi

vet:
	go vet ./...

lint:
	golangci-lint run ./...

sast:
	gosec -exclude-generated -exclude-dir=.git ./...

sca:
	govulncheck ./...

# Full DevSecOps gate: the same checks enforced by githooks/pre-commit.
check: fmt vet lint sast sca test

hooks:
	./scripts/install-hooks.sh

tidy:
	go mod tidy

clean:
	rm -rf bin/
