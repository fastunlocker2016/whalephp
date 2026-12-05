.PHONY: fmt vet test race fuzz build-cli build-api build-desktop-linux frontend-test frontend-build check-all

fmt:
	gofmt -s -w cmd internal

vet:
	go vet ./...

test:
	go test ./...

race:
	go test -race ./...

fuzz:
	go test -fuzz=Fuzz -fuzztime=5s ./internal/scanner
	go test -fuzz=Fuzz -fuzztime=5s ./internal/aipolicy
	go test -fuzz=Fuzz -fuzztime=5s ./internal/billing
	go test -fuzz=FuzzSafeArchiveExtract -fuzztime=5s ./internal/archive
	go test -fuzz=FuzzAuditLaravelSecurity -fuzztime=5s ./internal/codegen

HARDEN_FLAGS := -trimpath -buildvcs=false -ldflags="-s -w"

build-cli:
	go build $(HARDEN_FLAGS) -o bin/wallphp-cli ./cmd/wallphp-cli

build-api:
	go build $(HARDEN_FLAGS) -o bin/wallphp-api ./cmd/wallphp-api

build-desktop-linux: frontend-build
	go build $(HARDEN_FLAGS) -tags webkit2_41 -o bin/wallphp ./cmd/wallphp

frontend-install:
	cd frontend && npm ci

frontend-test:
	cd frontend && npm run check && npm test

frontend-build:
	cd frontend && npm run build

check-all: vet race build-cli build-api frontend-test frontend-build
