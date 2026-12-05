.PHONY: fmt vet test race fuzz test-rust build-native build-cli build-api build-desktop-linux build-desktop-windows frontend-test frontend-build check-all

fmt:
	gofmt -s -w cmd internal
	cargo fmt --manifest-path native/wallphp-crypto-rs/Cargo.toml

vet:
	go vet ./...

test:
	go test ./...

race:
	go test -race ./...

test-rust:
	cargo fmt --manifest-path native/wallphp-crypto-rs/Cargo.toml -- --check
	cargo clippy --manifest-path native/wallphp-crypto-rs/Cargo.toml --all-targets -- -D warnings
	cargo test --manifest-path native/wallphp-crypto-rs/Cargo.toml

build-native:
	$(MAKE) -C native/wallphp-zend-ext all

fuzz:
	go test -fuzz=Fuzz -fuzztime=5s ./internal/scanner
	go test -fuzz=Fuzz -fuzztime=5s ./internal/aipolicy
	go test -fuzz=Fuzz -fuzztime=5s ./internal/billing
	go test -fuzz=FuzzSafeArchiveExtract -fuzztime=5s ./internal/archive
	go test -fuzz=FuzzAuditLaravelSecurity -fuzztime=5s ./internal/codegen
	go test -fuzz=FuzzSafeExtractTarGz -fuzztime=5s ./internal/bootstrap
	go test -fuzz=FuzzParseSHA256FromChecksumText -fuzztime=3s ./internal/bootstrap

HARDEN_FLAGS := -trimpath -buildvcs=false -ldflags="-s -w"

build-cli:
	go build $(HARDEN_FLAGS) -o bin/wallphp-cli ./cmd/wallphp-cli

build-api:
	go build $(HARDEN_FLAGS) -o bin/wallphp-api ./cmd/wallphp-api

build-desktop-linux: frontend-build
	go build $(HARDEN_FLAGS) -tags desktop,production,webkit2_41 -o bin/wallphp ./cmd/wallphp
	@! grep -aFq "Wails applications will not build without the correct build tags" bin/wallphp

build-desktop-windows: frontend-build
	GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -H windowsgui" -tags desktop,production -o bin/wallphp.exe ./cmd/wallphp
	@! grep -aFq "Wails applications will not build without the correct build tags" bin/wallphp.exe

frontend-install:
	cd frontend && npm ci

frontend-test:
	cd frontend && npm run check && npm test

frontend-build:
	cd frontend && npm run build

check-all: vet test-rust build-native race build-cli build-api frontend-test frontend-build
