# WALLPHP — Technology Stack (`v0.8.0`)

| Layer | Choice | Notes |
|---|---|---|
| Primary application core | **Go 1.26+** | Desktop services, CLI, archive/scanner security, Laravel Code Studio, Owner API |
| Native PHP cryptographic core (`ADR-0003`) | **Rust 2021 (`native/wallphp-crypto-rs`)** | Zero external Cargo dependencies; links vetted OpenSSL 3 `libcrypto` (AES-256-GCM, Ed25519, HKDF-SHA256, `OPENSSL_cleanse`) |
| Native PHP Zend loader (`ADR-0003`) | **Narrow C Zend extension (`native/wallphp-zend-ext`)** | Compiles `wallphp_loader_php8.x.so` (Linux) & `config.w32` (Windows PHP SDK); hooks `zend_compile_file()` with zero `eval()` |
| Desktop host | **Wails v2 (`v2.17.x`)** | Windows WebView2 (`-tags desktop,production -H windowsgui`) & Ubuntu WebKit2GTK 4.1 (`-tags desktop,production,webkit2_41`) |
| Frontend UI | **Svelte 5 + TypeScript + Vite 8** | Presentational only; Dark Neutral & Crisp Daylight themes; `sourcemap: false` in production; 34 Vitest unit/a11y tests |
| Local database | **Pure-Go SQLite (`modernc.org/sqlite`)** | Zero CGO local metadata storage (`~/.wallphp/wallphp.db`) |
| Server database | **MySQL 8.x** | Owner API licensing, customer, and idempotent webhook persistence |
| Version control & provenance | **Authoritative `VERSION` + `internal/version`** | Injected via Go `-ldflags`, Rust `Cargo.toml`, C `PHP_WALLPHP_LOADER_VERSION`, and NSIS `/DAPP_VERSION` |
| CI, security & release automation | **GitHub Actions** | `ci.yml` (12 jobs across Ubuntu, Windows, PHP 8.1–8.5), `security-scan.yml` (secret audit, `govulncheck`, `npm audit`, Rust `clippy`, `AN-007`), `release.yml` (SemVer `v*.*.*` releases) |

## Language Boundary Rationale

- **Go** is the primary language for all orchestration, I/O security, HTTP APIs, and cross-platform CLI/desktop delivery.
- **Rust** (`ADR-0003`) handles binary `WPHP01` frame parsing, PHP comment/docblock stripping, and FFI cryptographic verification with memory safety and deterministic zeroization (`OPENSSL_cleanse`), while maintaining **zero external crates** for air-gapped buildability and minimal supply-chain surface.
- **C** (`ADR-0003`) is restricted strictly to the thin PHP Zend ABI shim (`wallphp_loader.c`) because PHP modules must conform to the native C Zend ABI (`ZEND_MODULE_API_NO`); Go binaries are never PHP Zend extensions.

## Dependency & Supply-Chain Policy

- Prefer the Go standard library and zero-dependency Rust + system OpenSSL 3.
- Keep `frontend/package-lock.json` minimal and audited (`npm audit --omit=dev --audit-level=high`).
- Run weekly Dependabot updates (`.github/dependabot.yml`) and `govulncheck ./...` on every PR and weekly schedule.
- Never commit compiled binaries, `.env` files, private keys, or third-party vendor loaders to source control.