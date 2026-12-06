# WALLPHP Product Charter (`v0.9.0`)

## Working Identity
**WALLPHP — Independent Proprietary Native Bytecode Protection, Multi-Language Code Generation & Security Platform**  
Tagline: **Generate. Protect. Validate. Deploy.**

WALLPHP is a working title, not a confirmed trademark or available domain. Keep the repository slug `whalephp` until the owner approves a rename after availability checks.

## Vision
An **independent, 100% first-party proprietary software platform** — from development to production — to compile and protect PHP/Laravel applications using WALLPHP's own automated **`WPHP02` binary Zend bytecode engine** (Rust cryptographic core + narrow C Zend extension `wallphp_loader`), generate verifiable multi-language source projects (**Laravel 13**, **Pure Modern PHP**, **Go**, and **Rust**), validate multi-version server compatibility, enforce anti-nulling and AI opt-out controls, and manage owner-issued licensing — **with zero reliance on third-party PHPcube or ionCube licenses**.

## Product Pillars

### Protection Studio (100% First-Party Automated Native Bytecode Engine)
- **Primary Engine — WALLPHP Native Bytecode Engine (`WPHP02` / `WPHPBC02` & `WPHP01`):** Automated Rust cryptographic encoder (`wallphp-encoder`) and native PHP Zend extension (`wallphp_loader.so` / `config.w32`) built under [ADR-0003](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md) and [ADR-0004](../11-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md). Precompiles PHP into binary **`WPHPBC02`** Zend AST-bytecode (zero PHP source on disk OR in RAM), verifies Ed25519 signatures, expiry timestamps, domain locks, and HKDF-SHA256 path bindings before AES-256-GCM decryption, executes directly via `zend_compile_file` + `zend_ast_process` -> `zend_compile_top_stmt` (**zero userland `eval()`**), disables OS core dumps (`PR_SET_DUMPABLE=0`), supports zero-downtime key rotation, and wipes RAM immediately (`OPENSSL_cleanse`).
- **Shared-Host Fallback — WALLPHP Portable Envelope (`sealed-envelope` / `WALLPHP-ENV-V1`):** First-party zero-extension fallback for restricted shared hosts (cPanel/Hostinger) prohibiting custom `.so`/`.dll` PHP modules.
- **Full Automation:** Multi-file/folder/ZIP drag-and-drop import, auto-managed `~/.wallphp/{imports,encrypted,exports,vault}` workspace (`0600` vault strictly outside webroot), dry-run planning, Ed25519 signed manifests, live verification, and verified ZIP export. Original source stays byte-for-byte untouched.

### 4-Language Code Studio (`internal/codegen`, `ADR-0004`)
Generate complete, modular, natively verified projects across four languages:
- **Laravel 13 (`laravel`):** Official Composer or offline blueprint scaffolding, 14-layer Clean Architecture, Laravel Security Guard (`LSG-001`–`LSG-012` + `AN-001`–`AN-007`), and 1-click `WPHP02` bytecode protection.
- **Pure Modern PHP (`php`):** PHP 8.3–8.5 `declare(strict_types=1)` PSR-4 modular service, smoke tests, AI opt-out bundle, and 1-click `WPHP02` bytecode protection.
- **Go (`go`):** Go 1.24–1.26 `net/http` + `log/slog` service with graceful shutdown, race-tested unit tests (`gofmt`, `go vet`, `go test -race`, `go build`), `Makefile`, Dockerfile, and CI.
- **Rust (`rust`):** Rust 2021 `#![forbid(unsafe_code)]`, zero-external-crate air-gapped default library + binary verified by `cargo fmt`, `cargo clippy -D warnings`, `cargo test`, and `cargo build`.

### Runtime, Compiler & Extension Manager
Inspect Go, Rust, PHP, Composer, and Node.js compilers/runtimes. Inspect PHP CLI and web/FPM SAPI separately (`ZEND_MODULE_API_NO`, architecture, NTS/ZTS, debug mode, compiler runtime, libc). Build and verify ABI-matched `wallphp_loader` binaries for each target PHP minor version. Never modify production `php.ini` without operator approval.

### Validation Lab
Test generated source before protection; test `WPHP02` bytecode output with `wallphp_loader.so` under real CLI, OPcache, and live HTTP servers (`php -S` / PHP-FPM); verify 6-vector fail-closed security enforcement (no-loader, ciphertext tamper, wrong key, path relocation, license expiry, domain lock); maintain independent Ubuntu and Windows evidence.

### Owner Console & Licensing Authority
Manage customers, roles, products, Merchant-of-Record billing webhooks (Paddle Billing, Polar.sh, Stripe), Ed25519-signed license entitlements, activations, domain locks, expiry policies, and audit records inside `cmd/wallphp-api` + MySQL 8.x.

## Non-Goals & Honesty Boundaries
- Never require customers to purchase third-party PHPcube or ionCube licenses to use WALLPHP.
- Never decode third-party protected files or bypass third-party licensing.
- Never use custom/unreviewed cryptographic ciphers (always use vetted standard AES-256-GCM, Ed25519, HKDF-SHA256 via OpenSSL 3 `libcrypto` / Go stdlib).
- Never promise 100% security, unbreakable protection against a privileged `root` host administrator, or 100% compatibility across untested PHP ABIs.
- Never claim generated applications are production-ready without passing automated verification gates.