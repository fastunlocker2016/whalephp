# WALLPHP Product Charter

## Working identity
**WALLPHP — Independent Proprietary PHP Encryption, Code Generation & Security Platform**  
Tagline: **Generate. Protect. Validate. Deploy.**

WALLPHP is a working title, not a confirmed trademark or available domain. Keep the repository slug `whalephp` until the owner approves a rename after availability checks.

## Vision
An **independent, 100% first-party proprietary software platform** — from development to production — to encrypt and protect PHP/Laravel applications using WALLPHP's own Rust cryptographic core and native PHP Zend extension (`wallphp_loader`), generate maintainable PHP/Laravel/Go/Rust applications, validate multi-version server compatibility, enforce anti-nulling and AI opt-out controls, and manage owner-issued licensing — **with zero reliance on third-party PHPcube or ionCube licenses**.

## Product pillars

### Protection Studio (100% First-Party Native Engine)
- **Primary Engine — WALLPHP Native Engine (`wallphp-native` / `WPHP01`):** First-party Rust cryptographic encoder (`wallphp-encoder`) and native PHP Zend extension (`wallphp_loader.so` / `php_wallphp.dll`) built under [ADR-0003](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md). Hooks `zend_compile_file`, verifies Ed25519 signatures, expiry timestamps, domain locks, and HKDF-SHA256 path bindings before AES-256-GCM decryption, compiles directly into Zend opcodes in RAM with **zero userland `eval()`**, and wipes decrypted RAM immediately (`OPENSSL_cleanse`).
- **Shared-Host Fallback — WALLPHP Portable Envelope (`sealed-envelope` / `WALLPHP-ENV-V1`):** First-party zero-extension fallback for restricted shared hosts (cPanel/Hostinger) that prohibit custom `.so`/`.dll` PHP modules.
- Support single files, file lists, directories, Laravel projects, and hardened ZIP archives. Provide dry-run planning, preflight, signed manifests, and audit reports. Preserve original source byte-for-byte.

### Code Studio
Generate complete editable projects from explicit requirements and approved templates:
- PHP: official Laravel 13 application skeleton + Laravel Security Guard (`LSG-001`–`LSG-012`).
- Go: idiomatic HTTP API/service templates.
- Rust: idiomatic service templates and native cryptographic extensions.
Output includes source, configuration examples, migrations, tests, CI, deployment files, documentation, and dependency inventory.

### Runtime, Compiler & Extension Manager
Inspect Go, Rust, PHP, Composer, and Node.js compilers/runtimes. Inspect PHP CLI and web/FPM SAPI separately (`ZEND_MODULE_API_NO`, architecture, NTS/ZTS, debug mode, compiler runtime, libc). Build and verify ABI-matched `wallphp_loader` binaries for each target PHP minor version. Never modify production `php.ini` without operator approval.

### Validation Lab
Test generated source before protection; test encrypted output with WALLPHP's compiled `wallphp_loader` under real CLI and live HTTP servers (`php -S` / PHP-FPM); verify 6-vector fail-closed security enforcement (no-loader, ciphertext tamper, wrong key, path relocation, license expiry, domain lock); maintain independent Ubuntu and Windows evidence.

### Owner Console & Licensing Authority
Manage customers, roles, products, Merchant-of-Record billing webhooks (Paddle Billing, Polar.sh, Stripe), Ed25519-signed license entitlements, activations, domain locks, expiry policies, and audit records inside `cmd/wallphp-api` + MySQL 8.x.

## Non-goals & Honesty Boundaries
- Never require customers to purchase third-party PHPcube or ionCube licenses to use WALLPHP.
- Never decode third-party protected files or bypass third-party licensing.
- Never use custom/unreviewed cryptographic ciphers (always use vetted standard AES-256-GCM, Ed25519, HKDF-SHA256 via OpenSSL 3 `libcrypto` / Go stdlib).
- Never promise 100% security, unbreakable protection against a privileged root host administrator, or 100% compatibility across untested PHP ABIs.
- Never claim generated applications are production-ready without passing automated verification gates.

## Success measures
100% first-party end-to-end encryption & execution on real PHP servers; source unchanged during protection; zero plaintext on disk; zero userland `eval()` in native mode; reproducible multi-version PHP ABI test records; clean Go, Rust, C, and Svelte 5 CI gates across Ubuntu and Windows.