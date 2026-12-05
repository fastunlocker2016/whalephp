# WALLPHP Roadmap (100% Independent Proprietary Platform)

All phase statuses reflect only merged code and independent reproducible CI/test evidence across Ubuntu and Windows. Dates and compatibility claims follow reproducible test records (`AGENTS.md`).

Detailed execution references: [Master Engineering Plan](../07-implementation/ENGINEERING-PLAN.md) | [Engineering Mind Map](../07-implementation/ENGINEERING-MIND-MAP.md) | [ADR-0001](../11-decisions/ADR-0001-platform-boundaries.md) | [ADR-0002](../11-decisions/ADR-0002-payments-plugins-ai-policy.md) | [ADR-0003](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md).

## Phase 0 — Product, architecture, security & design approval *(Completed — PR #3 merged `35e29a3`)*
Confirmed desktop UX and WCAG 2.1 AA design system ([UI-UX.md](../01-DESIGN/UI-UX.md), [DESIGN-SYSTEM.md](../01-DESIGN/DESIGN-SYSTEM.md)), Go / Wails v2 / pure-Go SQLite architecture, SQLite + MySQL schemas ([DATABASE.md](../02-INFRASTRUCTURE/DATABASE.md)), local-first GDPR/CCPA privacy policy ([PRIVACY-POLICY.md](../05-security/PRIVACY-POLICY.md)), AI-policy & anti-nulling spec ([AI-PROTECTION-AND-ANTI-NULLING.md](../05-security/AI-PROTECTION-AND-ANTI-NULLING.md)), provider-agnostic MoR billing architecture ([PAYMENT-AND-BILLING-SYSTEM.md](../01-architecture/PAYMENT-AND-BILLING-SYSTEM.md)), dual-layer Skill & Plugin design ([SKILL-AND-PLUGIN-SYSTEM.md](../01-architecture/SKILL-AND-PLUGIN-SYSTEM.md)), and workspace Agent Skills.

## Phase 1 — Desktop foundation (local-first inspection & dry-run MVP) *(Completed — PR #4 merged `8499600`)*
Wails v2 shell (Ubuntu 24.04 `-tags desktop,production,webkit2_41`, Windows `WebView2` `-tags desktop,production`), Svelte 5 / TypeScript UI (Dark Neutral & Crisp Daylight themes), project registry, bounded read-only safe scanner, pure-Go `modernc.org/sqlite`, cancellable job state machine, SHA-256 verified reports, PHP CLI runtime fingerprint (with `Unknown / not inspected` Web/FPM separation), static AI opt-out generator & fail-closed anti-nulling verifier (`AN-001`–`AN-006`), and Tier-1 Ed25519-signed declarative Skill Pack loader.

## Phase 2 / 3 — Hardened Archives & Portable Zero-Extension Fallback (`WALLPHP-ENV-V1`) *(Completed — PR #5 merged `f6d5e87`)*
Hardened ZIP archive validator/extractor with fuzzing (`FuzzSafeArchiveExtract`), Laravel-safe `DefaultLaravelPolicy()`, first-party zero-extension `WALLPHP-ENV-V1` AES-256-GCM + Ed25519 shared-host fallback, isolated workspaces, Ed25519-signed `manifest.sig` + static AI opt-out bundles, Svelte 5 Protection Studio, and loopback-only local RPC preview server.

## Phase 4 — Code Studio (Laravel 13 Generator, Security Guard & Live Protected Laravel) *(Implemented — PR #6)*
Official Composer Laravel 13 (`^13.0`, PHP 8.3–8.5) scaffolding and air-gapped offline blueprint generation (`internal/codegen`), 14 logical layer profiles, read-only **Laravel Security Guard** (`LSG-001`–`LSG-012` + `AN-001`–`AN-006`) with fuzzing (`FuzzAuditLaravelSecurity`), 15 native Laravel gates, live protected Laravel CLI/Artisan/HTTP + anti-tamper validation, and Svelte 5 Code Studio (`Alt+4`).

## Phase 5 — Environment & Compiler Auto-Bootstrapper + 1-Click Windows NSIS Auto-Installer *(Implemented — PR #6)*
SHA-256 verified portable runtime/compiler auto-bootstrapper (`internal/bootstrap`) for PHP, Composer, Go, Rust, Node.js LTS, and Git into isolated `.wallphp/toolchains/`, Wails v2 `-tags desktop,production` enforcement with binary stub-regression guards, and 1-click per-user Windows NSIS Auto-Installer (`WALLPHP-Setup-Windows-amd64.exe`).

## Phase 6 — 100% First-Party Proprietary WALLPHP Native PHP Encryption Engine & Multi-Version Zend Loader *(Implemented — PR #6, [ADR-0003](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md))*
- **Zero PHPcube or ionCube Licenses Required:** Full ownership from development to production.
- **Rust Cryptographic Core & Native Encoder (`native/wallphp-crypto-rs`):** Zero-external-crate Rust `staticlib` + `wallphp-encoder` CLI backed by vetted OpenSSL 3 `libcrypto` (RFC 8032 Ed25519 verify-before-decrypt, RFC 5869 HKDF-SHA256 per-file path/product key derivation, NIST AES-256-GCM, built-in license expiry, exact/wildcard domain lock, path relocation binding, `OPENSSL_cleanse` RAM wiping).
- **Narrow C PHP Zend Native Extension (`native/wallphp-zend-ext` → `wallphp_loader.so` / `php_wallphp.dll`):** Hooks `zend_compile_file`, enforces anti-debugger (`TracerPid`) and anti-introspection (`xdebug`, `vld`, `uopz`, `runkit7`) guards, compiles decrypted PHP directly in RAM via `zend_compile_string` (**zero userland `eval()`**, real `__FILE__`/`__DIR__`, `require_once` & OPcache compatible), and immediately scrubs decrypted RAM.
- **Multi-Version PHP Build & Live Server Matrix:** Verified in CI across **PHP 8.1, 8.2, 8.3, 8.4, and 8.5** on Linux x86_64 NTS (live encrypted PHP HTTP server + 6/6 fail-closed security vectors) + native Windows Rust encoder build/tests, plus source-level `#if PHP_VERSION_ID` portability for PHP 7.4/8.0 and `config.w32` prepared for Windows PHP SDK DLL builds.
- **Go & Rust Compiler Integration:** First-class Go (`1.26+`) and Rust (`rustc` + `cargo`, `fmt`, `clippy -D warnings`) build/test gates across Desktop UI, CLI, and CI.

## Phase 7 — Windows Native PHP DLL Matrix, Owner API Production & Signed Releases *(Next)*
- Compile & live-test Windows VC16/VC17 `php_wallphp.dll` across PHP 8.3 & 8.4 NTS/ZTS via Windows PHP SDK CI workers, plus Alpine/musl and Linux ARM64 (`aarch64`) `wallphp_loader.so` builds.
- Deploy single modular Go Owner API (`cmd/wallphp-api`) + MySQL 8.x with Paddle Billing / Polar.sh / Stripe MoR webhooks (PCI-DSS SAQ-A), KMS/HSM Ed25519 key rotation, and automated license-to-domain key provisioning.
- Code-sign Windows NSIS installer, Linux `.deb`/AppImage packages, and Ed25519-signed release update manifests.

## Phase 8 — Hardening, Go/Rust Code Studio Templates & Ecosystem *(Planned)*
- Independent third-party security review & penetration test of `wallphp_loader` and `wallphp-crypto-rs`, continuous OSS-Fuzz/cargo-fuzz coverage, Go & Rust project generators in Code Studio, and optional Tier-2 `wazero` Wasm plugins (behind a dedicated security ADR).

## Strategic Direction ([ADR-0003](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md))
WALLPHP is built as a **100% independent, proprietary PHP encryption and security platform**. Every layer — Desktop GUI, CLI, Owner API, Rust cryptographic core, and native PHP Zend extension — is owned, audited, and shipped by WALLPHP with transparent, reproducible compatibility evidence and zero dependence on third-party commercial PHP encoders.
