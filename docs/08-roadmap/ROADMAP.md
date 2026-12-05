# WALLPHP Roadmap (100% Independent Proprietary Platform — `v0.8.0`)

All phase statuses reflect only verified code and independent reproducible CI/test evidence across Ubuntu and Windows. Compatibility claims strictly follow reproducible test records (`AGENTS.md`).

Detailed execution references: [Master Engineering Plan](../07-implementation/ENGINEERING-PLAN.md) | [Engineering Mind Map](../07-implementation/ENGINEERING-MIND-MAP.md) | [Security Policy](../../SECURITY.md) | [Changelog](../../CHANGELOG.md) | [ADR-0001](../11-decisions/ADR-0001-platform-boundaries.md) | [ADR-0002](../11-decisions/ADR-0002-payments-plugins-ai-policy.md) | [ADR-0003](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md).

## Phase 0 — Product, architecture, security & design approval *(Completed — PR #3 merged `35e29a3`)*
Confirmed desktop UX and WCAG 2.1 AA design system ([UI-UX.md](../01-DESIGN/UI-UX.md), [DESIGN-SYSTEM.md](../01-DESIGN/DESIGN-SYSTEM.md)), Go / Wails v2 / pure-Go SQLite architecture, SQLite + MySQL schemas ([DATABASE.md](../02-INFRASTRUCTURE/DATABASE.md)), local-first GDPR/CCPA privacy policy ([PRIVACY-POLICY.md](../05-security/PRIVACY-POLICY.md)), AI-policy & anti-nulling spec ([AI-PROTECTION-AND-ANTI-NULLING.md](../05-security/AI-PROTECTION-AND-ANTI-NULLING.md)), provider-agnostic MoR billing architecture ([PAYMENT-AND-BILLING-SYSTEM.md](../01-architecture/PAYMENT-AND-BILLING-SYSTEM.md)), dual-layer Skill & Plugin design ([SKILL-AND-PLUGIN-SYSTEM.md](../01-architecture/SKILL-AND-PLUGIN-SYSTEM.md)), and workspace Agent Skills.

## Phase 1 — Desktop foundation (local-first inspection & dry-run MVP) *(Completed — PR #4 merged `8499600`)*
Wails v2 shell (Ubuntu 24.04 `-tags desktop,production,webkit2_41`, Windows `WebView2` `-tags desktop,production`), Svelte 5 / TypeScript UI (Dark Neutral & Crisp Daylight themes), project registry, bounded read-only safe scanner, pure-Go `modernc.org/sqlite`, cancellable job state machine, SHA-256 verified reports, PHP CLI runtime fingerprint (with `Unknown / not inspected` Web/FPM separation), static AI opt-out generator & fail-closed anti-nulling verifier (`AN-001`–`AN-006`), and Tier-1 Ed25519-signed declarative Skill Pack loader.

## Phase 2 / 3 — Hardened Archives & Portable Zero-Extension Fallback (`WALLPHP-ENV-V1`) *(Completed — PR #5 merged `f6d5e87`)*
Hardened ZIP archive validator/extractor with fuzzing (`FuzzSafeArchiveExtract`), Laravel-safe `DefaultLaravelPolicy()`, first-party zero-extension `WALLPHP-ENV-V1` AES-256-GCM + Ed25519 shared-host fallback, isolated workspaces, Ed25519-signed `manifest.sig` + static AI opt-out bundles, Svelte 5 Protection Studio, and loopback-only local RPC preview server.

## Phase 4 — Code Studio (Laravel 13 Generator, Security Guard & Live Protected Laravel) *(Completed — PR #6)*
Official Composer Laravel 13 (`^13.0`, PHP 8.3–8.5) scaffolding and air-gapped offline blueprint generation (`internal/codegen`), 14 logical layer profiles, read-only **Laravel Security Guard** (`LSG-001`–`LSG-012` + `AN-001`–`AN-007`) with fuzzing (`FuzzAuditLaravelSecurity`), 15 native Laravel gates, live protected Laravel CLI/Artisan/HTTP + anti-tamper validation, and Svelte 5 Code Studio (`Alt+4`).

## Phase 5 — Environment & Compiler Auto-Bootstrapper + 1-Click Windows NSIS Auto-Installer *(Completed — PR #6)*
SHA-256 verified portable runtime/compiler auto-bootstrapper (`internal/bootstrap`) for PHP, Composer, Go, Rust, Node.js LTS, and Git into isolated `.wallphp/toolchains/`, Wails v2 `-tags desktop,production` enforcement with binary stub-regression guards, and 1-click per-user Windows NSIS Auto-Installer (`WALLPHP-Setup-Windows-amd64.exe`).

## Phase 6 — 100% First-Party Proprietary WALLPHP Native PHP Encryption Engine & Multi-Version Zend Loader *(Completed — PR #6, [ADR-0003](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md))*
- **Zero PHPcube or ionCube Licenses Required:** Full ownership from development to production.
- **Rust Cryptographic Core & Native Encoder (`native/wallphp-crypto-rs`):** Zero-external-crate Rust `staticlib` + `wallphp-encoder` CLI backed by vetted OpenSSL 3 `libcrypto` (RFC 8032 Ed25519 verify-before-decrypt, RFC 5869 HKDF-SHA256 per-file path/product key derivation, NIST AES-256-GCM, built-in license expiry, exact/wildcard domain lock, path relocation binding, `OPENSSL_cleanse` RAM wiping).
- **Narrow C PHP Zend Native Extension (`native/wallphp-zend-ext` → `wallphp_loader.so` / `config.w32`):** Hooks `zend_compile_file`, compiles decrypted PHP directly in RAM via `zend_compile_string` (**zero userland `eval()`**, real `__FILE__`/`__DIR__`, `require_once` & OPcache compatible), and immediately scrubs decrypted RAM.
- **Multi-Version PHP Build & Live Server Matrix:** Verified in CI across **PHP 8.1, 8.2, 8.3, 8.4, and 8.5** on Linux x86_64 NTS (live encrypted PHP HTTP server + 6/6 fail-closed security vectors) + native Windows Rust encoder build/tests.

## Phase 7 — Fully Automated Multi-File PHP Import, 1-Click Auto-Encrypt & Key Vault *(Completed — PR #6)*
- Drag-and-drop multi-file `.php`, folder, and `.zip` import with automatic managed workspace (`~/.wallphp/{imports,encrypted,exports,vault}`), 1-click Auto-Encrypt (`AutoEncryptImportedFiles`, `wallphp-cli auto-encrypt`), `0600` owner-only key vault strictly outside webroot, `ValidateLiveNativeBuild`, `GET /api/export/<batchId>.zip`, and bundled `native\wallphp-encoder.exe` + `libcrypto-3-x64.dll` inside `WALLPHP-Setup-Windows-amd64.exe`.

## Phase 8 — Production Anti-Leak Engine, SemVer Version Control & GitHub Governance *(Completed — PR #6, `v0.8.0`)*
- **Safe PHP Comment & Docblock Stripper (`--strip-comments`):** Strips `//`, `#`, `/* ... */`, and `/** ... */` docblocks inside PHP tags before encryption while preserving PHP 8 `#[Attribute]`, strings, heredocs/nowdocs, HTML, and exact line numbers.
- **Zero-Downtime Keyring Rotation (`wallphp_native_peek_key_id` + `wallphp.key_file`):** Supports simultaneous `key.<key_id>.master` / `key.<key_id>.public` entries so old and rotated artifacts run in the same PHP process during rolling deployments.
- **OS Kernel Core-Dump Disable & Expanded Anti-Introspection:** `wallphp.disable_core_dumps=1` (`prctl(PR_SET_DUMPABLE, 0)` + `RLIMIT_CORE=0`), `pcov` / `zend_test` / `phpdbg` SAPI blocking under `strict_runtime`, and `wallphp.hide_error_paths=1`.
- **Static Secret-Leak Detection (`AN-007`):** Catches leaked PEM private keys, 64-hex WALLPHP secrets, GitHub PATs, AWS keys, and Stripe live keys without echoing secret material.
- **Authoritative Version Control & GitHub Automation:** Root [`VERSION`](../../VERSION) (`0.8.0`) + `internal/version` `-ldflags`, [`CHANGELOG.md`](../../CHANGELOG.md), [`SECURITY.md`](../../SECURITY.md), [`CONTRIBUTING.md`](../../CONTRIBUTING.md), `.githooks/pre-commit` (`make install-hooks`), `.github/CODEOWNERS`, Dependabot, PR/Issue templates, `.github/workflows/security-scan.yml`, and SemVer tag-driven `.github/workflows/release.yml`.

## Phase 9 — Windows Native PHP DLL Matrix, ARM64/Alpine Loaders & Signed Production Releases *(Next)*
- Compile & live-test Windows VC16/VC17 `php_wallphp.dll` across PHP 8.3 & 8.4 NTS/ZTS via Windows PHP SDK CI workers, plus Alpine/musl and Linux ARM64 (`aarch64`) `wallphp_loader.so` builds.
- Production Owner API (`cmd/wallphp-api`) + MySQL 8.x deployment with Paddle Billing / Polar.sh / Stripe MoR webhooks (PCI-DSS SAQ-A), KMS/HSM Ed25519 key rotation, and automated license-to-domain key provisioning.
- Code-sign Windows NSIS installer (Authenticode), Linux `.deb`/AppImage packages, and Ed25519-signed update manifests.

## Phase 10 — Independent Audit, Go/Rust Code Studio Templates & Ecosystem *(Planned)*
- Independent third-party security & cryptography audit of `wallphp_loader` and `wallphp-crypto-rs`, continuous OSS-Fuzz/cargo-fuzz coverage, Go & Rust project generators in Code Studio, and optional Tier-2 `wazero` Wasm plugins (behind a dedicated security ADR).

## Strategic Direction ([ADR-0003](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md))
WALLPHP is built as a **100% independent, proprietary PHP encryption and security platform**. Every layer — Desktop GUI, CLI, Owner API, Rust cryptographic core, and native PHP Zend extension — is owned, audited, and shipped by WALLPHP with transparent, reproducible compatibility evidence and zero dependence on third-party commercial PHP encoders.
