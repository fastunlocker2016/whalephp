# WhalePHP Roadmap (100% First-Party Licensed PHP Encryption Platform — `v2.0.0`)

All phase statuses reflect only verified code and independent reproducible CI/test evidence across Ubuntu and Windows. Compatibility claims strictly follow reproducible test records (`AGENTS.md`).

Detailed execution references: [Master Engineering Plan](ENGINEERING-PLAN.md) | [Engineering Mind Map](ENGINEERING-MIND-MAP.md) | [`WPHP04` / `WPHPBC04` Format Spec](../02-encryption/WHALEPHP-FORMAT-SPEC.md) | [Before/After Encryption Demo](../02-encryption/ENCRYPTION-DEMO-BEFORE-AFTER.md) | [Anti-AI & Anti-RE Regulations (`REG-01`–`REG-12`)](../03-security/ANTI-AI-AND-ANTI-RE-REGULATIONS.md) | [Security Policy](../../SECURITY.md) | [Changelog](../../CHANGELOG.md) | [ADR-0001](../07-decisions/ADR-0001-platform-boundaries.md) | [ADR-0002](../07-decisions/ADR-0002-payments-plugins-ai-policy.md) | [ADR-0003](../07-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md) | [ADR-0004](../07-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md) | [ADR-0005](../07-decisions/ADR-0005-anti-ai-bytecode-hardening-and-catastrophe-isolation.md) | [ADR-0006](../07-decisions/ADR-0006-whalephp-v1-armored-wphp03-and-repo-reorg.md) | [ADR-0007](../07-decisions/ADR-0007-v2-full-licensing-and-re-hardening.md).

## Phase 0 — Product, architecture, security & design approval *(Completed — PR #3 merged `35e29a3`)*
Confirmed desktop UX and WCAG 2.1 AA design system, Go / Wails v2 / pure-Go SQLite architecture, SQLite + MySQL schemas, local-first GDPR/CCPA privacy policy, AI-policy & anti-nulling spec, provider-agnostic MoR billing architecture, dual-layer Skill & Plugin design, and workspace Agent Skills.

## Phase 1 — Desktop foundation (local-first inspection & dry-run MVP) *(Completed — PR #4 merged `8499600`)*
Wails v2 shell (Ubuntu 24.04 `-tags desktop,production,webkit2_41`, Windows `WebView2` `-tags desktop,production`), Svelte 5 / TypeScript UI (Dark Neutral & Crisp Daylight themes), project registry, bounded read-only safe scanner, pure-Go `modernc.org/sqlite`, cancellable job state machine, SHA-256 verified reports, PHP CLI runtime fingerprint (with `Unknown / not inspected` Web/FPM separation), static AI opt-out generator & fail-closed anti-nulling verifier, and Tier-1 Ed25519-signed declarative Skill Pack loader.

## Phase 2 / 3 — Hardened Archives & Portable Zero-Extension Fallback (`WALLPHP-ENV-V1`) *(Completed — PR #5 merged `f6d5e87`)*
Hardened ZIP archive validator/extractor with fuzzing (`FuzzSafeArchiveExtract`), Laravel-safe `DefaultLaravelPolicy()`, first-party zero-extension `WALLPHP-ENV-V1` AES-256-GCM + Ed25519 shared-host fallback, isolated workspaces, Ed25519-signed `manifest.sig` + static AI opt-out bundles, Svelte 5 Protection Studio, and loopback-only local RPC preview server.

## Phase 4 — Code Studio (Laravel 13 Generator, Security Guard & Live Protected Laravel) *(Completed — PR #6)*
Official Composer Laravel 13 (`^13.0`, PHP 8.3–8.5) scaffolding and air-gapped offline blueprint generation (`internal/codegen`), 14 logical layer profiles, read-only **Laravel Security Guard** (`LSG-001`–`LSG-012` + `AN-001`–`AN-007`) with fuzzing (`FuzzAuditLaravelSecurity`), native Laravel gates, live protected Laravel CLI/Artisan/HTTP + anti-tamper validation, and Svelte 5 Code Studio (`Alt+4`).

## Phase 5 — Environment & Compiler Auto-Bootstrapper + 1-Click Windows NSIS Auto-Installer *(Completed — PR #6)*
SHA-256 verified portable runtime/compiler auto-bootstrapper (`internal/bootstrap`) for PHP, Composer, Go, Rust, Node.js LTS, and Git into isolated `.wallphp/toolchains/`, Wails v2 `-tags desktop,production` enforcement with binary stub-regression guards, and 1-click per-user Windows NSIS Auto-Installer (`WALLPHP-Setup-Windows-amd64.exe`).

## Phase 6 — 100% First-Party Native PHP Encryption Engine & Multi-Version Zend Loader *(Completed — PR #6, [ADR-0003](../07-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md))*
Zero-external-crate Rust cryptographic core (`native/wallphp-crypto-rs`) + narrow C PHP Zend extension (`native/wallphp-zend-ext`) verified across Linux x86_64 NTS **PHP 8.1, 8.2, 8.3, 8.4, and 8.5** + native Windows Rust encoder.

## Phase 7 — Fully Automated Multi-File PHP Import, 1-Click Auto-Encrypt & Key Vault *(Completed — PR #6)*
Drag-and-drop multi-file `.php`, folder, and `.zip` import with automatic managed workspace (`~/.wallphp/{imports,encrypted,exports,vault}`), 1-click Auto-Encrypt (`AutoImportAndEncrypt`, `wallphp-cli auto-encrypt`), `0600` owner-only key vault strictly outside webroot, `ValidateLiveNativeBuild`, `GET /api/export/<batchId>.zip`, and bundled `native\wallphp-encoder.exe` + `libcrypto-3-x64.dll` inside `WALLPHP-Setup-Windows-amd64.exe`.

## Phase 8 — Production Anti-Leak Engine, SemVer Version Control & GitHub Governance *(Completed — PR #6, `v0.8.0`)*
Safe PHP comment/docblock stripper (`--strip-comments`), zero-downtime keyring rotation (`wallphp_native_peek_key_id` + `key_file`), OS kernel core-dump disable (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`), `pcov`/`zend_test`/`phpdbg` blocks, `hide_error_paths=1`, `AN-007` secret-leak detector, authoritative `VERSION` + `internal/version`, `.githooks/pre-commit`, `SECURITY.md`/`CHANGELOG.md`/`CONTRIBUTING.md`, `security-scan.yml`, and `release.yml`.

## Phase 9 — Automated Native Binary PHP Bytecode (`WPHP02`) & 4-Language Code Studio *(Completed — PR #6, `v0.9.0`, [ADR-0004](../07-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md))*
Binary `WPHPBC02` Zend AST-bytecode serializer/deserializer (`zend_ast_process`), zero PHP source text on disk or in RAM, OPcache parity across PHP 8.1–8.5, and unified 4-language Code Studio (Laravel 13, Pure Modern PHP, Go, Rust) with native compiler/test gates and 1-click bytecode handoff.

## Phase 10 / `v1.0.0` — WhalePHP `WPHP03` ASCII-Armored Bytecode, `whalephp` Module, CKL Revocation & Complete Cleanup *(Completed — PR #6, `v1.0.0`, [ADR-0005](../07-decisions/ADR-0005-anti-ai-bytecode-hardening-and-catastrophe-isolation.md), [ADR-0006](../07-decisions/ADR-0006-whalephp-v1-armored-wphp03-and-repo-reorg.md))*
- **`WPHP03` ASCII-Armored Protected Format & `WPHPBC03` Local-Variable Alpha-Renaming:** 7-bit ASCII `/* WHALEPHP:B64:... WHALEPHP:END */`, opaque `sha256:<hex>` path binding, `whalephp` Zend module, `REG-01`–`REG-12` auditor, removal of legacy `internal/vendoradapter/`, and canonical 7-directory `docs/`.

## Phase 11 / `v2.0.0` — Full Licensing Authority, `WPHP04`/`WPHPBC04` String Vault, 1-Symbol ELF Lockdown & Production MySQL Owner API *(Completed — PR #6, `v2.0.0`, [ADR-0007](../07-decisions/ADR-0007-v2-full-licensing-and-re-hardening.md))*
- **Workstation & CLI Licensing (Limited Evaluation Mode vs. Pro/Enterprise `.walllic`):** Hardware-salted device hash, SQLite `license_state` persistence with HMAC anti-rollback clock watermark, online activation/refresh/deactivation/CRL sync (`wallphp-cli license ...` + Desktop UI), and 7-day watermarked `--eval-demo` mode.
- **Customer PHP Server Runtime Licensing (`.whalelic` + Signed CRL):** Byte-for-byte Go↔Rust Ed25519 `.whalelic` & `revocations.sig.json` verification pre-decrypt in `whalephp.so`, HMAC anti-rollback watermark, and PHP runtime API (`whalephp_license_status()`, `whalephp_license_has_feature()`, `whalephp_license_require()`).
- **Hardened `WPHP04` / `WPHPBC04` & Anti-RE Lockdown:** Runtime-only vs. builder `.so` split, 1-symbol ELF export lockdown (`get_module` ONLY, **1,846 → 1**, enforced in CI via `make check-exports`), keyed HKDF/SHA-256-CTR string-literal vault, opt-in `final class` private-symbol stripping, pre-decrypt anti-debugger guard (`LD_PRELOAD`/Frida/`zend_extensions` allowlist), immutable `RINIT` SAPI host/IP capture, and **12/12** live red-team verification.
- **Production MySQL 8.x Owner API (`cmd/wallphp-api`):** Fail-closed `WALLPHP_MYSQL_DSN`, `SELECT ... FOR UPDATE` atomic seat quotas, idempotent Paddle/Polar/Stripe webhooks (Lemon Squeezy 410 Gone), `/v1/keys`, `/v1/revocations`, `/v1/licenses/{refresh,deactivate}`, `/v1/billing/{checkout,portal}`, and `/v1/admin/{keys/rotate,keys/revoke,app-licenses}`.

## Phase 12 — Multi-Platform Native Loaders, Tier-0 Remote Compute SDK & Signed Releases *(Next — `v2.1.0`)*
- Compile & live-test Windows VC16/VC17 `php_whalephp.dll` across PHP 8.3–8.5 NTS/ZTS, Alpine/musl & Linux ARM64 (`aarch64`) `whalephp.so` via PIE/CI.
- Implement mTLS + Ed25519 `Tier0ComputeClient` SDK for irreplaceable server-side algorithms (`REG-04`) and hardware HSM/KMS signer plugin for `licensing.CryptoSigner`.
- Authenticode / Ed25519 signed desktop update manifests.

## Phase 13 — Independent Security Audit, PQC Hybrid Signatures & Ecosystem Expansion *(Planned)*
- Independent third-party security & cryptography audit of `whalephp` and `wallphp-crypto-rs`, NIST FIPS 204 ML-DSA + Ed25519 hybrid PQC signatures, continuous `cargo-fuzz` coverage, and optional Tier-2 pure-Go `wazero` Wasm plugins (behind a dedicated security ADR).
