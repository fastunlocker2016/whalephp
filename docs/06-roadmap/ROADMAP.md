# WhalePHP Roadmap (100% First-Party PHP Encryption Platform — `v1.0.0`)

All phase statuses reflect only verified code and independent reproducible CI/test evidence across Ubuntu and Windows. Compatibility claims strictly follow reproducible test records (`AGENTS.md`).

Detailed execution references: [Master Engineering Plan](ENGINEERING-PLAN.md) | [Engineering Mind Map](ENGINEERING-MIND-MAP.md) | [`WPHP03` / `WPHPBC03` Format Spec](../02-encryption/WHALEPHP-FORMAT-SPEC.md) | [Before/After Encryption Demo](../02-encryption/ENCRYPTION-DEMO-BEFORE-AFTER.md) | [Anti-AI & Anti-RE Regulations (`REG-01`–`REG-12`)](../03-security/ANTI-AI-AND-ANTI-RE-REGULATIONS.md) | [Security Policy](../../SECURITY.md) | [Changelog](../../CHANGELOG.md) | [ADR-0001](../07-decisions/ADR-0001-platform-boundaries.md) | [ADR-0002](../07-decisions/ADR-0002-payments-plugins-ai-policy.md) | [ADR-0003](../07-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md) | [ADR-0004](../07-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md) | [ADR-0005](../07-decisions/ADR-0005-anti-ai-bytecode-hardening-and-catastrophe-isolation.md) | [ADR-0006](../07-decisions/ADR-0006-whalephp-v1-armored-wphp03-and-repo-reorg.md).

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
- **`WPHP03` ASCII-Armored Protected Format:** 7-bit ASCII `/* WHALEPHP:B64:<JOSE> <CLAIMS> <Base64> WHALEPHP:END */` with constant-time JOSE/Claims anti-tamper verification and opaque `sha256:<hex>` relative-path binding (zero disk filename leakage).
- **`WPHPBC03` Anti-AI Bytecode Hardening:** Read-only deterministic scope-safe local-variable alpha-renaming (`$_w0`, `$_w1`, ...) preserving parameters, named arguments, `$this`, superglobals, closure captures, and attributes.
- **Canonical `whalephp` Extension + Instant CKL Revocation + OPcache Isolation:** Registered PHP module `"whalephp"`, PIE `composer.json`, `whalephp.revoked_keys` / `revoked.<id>=1` pre-decryption revocation (**7/7** live fail-closed security vectors), and `zend_add_system_entropy()` for `opcache.file_cache`.
- **Automated `REG-01`–`REG-12` Compliance Auditor:** `internal/aipolicy/regulations.go` + `wallphp-cli audit-regulations`.
- **Repository Cleanup & Reorganization:** Deleted `internal/vendoradapter/` (~140 KB obsolete PHPcube/ionCube stubs), reorganized `docs/` from 24 directories into **7 clean canonical directories**, and updated Desktop UI + workflows to `v1.0.0`.

## Phase 11 — Multi-Platform Native Loaders, Tier-0 Remote Compute SDK & Signed Releases *(Next — `v1.1.0`)*
- Compile & live-test Windows VC16/VC17 `php_whalephp.dll` across PHP 8.3–8.5 NTS/ZTS, Alpine/musl & Linux ARM64 (`aarch64`) `whalephp.so` via PIE/CI.
- Implement mTLS + Ed25519 `Tier0ComputeClient` SDK for irreplaceable server-side algorithms (`REG-04`) and production Owner API KMS/HSM deployment.
- Authenticode / Ed25519 signed desktop update manifests.

## Phase 12 — Independent Security Audit, PQC Hybrid Signatures & Ecosystem Expansion *(Planned)*
- Independent third-party security & cryptography audit of `whalephp` and `wallphp-crypto-rs`, NIST FIPS 204 ML-DSA + Ed25519 hybrid PQC signatures, continuous `cargo-fuzz` coverage, and optional Tier-2 pure-Go `wazero` Wasm plugins (behind a dedicated security ADR).
