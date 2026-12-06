# WALLPHP Roadmap (100% Independent Proprietary Platform — `v0.9.0`)

All phase statuses reflect only verified code and independent reproducible CI/test evidence across Ubuntu and Windows. Compatibility claims strictly follow reproducible test records (`AGENTS.md`).

Detailed execution references: [Master Engineering Plan](../07-implementation/ENGINEERING-PLAN.md) | [Engineering Mind Map](../07-implementation/ENGINEERING-MIND-MAP.md) | [Anti-AI & Anti-RE Regulations (`REG-01`–`REG-12`)](../05-security/ANTI-AI-AND-ANTI-RE-REGULATIONS.md) | [Before/After Encryption Demo](../03-protection/ENCRYPTION-DEMO-BEFORE-AFTER.md) | [Security Policy](../../SECURITY.md) | [Changelog](../../CHANGELOG.md) | [ADR-0001](../11-decisions/ADR-0001-platform-boundaries.md) | [ADR-0002](../11-decisions/ADR-0002-payments-plugins-ai-policy.md) | [ADR-0003](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md) | [ADR-0004](../11-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md) | [ADR-0005](../11-decisions/ADR-0005-anti-ai-bytecode-hardening-and-catastrophe-isolation.md).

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

## Phase 6 — 100% First-Party Proprietary WALLPHP Native PHP Encryption Engine & Multi-Version Zend Loader *(Completed — PR #6, [ADR-0003](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md))*
Zero PHPcube or ionCube licenses required. Zero-external-crate Rust cryptographic core (`native/wallphp-crypto-rs`) + narrow C PHP Zend extension (`native/wallphp-zend-ext` → `wallphp_loader.so`) verified across Linux x86_64 NTS **PHP 8.1, 8.2, 8.3, 8.4, and 8.5** + native Windows Rust encoder.

## Phase 7 — Fully Automated Multi-File PHP Import, 1-Click Auto-Encrypt & Key Vault *(Completed — PR #6)*
Drag-and-drop multi-file `.php`, folder, and `.zip` import with automatic managed workspace (`~/.wallphp/{imports,encrypted,exports,vault}`), 1-click Auto-Encrypt (`AutoImportAndEncrypt`, `wallphp-cli auto-encrypt`), `0600` owner-only key vault strictly outside webroot, `ValidateLiveNativeBuild`, `GET /api/export/<batchId>.zip`, and bundled `native\wallphp-encoder.exe` + `libcrypto-3-x64.dll` inside `WALLPHP-Setup-Windows-amd64.exe`.

## Phase 8 — Production Anti-Leak Engine, SemVer Version Control & GitHub Governance *(Completed — PR #6, `v0.8.0`)*
Safe PHP comment/docblock stripper (`--strip-comments`), zero-downtime keyring rotation (`wallphp_native_peek_key_id` + `wallphp.key_file`), OS kernel core-dump disable (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`), `pcov`/`zend_test`/`phpdbg` blocks, `wallphp.hide_error_paths=1`, `AN-007` secret-leak detector, authoritative `VERSION` + `internal/version`, `.githooks/pre-commit`, `SECURITY.md`/`CHANGELOG.md`/`CONTRIBUTING.md`, `security-scan.yml`, and `release.yml`.

## Phase 9 — Automated Native Binary PHP Bytecode (`WPHP02`), 4-Language Code Studio & Doc Reconciliation *(Completed — PR #6, `v0.9.0`, 15/15 CI PASS, [ADR-0004](../11-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md))*
- **Documentation Audit & Consistency Fixes:** Resolved all 11 documentation inconsistencies (`WPHP01`/`WPHP02` wire format, exact `AN-001`–`AN-007` rules, actual repo layout, PHP 8.5 Zend API `20250925`, unified engineering plan & mind map), authored live before/after demo (`ENCRYPTION-DEMO-BEFORE-AFTER.md`), and published 12-Article Anti-AI & Anti-RE Regulations (`ANTI-AI-AND-ANTI-RE-REGULATIONS.md`).
- **Automated `WPHP02` / `WPHPBC02` Native Binary PHP Bytecode Engine:** Precompiles PHP source through Zend's native parser (`wallphp_loader_compile_bytecode`), strips all comments/docblocks/source text, seals binary `WPHPBC02` bytecode with `FLAG_BYTECODE_PAYLOAD` (`1<<4`), and executes directly via `zend_compile_file` + `zend_ast_process` -> `zend_compile_top_stmt` (**zero PHP source text on disk OR in RAM**, zero `eval()`, OPcache compatible, verified live in CI across **PHP 8.1, 8.2, 8.3, 8.4, and 8.5**).
- **Unified 4-Language Code Studio (`internal/codegen` + `wallphp-cli generate` + `CodeStudioView.svelte`):** First-class modular generation and live native compiler/test verification for **Laravel 13**, **Pure Modern PHP (8.3–8.5)**, **Go (1.24–1.26)**, and **Rust (2021)**, plus 1-click **`WPHP02` bytecode auto-protection** handoff for PHP & Laravel outputs.

## Phase 10 — Anti-AI `WPHP03` Hardening, Key Revocation, Tier-0 Split Execution & Multi-Platform Loaders *(Next — `v0.10.0`, [ADR-0005](../11-decisions/ADR-0005-anti-ai-bytecode-hardening-and-catastrophe-isolation.md))*
- **`WPHP03` / `WPHPBC03` Anti-AI Hardening:** Deterministic scope-safe AST local/private-symbol alpha-renaming (`$_w0`, `_C0`), opaque `SHA-256(rel_path)` AAD header binding (eliminating filename leakage on disk), authenticated non-PII forensic `tenant_fingerprint` watermarking, and `wallphp.revoked_keys` Compromised Key List (<15-minute incident revocation).
- **Tier-0 Crown-Jewel Split-Execution & Compliance Auditor:** mTLS + Ed25519 `Tier0ComputeClient` SDK contract for irreplaceable server-side algorithms and automated `wallphp-cli audit-regulations` (`REG-01`–`REG-12`).
- **Multi-Platform Loaders & Signed Releases:** Compile & live-test Windows VC16/VC17 `php_wallphp.dll` across PHP 8.3–8.5 NTS/ZTS, Alpine/musl & Linux ARM64 (`aarch64`) `wallphp_loader.so`, production Owner API KMS/HSM deployment, and Authenticode/Ed25519 signed update manifests.

## Phase 11 — Independent Security Audit, PQC Hybrid Signatures & Ecosystem Expansion *(Planned)*
- Independent third-party security & cryptography audit of `wallphp_loader` and `wallphp-crypto-rs`, NIST FIPS 204 ML-DSA + Ed25519 hybrid PQC signatures, continuous `cargo-fuzz` coverage, and optional Tier-2 pure-Go `wazero` Wasm plugins (behind a dedicated security ADR).
