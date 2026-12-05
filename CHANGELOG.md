# Changelog

All notable changes to **WALLPHP** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and WALLPHP adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

---

## [0.8.0] — Production Anti-Leak Engine, Version Control & GitHub Governance (Phase 8)

### Added
- **Rust Native Encoder (`wallphp-crypto-rs` v0.8.0):**
  - Safe PHP comment and docblock stripper (`strip_php_comments` / `--strip-comments`, enabled by default in `nativeengine.Adapter`), stripping `//`, `#`, `/* ... */`, and `/** ... */` docblocks inside PHP tags while preserving HTML outside PHP tags, strings, complex double-quoted `{$...}` / `${...}` interpolation, heredocs/nowdocs, PHP 8 `#[Attribute]` metadata, POSIX `#!/` shebangs, `__halt_compiler();` data, and exact `__LINE__` numbers.
  - Frame header key-ID peek FFI (`wallphp_native_peek_key_id`) enabling zero-downtime key rotation in `wallphp_loader`.
  - `FLAG_COMMENTS_STRIPPED` (`1 << 3`) authenticated into the WPHP01 AAD + Ed25519 signature.
- **Native PHP Zend Loader (`wallphp_loader` v0.8.0):**
  - **OS kernel core-dump & non-root ptrace prevention:** `wallphp.disable_core_dumps=1` (default ON) invokes `prctl(PR_SET_DUMPABLE, 0)` on Linux and `setrlimit(RLIMIT_CORE, {0, 0})` on POSIX in `PHP_MINIT`.
  - **Zero-downtime multi-key keyring rotation:** `wallphp.key_file` supports `key.<key_id>.master` and `key.<key_id>.public` alongside legacy single-key entries, allowing old and newly rotated WPHP01 files to execute seamlessly inside the same PHP process.
  - **Expanded anti-introspection:** blocks `pcov`, `zend_test`, and `phpdbg` SAPI under `wallphp.strict_runtime=1` (in addition to `xdebug`, `vld`, `uopz`, `runkit7`, `spx`, `xhprof`, `tideways_xhprof`, and Linux `TracerPid`).
  - **Error path redaction:** `wallphp.hide_error_paths=1` replaces server filesystem paths with `[protected-script]` in `E_COMPILE_ERROR` messages.
  - Live PHP 8.3 automated test (`TestLiveNativeKeyRotationAndCommentStripping`) verifying dual-key rotation, docblock removal (`ReflectionClass::getDocComment() === false`), PHP 8 `#[Attribute]` preservation, core-dump protection, and error path redaction.
- **Static Secret-Leak Detection (`AN-007`):** `internal/aipolicy` now flags leaked PEM private keys, `WALLPHP_NATIVE_KEY` / `WALLPHP_ENVELOPE_KEY` / signing seeds, GitHub PATs, AWS Access Key IDs, and Stripe live keys without ever echoing secret values.
- **Authoritative SemVer & Release Provenance:** Root `VERSION` file (`0.8.0`), `internal/version` package injected via `-ldflags` across `Makefile`, CI, release workflow, `wallphp-cli version`, `wallphp-api /healthz`, Desktop Overview, and NSIS `/DAPP_VERSION`.
- **Anti-Leak Git & GitHub Governance:** `.githooks/pre-commit`, `scripts/install-git-hooks.sh` (`make install-hooks`), `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `.github/CODEOWNERS`, `.github/dependabot.yml`, PR/Issue templates, `.github/workflows/security-scan.yml`, and SemVer tag-driven `.github/workflows/release.yml`.

### Changed
- Revised all legacy architecture, roadmap, security, compatibility, and deployment documents under `docs/` and root `README.md` to match the unified first-party WALLPHP Native (`WPHP01`) + Portable Envelope architecture (ADR-0003).

---

## [0.7.0] — Fully Automated Multi-File Import, 1-Click Auto-Encrypt & Key Vault (Phase 7)

### Added
- Multi-file PHP import (drag-and-drop, multi-select, folder, ZIP, and native Wails file/folder pickers) with automatic managed directories (`~/.wallphp/{imports,encrypted,exports,vault}`).
- 1-click Auto-Encrypt workflow (`AutoEncryptImportedFiles`, `wallphp-cli auto-encrypt`, `GET /api/export/<batchId>.zip`) with automatic `0600` key vault generation outside webroot and live PHP verification (`ValidateLiveNativeBuild`).
- Bundled Rust `wallphp-encoder.exe` and OpenSSL `libcrypto-3-x64.dll` directly inside `WALLPHP-Setup-Windows-amd64.exe`.

---

## [0.6.0] — 100% First-Party Native PHP Engine (`wallphp-crypto-rs` + `wallphp_loader`) (Phase 6)

### Added
- First-party Rust cryptographic core (`native/wallphp-crypto-rs`) implementing `WPHP01` (AES-256-GCM + Ed25519 + HKDF-SHA256 via vetted OpenSSL 3 `libcrypto`, `OPENSSL_cleanse` zeroization, zero external crate dependencies).
- First-party C PHP Zend loader extension (`native/wallphp-zend-ext`) hooking `zend_compile_file()` directly into Zend opcodes in RAM with zero userland `eval()` and zero temporary plaintext files.
- Verified across **PHP 8.1, 8.2, 8.3, 8.4, and 8.5** on Ubuntu (`ubuntu-latest`) with live HTTP 200, OPcache compatibility, and 6/6 fail-closed attack vectors (bit-flip, wrong key, expired license, unauthorized domain, path relocation, missing loader).
- Documented in `docs/11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md`.

---

## [0.5.0] — Automatic Compiler & Runtime Bootstrapper + Windows Auto-Installer (Phase 5)

### Added
- `internal/bootstrap` manager for automatic, SHA-256-verified, opt-in download and provisioning of portable PHP 8.4 NTS, Composer, Go, Rust, and Node.js into `~/.wallphp/toolchains`.
- Windows per-user NSIS 3 auto-installer (`packaging/windows/wallphp-installer.nsi`) with strict `-tags desktop,production` Wails build enforcement and binary stub regression guards.

---

## [0.4.0] — Hardened Laravel 13 Code Studio & Security Guard (Phase 4)

### Added
- Modular Laravel 13 scaffolding engine (`internal/codegen`) with Laravel Security Guard static auditor (`LSG-001`..`LSG-012`) and live Artisan/HTTP smoke demo.

---

## [0.3.0] — Protection Studio, Sealed Envelope & Live PHP Lab (Phase 3)

### Added
- Safe archive ingestion (`internal/archive`), isolated protection pipeline (`internal/protection`), portable `WALLPHP-ENV-V1` AES-256-GCM + Ed25519 envelope engine, and live PHP HTTP verification lab.

---

## [0.2.0] — Desktop Core, Owner API, AI Directives & Local-First UI (Phases 1–2)

### Added
- Go 1.24+ modular monolith core (`scanner`, `runtimephp`, `aipolicy`, `licensing`, `billing`, `ownerapi`, `plugins`, `skills`, pure-Go SQLite storage).
- Wails v2 + Svelte 5 + TypeScript desktop UI with Dark Neutral & Crisp Daylight themes, WCAG 2.1 AA keyboard/a11y compliance, and zero-AI-egress defaults.
