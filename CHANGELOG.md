# Changelog

All notable changes to **WALLPHP** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and WALLPHP adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

---

## [2.0.0] — Full Licensing Authority (`.walllic` / `.whalelic` / Signed CRL), `WPHP04`/`WPHPBC04` String Vault, 1-Symbol ELF Lockdown & Production MySQL Owner API

### Added
- **Architecture Decision Record ([ADR-0007](docs/07-decisions/ADR-0007-v2-full-licensing-and-re-hardening.md)):** Codified the full two-tier licensing system (Workstation Limited Evaluation Mode vs. Pro/Enterprise `.walllic`, Hybrid Customer PHP Server `.whalelic` + Ed25519 Signed CRL + HMAC anti-rollback clock watermark), `WPHP04`/`WPHPBC04` String-Literal Vault + opt-in Private-Symbol Stripping, Runtime-Only vs. Builder `.so` split, 1-symbol ELF export lockdown, and production MySQL 8.x Owner API storage.
- **Rust Cryptographic & Licensing Core (`native/wallphp-crypto-rs` `v2.0.0`, 0 external crates):**
  - Added `src/license.rs` with strict zero-crate JSON parser/serializer, `.whalelic` runtime license verification, Ed25519 signed CRL (`revocations.sig.json`) verification, HMAC-SHA256 monotonic anti-rollback watermark verification, and HKDF/SHA-256-CTR string-vault XOR masking.
  - Added `WPHP04` flags (`FLAG_STRING_VAULT`, `FLAG_PRIVATE_SYMBOLS_STRIPPED`, `FLAG_REQUIRE_APP_LICENSE`), `WPHPBC04` bytecode verification, `peek_frame_metadata`, and `wallphp-encoder` subcommands (`issue-license`, `verify-license`, `sign-crl`, `--string-vault`, `--strip-private-symbols`, `--require-license`).
  - Enabled release hardening (`lto = "fat"`, `panic = "abort"`, `strip = "symbols"`).
- **Hardened Native PHP Zend Extension (`native/wallphp-zend-ext` `v2.0.0`):**
  - **Runtime-Only vs. Builder Split + 1-Symbol ELF Lockdown:** Production `whalephp_php8.x.so` (`-DWHALEPHP_RUNTIME_ONLY=1`) completely removes AST compilation/serialization code; `whalephp.map` anonymous ELF version script + `-fvisibility=hidden` + `-Wl,--exclude-libs,ALL` + RELRO/BIND_NOW reduces dynamic exports from **1,846 → 1 (`get_module` ONLY)** (enforced via `make check-exports` across PHP 8.1–8.5 CI matrix).
  - **`WPHPBC04` String-Literal Vault & Opt-In `final class` Private-Symbol Stripping (`wallphp_bytecode.c`):** 36-byte header with random 16-byte `vault_nonce`, per-string HKDF/SHA-256-CTR masking, conservative opt-in private-symbol alpha-renaming (`_C0`, `_m0`, `_p0`), and `whalephp.scrub_debug_info=1` line-number scrubbing.
  - **Pre-Decrypt Hostile Runtime Guard & Immutable `RINIT` SAPI Capture (`wallphp_loader.c`):** Rejects `xdebug`/`vld`/`uopz`/`runkit7`/`pcov`/`phpdbg`, non-allowlisted `zend_extensions`, `LD_PRELOAD`/`LD_AUDIT`/`DYLD_INSERT_LIBRARIES`, Frida/Valgrind/ltrace mappings, and `TracerPid` *before* key lookup or decryption; captures SAPI host/IP immutably at `RINIT` fixing `$_SERVER['HTTP_HOST']` spoofing; uses atomic single-open `open(O_RDONLY)` + `fstat(S_ISREG)`.
  - **Customer PHP Server Runtime Licensing API:** Verifies `.whalelic`, signed CRL (`whalephp.revocation_file`, `whalephp.require_signed_crl`), and HMAC anti-rollback watermark (`whalephp.watermark_file`) pre-decrypt, and exposes `whalephp_license_status()`, `whalephp_license_has_feature()`, and `whalephp_license_require()` to protected PHP applications.
- **Go Licensing Authority, SQLite Persistence & Production MySQL 8.x Owner API:**
  - `internal/licensing`: Added `CryptoSigner`, salted `CurrentDeviceIDHash` / `CurrentMachineFingerprintSHA256`, HMAC anti-rollback watermarks, byte-for-byte Go↔Rust canonical JSON Ed25519 `.whalelic` & signed CRL issuance/verification (proven cross-language against Rust `wallphp-encoder verify-license`), and `EvaluateFeatureGate` (Limited Evaluation Mode).
  - `internal/storage/sqlite`: Added migration `0002_license_state.sql` persisting verified `.walllic`, signed CRL, trusted public keys, and HMAC-protected clock watermark.
  - `internal/storage/mysql`, `migrations/mysql/002_revocations_and_app_licenses.sql`, `internal/ownerapi`, `cmd/wallphp-api`: Implemented real MySQL 8.x `licensing.Store` (`SELECT ... FOR UPDATE` atomic seat quotas) and `billing.EventStore` (MySQL 1062 idempotent webhook deduplication), fail-closed `WALLPHP_MYSQL_DSN` startup, and new Owner API endpoints (`GET /v1/keys`, `GET /v1/revocations`, `POST /v1/licenses/{refresh,deactivate}`, `POST /v1/billing/{checkout,portal}`, `POST /v1/admin/{keys/rotate,keys/revoke,app-licenses}`).
- **Desktop Core, CLI (`wallphp-cli license ...`) & Svelte 5 UI (`v2.0.0`, 48 RPC Methods):**
  - Enforced Limited Evaluation Mode across `ExecuteProtection`, `AutoImportAndEncrypt`, `GenerateMultiLangProject`, `IssueRuntimeAppLicense`, and `SignRevocationListLocal` (with free 7-day watermarked `--eval-demo` / `evaluationDemo` builds).
  - Upgraded `BillingLicensingView.svelte` (Evaluation vs. Pro/Enterprise badge, online activation/refresh/CRL sync/deactivation, offline `.walllic` verifier, and Customer `.whalelic` Runtime License Generator) and `ProtectionStudioView.svelte` (`WPHP04` String Vault, Private-Symbol Strip, Require `.whalelic`, and Evaluation Demo toggles).
  - Upgraded `demo-live-native` & `internal/nativeengine` to a **12/12 live red-team fail-closed test matrix** against runtime-only `whalephp.so`.

---

## [1.0.0] — WhalePHP `WPHP03` ASCII-Armored Bytecode Engine, `whalephp` Zend Module & Complete Repository Cleanup

### Added
- **ASCII-Armored `WPHP03` Protected File Format ([`WHALEPHP-FORMAT-SPEC.md`](docs/02-encryption/WHALEPHP-FORMAT-SPEC.md), [ADR-0006](docs/07-decisions/ADR-0006-whalephp-v1-armored-wphp03-and-repo-reorg.md)):**
  - 100% printable 7-bit ASCII PHP wrapper (`if (!extension_loaded('whalephp')) ... /* WHALEPHP:B64:<JOSE> <CLAIMS> <76-char Base64> WHALEPHP:END */`) immune to FTP ASCII-mode corruption, Git CRLF rewriting, and NUL-byte scanner false positives.
  - Constant-time (`CRYPTO_memcmp`) anti-tamper verification binding the ASCII JOSE Header and Claims summary to the Ed25519-signed binary frame before AES-256-GCM decryption (`FLAG_ARMORED_B64 = 1 << 7`).
  - Opaque `sha256:<hex>` relative-path binding (`FLAG_OPAQUE_PATH_HASH = 1 << 5`) eliminating plaintext filenames from on-disk headers while still rejecting file swapping/relocation fail-closed.
  - Backward-compatible runtime loading of legacy `WPHP02` and `WPHP01` artifacts.
- **Anti-AI `WPHPBC03` Semantic-Stripped Binary Zend AST-Bytecode (`native/wallphp-zend-ext/wallphp_bytecode.c`):**
  - Read-only deterministic scope-safe local-variable alpha-renaming (`$unitPriceCents` → `$_w0`, zero AST mutation) preserving parameters, named arguments, `$this`, superglobals, closure `use`, `static` locals, attributes, and automatic per-scope safety bailout on `$$var`/`global`/`include`/`eval`/arrow-fn/`compact`/`extract`/`get_defined_vars`/`parse_str`.
- **Canonical `whalephp` PHP Zend Extension (`v1.0.0`):**
  - Registered PHP module name **`whalephp`** (`extension_loaded('whalephp') === true`), `whalephp_version/abi/info/compile_bytecode()` functions (+ backward-compatible `wallphp_loader_*` aliases), and `whalephp.*` INI directives (+ distinct legacy `wallphp.*` aliases).
  - **Fail-Closed CKL Key Revocation (`whalephp.revoked_keys`, `WHALEPHP_REVOKED_KEYS`, `revoked.<id>=1` in `key_file`):** Immediately rejects revoked `key_id`s before key lookup or decryption (verified as attack vector **7/7** in live `demo-live-native` & CI).
  - **OPcache File-Cache Isolation:** Injects `zend_add_system_entropy("whalephp", "format", "WPHP03-1.0.0", 12)` into `zend_system_id`.
  - **PIE Distribution Metadata:** Added `native/wallphp-zend-ext/composer.json` (`type: "php-ext"`, `"extension-name": "whalephp"`).
- **Automated `REG-01`–`REG-12` Compliance Auditor (`internal/aipolicy/regulations.go`, `wallphp-cli audit-regulations`):** Verifies armored `WPHP03` framing, opaque path hashing, semantic stripping, CKL/keyring hygiene, AI directives, and anti-nulling compliance (`AN-001`–`AN-007` updated for `WPHP03` armor offset handling).

### Changed
- **Documentation Reorganization (24 Directories → 7 Clean Canonical Directories):** Consolidated all documentation into `docs/01-architecture/`, `docs/02-encryption/`, `docs/03-security/`, `docs/04-platforms/`, `docs/05-testing/`, `docs/06-roadmap/`, and `docs/07-decisions/`, removing obsolete phase/draft duplicates and fixing all cross-references.
- **Desktop UI (`frontend/` v1.0.0):** Updated Protection Studio, Runtime & Engines, Code Studio, and Billing views for WhalePHP `v1.0.0`, `whalephp` extension, `WPHP03` armored preview, and 7/7 live fail-closed verification.
- **Synchronized `VERSION` (`1.0.0`)** across Go, Rust (`WhalePHP-Native-Core/1.0.0`), C (`PHP_WALLPHP_LOADER_VERSION`), Wails, Svelte frontend, and Windows NSIS installer.

### Removed
- **Deleted `internal/vendoradapter/`:** Permanently removed ~140 KB of obsolete third-party PHPcube/ionCube adapter code, registries, and fixtures as well as `EnginePHPcube` / `EngineIonCube` constants; replaced canonical compatibility vocabulary cleanly in `internal/runtimephp/status.go`.

---

## [0.9.0] — Automated Native Binary PHP Bytecode (`WPHP02`/`WPHPBC02`), 4-Language Code Studio & Plan Reconciliation (Phase 9)

### Added
- **Automated First-Party Native Binary PHP Bytecode Engine (`WPHP02` / `WPHPBC02`, [ADR-0004](docs/07-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md)):**
  - **Rust Cryptographic Core (`wallphp-crypto-rs` v0.9.0):** Added `FLAG_BYTECODE_PAYLOAD` (`1 << 4`), `WPHPBC02` inner binary magic validation, `--bytecode` CLI mode (`WPHP02` JSON metadata), and binary-safe FFI handling (skips comment stripping and PHP 8.1 open-tag stripping when `FLAG_BYTECODE_PAYLOAD` is set).
  - **Native PHP Zend Extension (`wallphp_loader` v0.9.0):** Added `wallphp_bytecode.c` / `wallphp_bytecode.h` implementing a bounds-checked binary Zend AST-bytecode serializer/deserializer (`WPHPBC02`, `max_depth=512`, `max_nodes=200000`, `max_string=8MiB`, strict `ZEND_MODULE_API_NO` verification, docblock stripping, PHP 8.1–8.5 compatibility including PHP 8.5 `ZEND_AST_CALLABLE_CONVERT` / `zend_ast_fcc`), `zend_ast_process` compiler hook (`wallphp_ast_process_hook`), and `wallphp_loader_compile_bytecode()` — zero PHP source text stored on disk or decrypted in RAM at runtime.
  - **Go Automated Bytecode Pipeline (`internal/nativeengine`):** Automatically precompiles eligible `.php` files to `WPHPBC02` and seals them into `WPHP02` frames inside `Adapter.Encode` (safely falling back to `WPHP01` only for files containing `__halt_compiler()`), with live PHP + OPcache + ABI-mismatch fail-closed tests (`TestLiveNativeBytecodeWPHP02AndABIMismatch`).
- **Unified Proprietary 4-Language Code Studio (`internal/codegen`, `internal/app`, `wallphp-cli generate`, Desktop UI Tab 4):**
  - Generates clean, runnable, idiomatic proprietary applications in **Laravel 13**, **Pure Modern PHP 8.3–8.5**, **Go 1.24–1.26**, and **Rust 2021** (zero external crates).
  - Runs real language-native verification gates before elevating quality labels: `php -l` + live PHP smoke + `LSG-001`–`LSG-012` (PHP/Laravel), `gofmt` + `go vet` + `go test -race` + `go build` (Go), `cargo fmt --check` + `cargo clippy -D warnings` + `cargo test` + `cargo build` (Rust), and `AN-001`–`AN-007` across all four languages.
  - Supports 1-click **`AutoProtectBytecode`** (`--protect-bytecode`) directly from Code Studio for PHP and Laravel outputs into verified `WPHP02` bytecode + SHA-256 ZIP + `0600` key vault.
  - Added 3 new Desktop/HTTP-RPC bridge methods (`PlanProjectGeneration`, `GenerateMultiLangProject`, `VerifyGeneratedProject` -> **41 total RPC methods**), `wallphp-cli generate` subcommand, and Tab 4 **Multi-Language Studio (PHP · Go · Rust · Laravel)** in `CodeStudioView.svelte`.
- **Architecture & Documentation Reconciliation:**
  - Authored [ADR-0004](docs/07-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md) and corrected all 11 documentation errors/contradictions across `docs/` (exact little-endian `WPHP01`/`WPHP02` wire layout, exact `AN-001`–`AN-007` table, actual repository tree, Phase M01 completion status, unified `ENGINEERING-PLAN.md` & `ENGINEERING-MIND-MAP.md`, PHP 8.5 ABI `20250925` in `COMPATIBILITY-MATRIX.md`, `REVERSE-ENGINEERING-THREATS.md`, `CODE-GENERATION.md`, `ROADMAP.md`, and `docs/README.md`).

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
- Documented in `docs/07-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md`.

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
