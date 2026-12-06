# ADR-0004: Native Binary PHP Bytecode Protection (`WPHP02` / `WPHPBC02`) & Multi-Language Code Studio

- **Status:** Accepted (extends [ADR-0003](ADR-0003-first-party-native-php-engine-and-rust-core.md))
- **Date:** 2026-12-05
- **Owners:** WALLPHP Core Engineering

## Context

Under [ADR-0003](ADR-0003-first-party-native-php-engine-and-rust-core.md), WALLPHP replaced third-party PHPcube/ionCube dependencies with a 100% first-party Rust cryptographic core (`native/wallphp-crypto-rs`) and narrow C Zend extension (`native/wallphp-zend-ext` → `wallphp_loader.so`). In `v0.8.0` (`WPHP01`), protected files are encrypted and Ed25519-signed at rest with comments stripped, and decrypted in RAM immediately before `zend_compile_string()` produces a native `zend_op_array*`.

Two strategic requirements drive `v0.9.0`:

1. **True Automated Binary Bytecode Protection (Zero PHP Source Text Even in RAM):**
   In `WPHP01`, although plaintext PHP source never touches disk and is wiped with `OPENSSL_cleanse` right after compilation, the decrypted payload inside RAM during compilation is still stripped PHP source text. To elevate source-code protection into a true native bytecode workflow — fully automated from import or generation through verification — WALLPHP needs a precompiled binary representation where **zero PHP source code exists on disk OR inside the decrypted runtime payload**.

2. **Proprietary Multi-Language Code Studio (`Laravel 13`, `Pure Modern PHP`, `Go`, `Rust`):**
   WALLPHP's `internal/codegen` previously implemented only Laravel 13 scaffolding, while documentation promised multi-language generation (`Laravel`, `PHP`, `Go`, `Rust`). Product ownership requires a unified, modular, native-gate-verified 4-language Code Studio with automatic handoff from PHP/Laravel generation into WALLPHP's bytecode protection pipeline.

## Research Findings: Why Raw OPcache `.bin` Files Fail Across Production Servers

Before selecting a binary bytecode format, WALLPHP audited upstream `php-src` across branches `PHP-8.1`, `PHP-8.2`, `PHP-8.3`, `PHP-8.4`, and `PHP-8.5` (`ext/opcache/zend_file_cache.c`, `Zend/zend_system_id.c`, `Zend/zend_ast.h`, `Zend/zend_language_scanner.l`):

1. **Unstable `zend_system_id` Across Hosts:** Starting in PHP 8.4–8.5, `zend_system_id` hashes not only `PHP_VERSION` and `ZEND_EXTENSION_BUILD_ID`, but also every loaded extension name/version in `module_registry` and every function key in `CG(function_table)`. Raw OPcache `.bin` files compiled on a build machine fail to load on any production server with a different extension list or `disable_functions` policy.
2. **Unauthenticated & Path-Coupled:** OPcache `.bin` files use a non-cryptographic Adler-32 checksum, have no encryption/signature/expiry/domain-lock support, and embed build-machine absolute file paths.
3. **PHP 8.5 Built-In OPcache:** PHP 8.5 (released Nov 20, 2025) compiles OPcache directly into the PHP binary (`ZEND_MODULE_API_NO = 20250925`), making `zend_compile_file` + `zend_ast_process` the cleanest version-portable official Zend Engine extension point across PHP 8.1 through PHP 8.5.

## Decision

### 1. Native Binary Zend AST-Bytecode Format (`WPHPBC02` inside Authenticated `WPHP02` Frame)

WALLPHP introduces **`WPHPBC02`**, a precompiled binary Zend AST-bytecode payload sealed inside WALLPHP's authenticated cryptographic container via flag `WALLPHP_FLAG_BYTECODE_PAYLOAD` (`1 << 4`), denoted **`WPHP02`** (binary bytecode mode) while retaining 100% backward compatibility with **`WPHP01`** (encrypted stripped source mode) and **`WALLPHP-ENV-V1`** (portable zero-extension envelope):

- **Automated Build-Time Bytecode Compilation (`wallphp_loader_compile_bytecode`):**
  1. During automated encryption (`nativeengine.Adapter.Encode` / `AutoImportAndEncrypt` / `wallphp-cli`), when `wallphp_loader` is available locally, WALLPHP invokes PHP with `wallphp_loader.so` to parse each `.php` source file via Zend's native lexer/parser.
  2. A scoped `zend_ast_process` capture hook intercepts `CG(ast)` **before** opcode emission, recursively serializes the complete AST into a compact little-endian binary **`WPHPBC02`** stream — stripping **all** comments, docblocks (`doc_comment = NULL`), whitespace, and raw PHP source text — and swaps `CG(ast)` with an empty statement list so class/function symbol tables are never polluted during batch compilation.
  3. The binary `WPHPBC02` stream is immediately sealed by `wallphp-encoder encrypt --bytecode` with **HKDF-SHA256** per-file key derivation, **AES-256-GCM** AEAD encryption, and **RFC 8032 Ed25519** signature with `FLAG_BYTECODE_PAYLOAD` (`1 << 4`) set in the authenticated header.
  4. Files containing `__halt_compiler()` data tails (e.g. PHAR stubs) automatically fall back cleanly to `WPHP01` so post-compiler binary payloads stay intact.

- **Binary `WPHPBC02` Payload Layout (Little-Endian, Bounds-Checked):**
  - `magic[8]`: ASCII `"WPHPBC02"`
  - `uint32_t zend_module_api_no`: exact `ZEND_MODULE_API_NO` (e.g., `20210902` PHP 8.1, `20220829` PHP 8.2, `20230831` PHP 8.3, `20240924` PHP 8.4, `20250925` PHP 8.5) — fails closed cleanly on ABI mismatch instead of silently corrupting memory.
  - `uint32_t php_version_id`: compiler `PHP_VERSION_ID`.
  - `uint32_t format_flags`: reserved (`0`).
  - Recursive tagged node stream with hard safety caps (`max_depth = 512`, `max_nodes = 200,000`, `max_string = 8 MiB`):
    - `TAG_NULL (0)`: NULL AST child slot
    - `TAG_ZVAL (1)`: scalar `zval` (`IS_UNDEF`, `IS_NULL`, `IS_FALSE`, `IS_TRUE`, `IS_LONG` i64 LE, `IS_DOUBLE` IEEE-754 LE, `IS_STRING` u32 LE len + bytes) + `attr` + `lineno`
    - `TAG_CONSTANT (2)`: `ZEND_AST_CONSTANT` (`attr`, `lineno`, string name)
    - `TAG_LIST (3)`: `zend_ast_list` (`kind`, `attr`, `lineno`, `u32 count`, `count` child nodes)
    - `TAG_DECL (4)`: `zend_ast_decl` (`kind`, `attr`, `start_lineno`, `end_lineno`, `flags`, optional `name`, `doc_comment` permanently omitted/NULL, 5 child slots — verified identical across PHP 8.1, 8.2, 8.3, 8.4, and 8.5)
    - `TAG_NORMAL (5)`: standard `zend_ast` (`kind`, `attr`, `lineno`, `u8 num_children` `0..5`, child nodes; on PHP 8.5 `ZEND_AST_CALLABLE_CONVERT` allocates via `zend_ast_create_fcc()`)

- **Zero-Source Runtime Execution (`wallphp_compile_file` + `zend_ast_process`):**
  1. Rust (`libwallphp_crypto.a`) verifies the Ed25519 signature, PHP version range, expiry timestamp, domain lock, and path relocation binding, then decrypts `WPHPBC02` into RAM and returns `out_flags` (`WALLPHP_FLAG_BYTECODE_PAYLOAD`).
  2. `wallphp_loader.c` enforces `wallphp.strict_runtime=1` (blocking `xdebug`, `vld`, `uopz`, `runkit7`, `spx`, `xhprof`, `pcov`, `zend_test`, `phpdbg`, and Linux `TracerPid > 0`).
  3. Instead of parsing any PHP source text, `wallphp_loader.c` arms a scoped `zend_ast_process` injection hook, invokes `zend_compile_string` on a 7-byte NOP sentinel (`"<?php ;"`), deserializes `WPHPBC02` directly into `CG(ast_arena)` via official `zend_ast_create_*` APIs, assigns `CG(ast)`, and immediately scrubs & frees the decrypted `WPHPBC02` buffer via `OPENSSL_cleanse`.
  4. Zend Engine compiles `CG(ast)` directly via `zend_compile_top_stmt()` + `pass_two()` into a 100% native `zend_op_array*` — preserving real target-server `__FILE__`/`__DIR__`, `declare(strict_types=1)`, PHP 8 attributes, enums, traits, closures, `require_once`, OPcache caching, and Laravel 13 execution.

- **Exact Wire Format Clarification (`WPHP01` / `WPHP02`):**
  All little-endian integers; `FRAME_MAGIC = "WPHP01"` (6 bytes), `u16 version = 1`, `u32 flags` (bit 0 `STRICT_RUNTIME`, bit 1 `DOMAIN_BOUND`, bit 2 `TIME_LIMITED`, bit 3 `COMMENTS_STRIPPED`, bit 4 `BYTECODE_PAYLOAD`), `u32 min_php_version_id`, `u32 max_php_version_id`, `i64 issued_at_unix`, `i64 expires_at_unix`, length-prefixed UTF-8 (`u16` len) `key_id`, `product_id`, `rel_path`, `allowed_domain` — all forming the AES-256-GCM AAD — followed by `12-byte nonce` (also HKDF-SHA256 salt with info `"WALLPHP-NATIVE-V1|<product_id>|<rel_path>"`), `16-byte GCM tag`, `u32 ciphertext_len`, `ciphertext`, and trailing `64-byte Ed25519 signature` over `[FRAME_MAGIC .. end of ciphertext]`.

### 2. Unified 4-Language Code Studio (`Laravel 13`, `Pure Modern PHP`, `Go`, `Rust`)

`internal/codegen` expands from Laravel-only to a modular 4-language generator + native verification engine (`internal/codegen/multilang.go`) wired through `DesktopApp` RPC (`PlanProjectGeneration`, `GenerateMultiLangProject`, `VerifyGeneratedProject`), `wallphp-cli generate`, and Svelte 5 `CodeStudioView.svelte`:

| Language | Runtime Target | Generated Modular Layout | Mandatory Native Quality Gates | Optional Native Protection |
|---|---|---|---|---|
| **Laravel 13** (`laravel`) | PHP 8.3–8.5, Laravel `^13.0` | 14-layer modular Clean Architecture (`app/Domain`, `Services`, `Repositories`, `Policies`, `Http`, migrations, Nginx, CI, AI opt-out) | `composer validate`, `php -l`, boot/smoke tests, `LSG-001..LSG-012` + `AN-001..AN-007` | 1-click `WPHP02` Bytecode / `WPHP01` / `WALLPHP-ENV-V1` |
| **Pure Modern PHP** (`php`) | PHP 8.3–8.5 (`declare(strict_types=1)`) | PSR-4 `composer.json`, `src/{Config,Domain,Service,Http}`, `public/index.php`, `tests/smoke_test.php`, AI opt-out, CI, Dockerfile | `php -l` on all PHP files, live `tests/smoke_test.php`, `AN-001..AN-007` | 1-click `WPHP02` Binary Bytecode auto-encrypt + live execution check |
| **Go** (`go`) | Go 1.24–1.26 (`net/http`, `log/slog`) | `go.mod`, `cmd/<slug>/main.go`, `internal/{config,domain,service,httpapi}`, race-tested `*_test.go`, `Makefile`, `Dockerfile`, CI | `gofmt -l`, `go vet ./...`, `go test -race -count=1 ./...`, `go build` | Compiled native binary (no PHP loader needed) |
| **Rust** (`rust`) | Rust 2021 (`#![forbid(unsafe_code)]`, zero external crates by default for air-gapped builds) | `Cargo.toml`, `src/{main.rs,lib.rs,config.rs,domain.rs,service.rs}`, unit tests, `Dockerfile`, CI | `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build` | Compiled native binary (no PHP loader needed) |

All four languages strictly obey WALLPHP's honest progressive quality ladder (`Planned` → `Scaffolded` → `Buildable` → `Tested` → `Security-reviewed` → `Deployment-validated`) and isolated non-empty-rejected output directories.

## Security & Honesty Boundaries

- **What `WPHP02` achieves:** Eliminates plaintext PHP source both on disk **and** in RAM during runtime compilation; strips all comments, docblocks, and source formatting permanently; binds every file to Ed25519 authenticity, AES-256-GCM integrity, exact PHP Zend ABI, relative path, optional domain lock, optional expiry, and strict anti-debugger / anti-core-dump checks.
- **What `WPHP02` does NOT promise:** Per `AGENTS.md`, no client-side or self-hosted runtime protection is 100% unbreakable against a privileged `root` host administrator inspecting live Zend `zend_op_array` structures in kernel/process memory. Generated code is always labeled honestly according to executed native gates, never blindly marked "100% production-ready".

## Consequences

- **Positive:** True zero-source binary PHP bytecode protection fully automated end-to-end across PHP 8.1–8.5; zero third-party licenses; unified 4-language Code Studio verified by real native compilers (`php`, `go`, `cargo`) in CI.
- **Trade-offs:** `WPHPBC02` bytecode artifacts are bound to the target PHP minor's `ZEND_MODULE_API_NO` (just like native Zend extensions and commercial bytecode encoders). Multi-version deployments either compile bytecode per target PHP minor in CI or use `WPHP01` when cross-minor portability from a single build artifact is explicitly required.
