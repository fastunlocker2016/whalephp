# WALLPHP Engine Design (`v0.9.0`)

## Engine Taxonomy

| Engine | Language / Runtime | Input | Output | Responsibility |
|---|---|---|---|---|
| Project Analysis | Go (`internal/scanner`) | Source tree/manifests | Project model | Framework, PHP constraints, bounded read-only inventory |
| **4-Language Code Studio** | **Go (`internal/codegen`)** | Requirements / spec | Editable source project | **Laravel 13, Pure Modern PHP, Go, and Rust scaffolding + native compiler/test gates + `LSG-001`–`LSG-012`** |
| Protection Orchestrator | Go (`internal/protection`, `internal/nativeengine`, `internal/app`) | Project/policy/uploads | Isolated build + manifest + `0600` vault | Plan Laravel-safe protection, automate `WPHPBC02` bytecode compilation, invoke Rust encoder, sign manifest |
| **WALLPHP Native Bytecode Compiler** | **Narrow C Zend Extension (`wallphp_loader_compile_bytecode`)** | Plaintext PHP source | **Binary `WPHPBC02` Zend AST-bytecode** | **Parse via Zend Engine, strip comments/docblocks/source text, emit ABI-pinned binary AST stream** |
| **WALLPHP Native Crypto Core & Encoder** | **Rust + OpenSSL 3 `libcrypto` (`native/wallphp-crypto-rs`)** | `WPHPBC02` bytecode or stripped PHP | **`WPHP02` / `WPHP01` signed & encrypted `.php`** | **Ed25519 verify-before-decrypt, HKDF-SHA256, AES-256-GCM, domain lock, expiry, path binding, RAM zeroing** |
| **WALLPHP Native PHP Zend Loader** | **Narrow C Zend ABI + Rust FFI (`native/wallphp-zend-ext`)** | `WPHP02` / `WPHP01` `.php` | In-RAM `zend_op_array*` | **`zend_compile_file` + `zend_ast_process` injection (zero PHP source in RAM, zero `eval()`), core-dump disable, multi-key rotation, anti-debugger** |
| WALLPHP Portable Envelope | Go + standard PHP (`WALLPHP-ENV-V1`) | Plaintext PHP | Zero-extension fallback `.php` | Shared-hosting fallback where custom `.so`/`.dll` extensions are prohibited |
| Runtime & Compiler Inspector | Go (`internal/runtimephp`, `internal/bootstrap`) | Host & PHP installs | ABI & compiler report | Inspect PHP CLI vs Web/FPM ABI, Go/Rust/Node/Composer toolchains, `wallphp_loader` readiness |
| Validation Engine | Go (`internal/nativeengine`, `internal/protection`, `internal/codegen`) | Protected/generated output | Live test evidence | Live CLI + HTTP + OPcache execution, 6-vector fail-closed attack matrix, native Go/Rust/PHP gates |
| License & Owner Engine | Go (`cmd/wallphp-api`, `internal/licensing`, `internal/billing`) | Orders / webhooks / requests | Signed Ed25519 entitlements | Owner-issued licensing, MoR webhooks, key rotation, activations |

## First-Party WALLPHP Native Bytecode Engine (`WPHP02` / `WPHP01`, ADR-0003 & ADR-0004)

1. **Zero Third-Party Dependencies:** WALLPHP owns the bytecode compiler (`wallphp_loader_compile_bytecode`), cryptographic encoder (`wallphp-encoder`), and runtime Zend loader (`wallphp_loader.so`). Customers never purchase PHPcube or ionCube licenses.
2. **Authenticated Binary Container (`WPHP02` / `WPHP01`):**
   - Prefix: friendly 1-line PHP loader guard ending with `__halt_compiler();\n` so servers missing `wallphp_loader` fail closed cleanly with HTTP 500 / CLI error and zero source/ciphertext leakage.
   - Frame (all little-endian): magic `WPHP01` (6 bytes), `u16 version = 1`, `u32 flags` (`STRICT_RUNTIME=1<<0`, `DOMAIN_BOUND=1<<1`, `TIME_LIMITED=1<<2`, `COMMENTS_STRIPPED=1<<3`, **`BYTECODE_PAYLOAD=1<<4`**), `min_php_version_id`, `max_php_version_id`, `issued_at_unix`, `expires_at_unix`, length-prefixed UTF-8 `key_id`, `product_id`, `rel_path`, `allowed_domain` (= AES-GCM AAD), 12-byte CSPRNG nonce (= HKDF-SHA256 salt), 16-byte GCM tag, `u32 ciphertext_len`, ciphertext (`WPHPBC02` binary AST-bytecode in `WPHP02` mode), and trailing 64-byte **Ed25519 signature** covering all preceding frame bytes.
3. **Fail-Closed Verification & Zero-Source Execution Order:**
   - Peek `key_id` (`wallphp_native_peek_key_id`) to look up `key.<id>.master` / `key.<id>.public` in `wallphp.key_file` for zero-downtime key rotation.
   - Verify Ed25519 signature **before** any decryption.
   - Enforce PHP version bounds, UTC expiry, exact/wildcard `allowed_domain` (`HTTP_HOST` / `SERVER_NAME`), and signed `rel_path` suffix binding (rejects relocated/renamed files).
   - Derive per-file key via RFC 5869 **HKDF-SHA256** (`master_key`, `salt=nonce`, `info="WALLPHP-NATIVE-V1|<product>|<rel_path>"`) and authenticate/decrypt via NIST SP 800-38D **AES-256-GCM**.
   - Enforce `wallphp.disable_core_dumps=1` (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`) and `wallphp.strict_runtime=1` (blocks 10 introspection extensions + `phpdbg` + Linux `TracerPid`).
   - **Bytecode Path (`FLAG_BYTECODE_PAYLOAD`):** Verify `WPHPBC02` magic & exact `ZEND_MODULE_API_NO`, deserialize directly into `CG(ast_arena)` inside our `zend_ast_process` hook during a 7-byte `"<?php ;"` compile call, immediately scrub `WPHPBC02` via `OPENSSL_cleanse`, and let Zend's `zend_compile_top_stmt()` + `pass_two()` emit a native `zend_op_array*` — **zero PHP source text in RAM**, real target `__FILE__`/`__DIR__`, `declare(strict_types=1)`, and full OPcache compatibility!
   - **Legacy/Portable Native Path (`WPHP01`):** Compile stripped source via `zend_compile_string` and scrub RAM immediately via `OPENSSL_cleanse`.

## Project Analysis & Runtime Inspector
Bounded read-only scan and Composer/`go.mod`/`Cargo.toml` metadata parsing; never execute project code during scan. Runtime inspector records OS/release, architecture, libc, PHP version, `ZEND_MODULE_API_NO`, SAPI, NTS/ZTS, debug flag, loaded modules, INI paths, and `wallphp_loader_info()` (`bytecode_supported`, `bytecode_format`, `bytecode_files_loaded`) while keeping CLI and Web/FPM strictly separated.

## Failure Model
Typed fail-closed failures: invalid input, unsupported capability, missing prerequisite, cryptographic verification failure, `WPHPBC02` ABI mismatch, expired license, domain mismatch, relocated path mismatch, hostile runtime introspection detected, timeout, cancelled, resource limit, compatibility failure, and internal error. Explain the failed stage without exposing secrets or paths when `wallphp.hide_error_paths=1`.