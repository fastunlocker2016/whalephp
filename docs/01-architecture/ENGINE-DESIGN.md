# WALLPHP Engine Design

## Engine taxonomy

| Engine | Language / Runtime | Input | Output | Responsibility |
|---|---|---|---|---|
| Project Analysis | Go (`internal/scanner`) | Source tree/manifests | Project model | Framework, PHP constraints, bounded read-only inventory |
| Code Generation | Go (`internal/codegen`) | Requirements/templates | Editable source project | Laravel 13, Go, and Rust scaffolding + Security Guard (`LSG-001`–`LSG-012`) |
| Protection Orchestrator | Go (`internal/protection`, `internal/nativeengine`) | Project/policy/license rules | Isolated build + manifest | Plan Laravel-safe protection, invoke first-party Rust encoder, sign manifest |
| **WALLPHP Native Crypto Core & Encoder** | **Rust + OpenSSL 3 `libcrypto` (`native/wallphp-crypto-rs`)** | Plaintext PHP + policy | **`WPHP01` signed/encrypted `.php`** | **Ed25519, HKDF-SHA256, AES-256-GCM, domain lock, expiry, path binding, RAM zeroing** |
| **WALLPHP Native PHP Zend Loader** | **Narrow C Zend ABI + Rust FFI (`native/wallphp-zend-ext`)** | `WPHP01` `.php` at PHP compile time | In-RAM `zend_op_array*` | **`zend_compile_file` hook, anti-debugger/introspection guard, in-RAM `zend_compile_string` (zero `eval()`)** |
| WALLPHP Portable Envelope | Go + standard PHP (`WALLPHP-ENV-V1`) | Plaintext PHP | Zero-extension fallback `.php` | Shared-hosting fallback where custom `.so`/`.dll` extensions are prohibited |
| Runtime & Compiler Inspector | Go (`internal/runtimephp`, `internal/bootstrap`) | Host & PHP installs | ABI & compiler report | Inspect PHP CLI vs Web/FPM ABI, Go/Rust/Node/Composer toolchains, `wallphp_loader` readiness |
| Validation Engine | Go (`internal/nativeengine`, `internal/protection`) | Protected output + PHP server | Live test evidence | Live CLI + HTTP server execution, OPcache check, 6-vector fail-closed attack matrix |
| License & Owner Engine | Go (`cmd/wallphp-api`, `internal/licensing`, `internal/billing`) | Orders / webhooks / requests | Signed Ed25519 entitlements | Owner-issued licensing, MoR webhooks, key rotation, activations |

## First-Party WALLPHP Native Engine (`WPHP01`, ADR-0003)

1. **Zero Third-Party Dependencies:** WALLPHP owns both the encoder (`wallphp-encoder`) and the runtime Zend extension (`wallphp_loader.so` / `php_wallphp.dll`). Customers never purchase PHPcube or ionCube licenses.
2. **Binary Container (`WPHP01`):**
   - Prefix: friendly 1-line PHP loader guard ending with `__halt_compiler();` so servers missing `wallphp_loader` fail closed cleanly with HTTP 500 / CLI error and zero source/ciphertext leakage.
   - Frame: little-endian magic `WPHP01`, version `1`, flags (`STRICT_RUNTIME`, `DOMAIN_BOUND`, `TIME_LIMITED`), `min_php_version_id`, `max_php_version_id`, `issued_at_unix`, `expires_at_unix`, `key_id`, `product_id`, `rel_path`, `allowed_domain`, 12-byte CSPRNG nonce, 16-byte GCM tag, ciphertext, and 64-byte **Ed25519 signature** covering all preceding bytes.
3. **Fail-Closed Verification Order:**
   - Verify Ed25519 signature **before** any decryption.
   - Enforce PHP version bounds, UTC license expiry, exact/wildcard `allowed_domain` (`HTTP_HOST` / `SERVER_NAME`), and signed `rel_path` suffix binding (rejects relocated/renamed files).
   - Derive per-file key via RFC 5869 **HKDF-SHA256** (`master_key`, `salt=nonce`, `info="WALLPHP-NATIVE-V1|<product>|<rel_path>"`).
   - Authenticate and decrypt via NIST SP 800-38D **AES-256-GCM** with header + policy metadata as AAD.
   - Enforce strict runtime anti-introspection/anti-debugger checks (`xdebug`, `vld`, `uopz`, `runkit7`, `spx`, `xhprof`, Linux `TracerPid`).
   - Compile decrypted PHP directly in RAM via `zend_compile_string` (using `ZEND_COMPILE_POSITION_AT_SHEBANG` on PHP 8.2+ and `prepare_after_open_tag_source` on PHP 7.4–8.1), preserving real `__FILE__`/`__DIR__` and `require_once` semantics, then immediately scrub plaintext RAM via `OPENSSL_cleanse`.

## Project Analysis
Bounded scan and Composer metadata parsing; never execute project code. Detect framework markers, PHP constraints, and required extensions. Separate first-party business logic from `vendor/`, `public/index.php`, `config/`, and migrations.

## Runtime Inspector
Record OS/release/kernel, architecture, libc, PHP version/build, `ZEND_MODULE_API_NO`, SAPI, NTS/ZTS, debug flag, compiler/runtime, loaded modules, INI paths, and `wallphp_loader_info()`. CLI and FPM/web are always tracked independently (`Web/FPM SAPI: Unknown / not inspected` unless probed directly).

## Layered application profile
Support 10–20 logical layers only when complexity justifies them. Default Laravel 13 profile has 14 logical responsibilities (never empty abstractions):
1. Presentation/UI, 2. Routing/API, 3. Middleware, 4. Validation/DTO, 5. Application use cases, 6. Domain entities/value objects, 7. Domain services/policies, 8. Repository interfaces, 9. Persistence/ORM adapters, 10. External integrations, 11. Events/listeners, 12. Jobs/queues/scheduling, 13. Cache/search/file storage, 14. Cross-cutting security/configuration/observability/tests.

## Failure model
Typed fail-closed failures: invalid input, unsupported capability, missing prerequisite, cryptographic verification failure, expired license, domain mismatch, relocated path mismatch, hostile runtime introspection detected, timeout, cancelled, resource limit, compatibility failure, and internal error. Explain the failed stage without exposing secrets.