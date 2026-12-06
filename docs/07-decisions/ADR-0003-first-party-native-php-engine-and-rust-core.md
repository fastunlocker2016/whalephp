# ADR-0003: First-Party WALLPHP Native PHP Encryption Engine (Rust Crypto Core + Narrow C Zend Extension)

- **Status:** Accepted (supersedes ADR-0001's vendor-only protection restriction)
- **Date:** 2026-12-05
- **Owners:** WALLPHP Core Engineering

## Context

Under [ADR-0001](ADR-0001-platform-boundaries.md), WALLPHP initially delegated native PHP protection exclusively to third-party commercial encoders (PHPcube and ionCube), while providing a userland PHP sealed envelope (`WALLPHP-ENV-V1`) for portable testing.

Product ownership has now established a clear strategic goal: **WALLPHP must operate as a 100% independent, proprietary PHP encryption, runtime loader, and security management platform from development to production — with zero requirement for third-party PHPcube or ionCube licenses.**

Building a native PHP runtime loader requires hooking PHP's Zend Engine (`zend_compile_file`) directly inside the PHP process (CLI, `php -S`, PHP-FPM, Apache) so encrypted `.php` files execute in RAM without userland `eval()` and without writing plaintext PHP to disk.

## Why Go Is Insufficient for the PHP Runtime Loader

Per `AGENTS.md` and `.agents/rules/architecture.md`, any C/C++/Rust component requires explicit justification of why Go cannot fill the role:

1. **Zend Engine Native Module ABI:** PHP extensions are C-ABI shared libraries (`.so` on Linux/macOS, `.dll` on Windows) exporting `get_module()` returning a version-exact `zend_module_entry` structure tied to `ZEND_MODULE_API_NO`, `ZTS`/`NTS`, debug mode, and compiler runtime.
2. **Process/Signal/Fork Safety Inside PHP-FPM & Apache:** Go's runtime spawns OS threads, installs global signal handlers, and is incompatible with POSIX `fork()` patterns used by PHP-FPM and Apache prefork workers. Loading a Go `c-shared` runtime inside a PHP worker causes instability, leaks, or crashes.
3. **Deterministic Memory Zeroing:** Plaintext PHP buffers decrypted inside the Zend compile hook must be explicitly scrubbed (`OPENSSL_cleanse`) and freed immediately after `zend_compile_string` produces the `zend_op_array*`, without waiting for a garbage collector that may relocate or copy memory.

Therefore, **Go remains primary** for the Desktop application (`cmd/wallphp`), CLI (`cmd/wallphp-cli`), Owner API (`cmd/wallphp-api`), project scanning, archive safety, Laravel/Go/Rust code generation, and build orchestration — while the **native PHP protection engine and Zend loader** use a **Rust cryptographic core + narrow C Zend ABI shim**.

## Decision

1. **First-Party Binary Format (`WPHP01` — WALLPHP Native Protected PHP v1):**
   - Protected `.php` files contain a friendly 1-line PHP loader guard ending with `__halt_compiler();` followed by a structured little-endian `WPHP01` binary frame.
   - If `wallphp_loader` is not installed on a server, PHP cleanly reports the missing loader without leaking source code or binary garbage.
   - All cryptographic primitives are vetted standard implementations via OpenSSL 3 `libcrypto` (zero custom ciphers, zero third-party `crates.io` supply-chain dependencies):
     - **RFC 8032 Ed25519** signature over the full header, policy metadata, nonce, tag, and ciphertext — verified **fail-closed before decryption**.
     - **RFC 5869 HKDF-SHA256** per-file key derivation bound to `product_id` and `rel_path` (`WALLPHP-NATIVE-V1|<product>|<rel_path>`).
     - **NIST SP 800-38D AES-256-GCM** authenticated encryption with header + policy metadata as AAD.
     - Built-in **license expiry (`expires_at_unix`)**, **exact/wildcard domain lock (`allowed_domain`)**, **path relocation binding**, and **target PHP version bounds**.
     - Immediate **`OPENSSL_cleanse`** RAM wiping on buffer release.

2. **Rust Cryptographic Core & First-Party Encoder (`native/wallphp-crypto-rs`):**
   - Compiles as both a C-linkable static library (`libwallphp_crypto.a` / `wallphp_crypto.lib`) and a standalone CLI encoder (`wallphp-encoder`).
   - Enforces memory safety, overflow-checked binary parsing, constant-time comparisons, and RAII secret zeroization across a narrow `extern "C"` FFI boundary (`include/wallphp_crypto.h`).

3. **Narrow C PHP Zend Native Extension (`native/wallphp-zend-ext` → `wallphp_loader.so` / `php_wallphp.dll`):**
   - Minimal C shim wrapping Zend's `zend_compile_file` and `zend_compile_string` hooks with portable `#if PHP_VERSION_ID` guards targeting PHP 7.4 through PHP 8.5+.
   - Preserves original `__FILE__` and `__DIR__` inside compiled `zend_op_array` structures without `eval()` or temporary files.
   - Enforces `wallphp.strict_runtime=1` (rejects decryption fail-closed if introspection extensions `xdebug`, `vld`, `uopz`, `runkit7`, `spx`, or `xhprof` are loaded, or if a Linux debugger is attached via `/proc/self/status` `TracerPid`).
   - Exposes `wallphp_loader_info()`, `wallphp_loader_version()`, and `wallphp_loader_abi()` for server diagnostics.

4. **Multi-Version PHP Support Policy (Honest Matrix):**
   - The `WPHP01` encrypted file format is portable across PHP versions (subject to the source script's own PHP syntax compatibility).
   - Because PHP enforces exact `ZEND_MODULE_API_NO` per minor version, WALLPHP compiles and tests ABI-matched `wallphp_loader` binaries per PHP minor version via CI (`PHP 8.1, 8.2, 8.3, 8.4, 8.5` Linux x86_64 NTS verified live; PHP 7.4/8.0 and Windows VC16/VC17 `.dll` builds tracked explicitly with honest status labels until built and tested on those exact ABIs).
   - Restricted shared hosts that prohibit custom Zend extensions remain supported via WALLPHP's own zero-extension fallback (`WALLPHP Portable Envelope`, `WALLPHP-ENV-V1`).

5. **Primary Product Positioning:**
   - **WALLPHP Native Engine (`wallphp-native`)** is the default, first-party protection engine across Desktop GUI, CLI, and documentation.
   - **WALLPHP Portable Envelope (`sealed-envelope`)** is the secondary zero-extension fallback for shared hosting.
   - Third-party PHPcube/ionCube license prompts are removed from primary Desktop Protection Studio and Environment Bootstrapper workflows.

## Security & Honesty Boundaries

- Native Zend extension loading eliminates userland PHP `eval()` and keeps plaintext source off disk, substantially raising the reverse-engineering bar compared to userland PHP wrappers.
- Per `AGENTS.md`, WALLPHP **never claims** 100% security, unbreakable protection, or universal compatibility across untested PHP ABIs. A privileged root administrator controlling the host OS/kernel can still observe process memory at runtime; critical secrets and authorization logic must remain server-side in `cmd/wallphp-api`.

## Consequences

- **Positive:** 100% ownership of the entire development-to-production stack; zero third-party license fees or dependencies; memory-safe Rust binary parsing + vetted OpenSSL 3 crypto; clean multi-version PHP CI verification; Go and Rust compilers integrated as first-class toolchains.
- **Trade-offs:** Requires maintaining a per-PHP-minor native loader build matrix (`phpize`/PHP SDK) and C/Rust CI quality gates (`cargo fmt`, `cargo clippy -D warnings`, `cargo test`, multi-version PHP live tests).
