# WALLPHP — Multi-Version PHP 7.4–8.6+ Compatibility Plan (`v0.8.0`)

**Document status:** Active specification (aligned with [`ADR-0003`](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md))  
**Product:** WALLPHP  
**Repository:** `fastunlocker2016/whalephp`  
**Engines:** First-party **WALLPHP Native Engine (`WPHP01` + `wallphp_loader`)** and **WALLPHP Portable Envelope (`WALLPHP-ENV-V1`)**  
**Verified CI Matrix:** Linux x86_64 NTS **PHP 8.1, 8.2, 8.3, 8.4, and 8.5**

> Compatibility is a tested engineering record, not a marketing promise. WALLPHP marks a PHP minor version **`Verified`** only after `wallphp-encoder`, the exact ABI-matched `wallphp_loader`, and live encrypted PHP CLI + HTTP + OPcache + fail-closed security tests pass in reproducible CI.

## 1. Current Verified Matrix (`native-php-loader-matrix` in `.github/workflows/ci.yml`)

| PHP Target | Linux x86_64 NTS (`wallphp_loader_php8.x.so`) | Windows x64 (`php_wallphp.dll`) | Portable Fallback (`WALLPHP-ENV-V1`) | Notes |
|---|---|---|---|---|
| **PHP 7.4 / 8.0** | `Planned` (EOL upstream; `#if PHP_VERSION_ID` guards implemented in C source) | `Planned` | `Planned` | EOL upstream PHP; not recommended for new production deployments |
| **PHP 8.1** | **`Verified`** (CI `ubuntu-latest`, live HTTP 200 + 6/6 security checks) | `Planned` | **`Verified`** | Legacy security-maintenance boundary; migrate to 8.3–8.5 when possible |
| **PHP 8.2** | **`Verified`** (CI `ubuntu-latest`, live HTTP 200 + 6/6 security checks) | `Planned` | **`Verified`** | Transition target; upstream security fixes end Dec 2026 |
| **PHP 8.3** | **`Verified`** (CI `ubuntu-latest` & local Ubuntu 24.04 Zend API `20230831` + dual-key rotation + comment strip) | `Planned` (Phase 9 PHP SDK CI) | **`Verified`** | Recommended production LTS baseline |
| **PHP 8.4** | **`Verified`** (CI `ubuntu-latest`, live HTTP 200 + 6/6 security checks) | `Planned` (Phase 9 PHP SDK CI) | **`Verified`** (Windows CI PHP 8.4) | Current stable PHP + Laravel 13 target |
| **PHP 8.5** | **`Verified`** (CI `ubuntu-latest`, live HTTP 200 + 6/6 security checks) | `Planned` (Phase 9 PHP SDK CI) | **`Verified`** | Latest verified PHP target |
| **PHP 8.6+** | `Planned` / `Unknown` until released & CI-tested | `Unknown` | `Unknown` | Detected dynamically; remains `Unknown` until exact Zend ABI passes CI |

## 2. Mandatory PHP ABI Axes

Because PHP extensions use the native Zend C module ABI (`ZEND_MODULE_API_NO`), each loader binary is compiled for an exact tuple:

- PHP minor version (`8.1`, `8.2`, `8.3`, `8.4`, `8.5`) and `ZEND_MODULE_API_NO`
- Operating system & libc (`linux-glibc`, `linux-musl`, `windows-vc16/vc17`)
- CPU architecture (`x86_64` / `aarch64`)
- Thread safety (`NTS` vs. `ZTS`) and build mode (`Release` vs. `Debug`)
- SAPI (`cli`, `fpm-fcgi`, `apache2handler`, `cgi-fcgi`) — CLI facts NEVER imply Web/FPM SAPI parity

## 3. Automated Multi-Version Verification Suite

Every verified Linux PHP minor version executes the full automated pipeline in `.github/workflows/ci.yml` and `.github/workflows/release.yml`:

1. Rust cryptographic core unit tests (RFC 5869 HKDF, AES-256-GCM, Ed25519, exhaustive byte-by-byte bit-flip sweep, PHP comment/docblock stripper, and `wallphp_native_peek_key_id` FFI).
2. Zero-warning C compilation (`-Wall -Wextra`) of `wallphp_loader_php8.x.so` linked statically against `libwallphp_crypto.a`.
3. Live encrypted PHP CLI and PHP HTTP server (`HTTP 200`), proving `uses_userland_eval: false`, `disable_core_dumps: true`, `key_rotation_supported: true`, real `__FILE__`/`__DIR__`, `require_once`, and OPcache compatibility.
4. 6/6 live fail-closed attack vectors (ciphertext bit-flip, wrong decryption key, expired license, unauthorized domain, relocated file path, missing loader guard) plus live zero-downtime dual-key rotation (`rot-2026-q4` + `rot-2027-q1` in one `0600` `wallphp.key_file`) and `wallphp.hide_error_paths=1` path redaction.

## 4. Definition of Done for Future PHP Releases (PHP 8.6+)

A new PHP minor version may be promoted from `Unknown` / `Planned` to **`Verified`** only when:
- `wallphp_loader.c` builds with zero `-Wall -Wextra` warnings against the target PHP's official Zend headers (`php-config --phpapi`).
- `demo-live-native` and `go test -race ./internal/nativeengine/...` pass end-to-end on that exact PHP minor version in reproducible CI.
- Exact PHP version, `ZEND_MODULE_API_NO`, OS, architecture, SAPI, and SHA-256 loader digest are recorded in CI/release provenance (`build-provenance.json`).
