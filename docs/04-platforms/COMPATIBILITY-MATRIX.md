# WALLPHP Platform & Multi-Version PHP Compatibility Policy (`v0.9.0`)

## No Universal Compatibility Promise
Declare `Verified` compatibility **only** for exact OS, architecture, and PHP ABI combinations tested with reproducible automated evidence. Separate build host, PHP runtime target, Owner API host, and hosting provider.

## How WALLPHP Supports Multiple PHP Versions

1. **Primary Mode — Native Binary Zend Bytecode (`WPHP02` / `WPHPBC02`):** Precompiled binary Zend AST-bytecode (zero PHP source on disk OR in RAM) sealed inside an authenticated `WPHP02` frame (`FLAG_BYTECODE_PAYLOAD = 1 << 4`). Each `WPHPBC02` payload embeds the exact target **`ZEND_MODULE_API_NO`** (`20210902`–`20250925`) so ABI mismatches fail closed cleanly, while `__FILE__`/`__DIR__` resolve dynamically on the target production server. Compile per target PHP minor in CI or locally via `wallphp_loader_compile_bytecode`.
2. **Cross-Minor Portable Native Mode (`WPHP01`):** Comment/docblock-stripped (`--strip-comments`) authenticated container carrying `min_php_version_id` / `max_php_version_id` policy bounds. A single `WPHP01` build runs across PHP 7.4 through PHP 8.5+ (subject to the script's PHP syntax) on any server running its ABI-matched `wallphp_loader`.
3. **Per-Minor ABI Native Loaders (`wallphp_loader`):** PHP enforces an exact `ZEND_MODULE_API_NO` on every loaded `.so`/`.dll` extension. WALLPHP compiles versioned `wallphp_loader_php<minor>.so` modules from portable `#if PHP_VERSION_ID` C sources (`native/wallphp-zend-ext/{wallphp_loader.c,wallphp_bytecode.c}`) linked against our single shared Rust cryptographic static library (`libwallphp_crypto.a`).
4. **Zero-Extension Shared-Host Fallback (`WALLPHP Portable Envelope`):** For shared hosting plans (cPanel/Hostinger) prohibiting custom `.so`/`.dll` extensions, `WALLPHP-ENV-V1` requires only standard PHP `openssl` + `sodium`.

## WALLPHP Native Engine & Platform Matrix

| Component / Target | OS & Runtime | Architecture | PHP Minor / `ZEND_MODULE_API_NO` | Mode(s) | Status | Evidence Basis |
|---|---|---|---|---|---|---|
| **WALLPHP Desktop GUI & CLI** | Windows 10/11 (WebView2) | `x64` (`amd64`) | N/A | Desktop + 4-Lang Code Studio | **Verified** | Native Windows CI (`-tags desktop,production` + NSIS installer) |
| **WALLPHP Desktop GUI & CLI** | Ubuntu 24.04 LTS (WebKit2GTK 4.1) | `x64` (`amd64`) | N/A | Desktop + 4-Lang Code Studio | **Verified** | Native Ubuntu CI (`-tags desktop,production,webkit2_41`) |
| **WALLPHP Rust Encoder (`wallphp-encoder`)** | Ubuntu 24.04 (`glibc`) | `x86_64` | Any `WPHP02` / `WPHP01` | Rust + OpenSSL 3 | **Verified** | `cargo fmt/clippy/test` + live server integration |
| **WALLPHP Rust Encoder (`wallphp-encoder.exe`)** | Windows 10/11 | `x64` | Any `WPHP02` / `WPHP01` | Rust + OpenSSL 3 | **Verified** | Native Windows CI Rust test & release build |
| **`wallphp_loader_php8.1.so`** | Ubuntu Linux (`glibc`) | `x86_64` NTS | PHP `8.1` (`20210902`) | **`WPHP02` Bytecode** + `WPHP01` | **Verified** | Multi-version CI build + live HTTP/CLI + 6/6 security checks |
| **`wallphp_loader_php8.2.so`** | Ubuntu Linux (`glibc`) | `x86_64` NTS | PHP `8.2` (`20220829`) | **`WPHP02` Bytecode** + `WPHP01` | **Verified** | Multi-version CI build + live HTTP/CLI + 6/6 security checks |
| **`wallphp_loader_php8.3.so`** | Ubuntu Linux (`glibc`) | `x86_64` NTS | PHP `8.3` (`20230831`) | **`WPHP02` Bytecode** + `WPHP01` | **Verified** | Local Ubuntu 24.04 + CI live HTTP/OPcache + 6/6 checks |
| **`wallphp_loader_php8.4.so`** | Ubuntu Linux (`glibc`) | `x86_64` NTS | PHP `8.4` (`20240924`) | **`WPHP02` Bytecode** + `WPHP01` | **Verified** | Multi-version CI build + live HTTP/CLI + 6/6 security checks |
| **`wallphp_loader_php8.5.so`** | Ubuntu Linux (`glibc`) | `x86_64` NTS | PHP `8.5` (`20250925`) | **`WPHP02` Bytecode** + `WPHP01` | **Verified** | Multi-version CI build + live HTTP/CLI + built-in OPcache + 6/6 checks |
| **`wallphp_loader` (PHP 7.4 / 8.0)** | Linux (`glibc`) | `x86_64` NTS | PHP `7.4` (`20190902`) / `8.0` (`20200930`) | `WPHP01` (EOL targets) | **Planned** | Portable `#if PHP_VERSION_ID` source guards prepared; build when requested |
| **`php_wallphp.dll` (Windows Native Loader)** | Windows VC16 / VC17 | `x64` NTS/ZTS | PHP `8.3` / `8.4` / `8.5` | `WPHP02` / `WPHP01` | **Planned** | `native/wallphp-zend-ext/config.w32` prepared; Windows PHP SDK CI scheduled (Phase 10) |
| **WALLPHP Portable Envelope (`WALLPHP-ENV-V1`)** | Ubuntu & Windows (any host w/ `openssl`+`sodium`) | `x64` | PHP `8.3` / `8.4` / `8.5` | Zero-Extension Fallback | **Verified** | Independent Ubuntu & Windows live PHP CLI/HTTP/Laravel CI |
| **Alpine/musl & Linux ARM64 (`aarch64`)** | Linux (`musl` / `aarch64`) | `x86_64` / `arm64` | PHP `8.1`–`8.5` | `WPHP02` / `WPHP01` | **Planned** | Separate container CI evidence required before claiming `Verified` |
| **Hosting (cPanel/WHM & Hostinger)** | Provider-managed Linux | `x86_64` | Plan-specific | Preflight + Envelope Fallback | **Preflight** | Custom `.so` supported on VPS/Dedicated/Cloud; shared plans use Portable Envelope |

## Mandatory PHP ABI Axes
Record exact PHP minor version and `ZEND_MODULE_API_NO`, CPU architecture, `NTS` vs `ZTS`, debug/release mode, Windows Visual C++ toolset or Linux `glibc`/`musl`, SAPI (`cli`, `cli-server`, `fpm-fcgi`, `apache2handler`), loaded `php.ini`, `extension_dir`, and `wallphp_loader_info()`. CLI and FPM/web are always inspected independently.

## Status Vocabulary
- **`Verified`** — WALLPHP automated build and live test passed on the exact OS/arch/PHP ABI with retained CI evidence.
- **`Planned`** — Source/architecture prepared or scoped on roadmap; not yet compiled and live-tested on that exact ABI.
- **`Blocked`** — Missing loader, ABI mismatch, or shared-hosting restriction prohibiting custom Zend extensions.
- **`Unsupported`** — Explicitly incompatible ABI (e.g., loading a Linux `.so` on Windows PHP).
- **`Unknown`** — Insufficient direct inspection evidence (e.g., remote Web/FPM SAPI from a local desktop probe).