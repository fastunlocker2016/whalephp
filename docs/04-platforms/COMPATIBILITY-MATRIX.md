# WALLPHP Platform & Multi-Version PHP Compatibility Policy

## No universal compatibility promise
Declare `Verified` compatibility **only** for exact OS, architecture, and PHP ABI combinations tested with reproducible automated evidence. Separate build host, PHP runtime target, Owner API host, and hosting provider.

## How WALLPHP Supports Multiple PHP Versions

1. **One Portable Encrypted Format (`WPHP01`):** A PHP file encrypted by `wallphp-encoder` is not tied to one single PHP patch version — the `WPHP01` container carries `min_php_version_id` / `max_php_version_id` policy bounds and works across PHP 7.4 through PHP 8.5+ (subject to the script's own PHP syntax).
2. **Per-Minor ABI Native Loaders (`wallphp_loader`):** PHP enforces an exact `ZEND_MODULE_API_NO` on every loaded `.so`/`.dll` extension. Therefore, just like commercial native loaders, WALLPHP compiles versioned `wallphp_loader` binaries per PHP minor version from portable `#if PHP_VERSION_ID` C sources (`native/wallphp-zend-ext/wallphp_loader.c`) linked against our single shared Rust cryptographic static library (`libwallphp_crypto.a`).
3. **Zero-Extension Shared-Host Fallback (`WALLPHP Portable Envelope`):** For shared hosting plans that forbid custom native `.so`/`.dll` extensions, WALLPHP provides its own first-party `WALLPHP-ENV-V1` fallback requiring only standard PHP `openssl` + `sodium`.

## WALLPHP Native Engine & Platform Matrix

| Component / Target | OS & Runtime | Architecture | PHP Minor / ABI | Status | Evidence Basis |
|---|---|---|---|---|---|
| **WALLPHP Desktop GUI & CLI** | Windows 10/11 (WebView2) | `x64` (`amd64`) | N/A | **Verified** | Native Windows CI (`-tags desktop,production` + NSIS installer) |
| **WALLPHP Desktop GUI & CLI** | Ubuntu 24.04 LTS (WebKit2GTK 4.1) | `x64` (`amd64`) | N/A | **Verified** | Native Ubuntu CI (`-tags desktop,production,webkit2_41`) |
| **WALLPHP Rust Encoder (`wallphp-encoder`)** | Ubuntu 24.04 (`glibc`) | `x86_64` | Any `WPHP01` | **Verified** | `cargo fmt/clippy/test` + live server integration |
| **WALLPHP Rust Encoder (`wallphp-encoder.exe`)** | Windows 10/11 | `x64` | Any `WPHP01` | **Verified** | Native Windows CI Rust test & release build |
| **`wallphp_loader_php8.1.so`** | Ubuntu Linux (`glibc`) | `x86_64` NTS | PHP `8.1` (`20210902`) | **Verified** | Multi-version CI build + live HTTP server + 6/6 security checks |
| **`wallphp_loader_php8.2.so`** | Ubuntu Linux (`glibc`) | `x86_64` NTS | PHP `8.2` (`20220829`) | **Verified** | Multi-version CI build + live HTTP server + 6/6 security checks |
| **`wallphp_loader_php8.3.so`** | Ubuntu Linux (`glibc`) | `x86_64` NTS | PHP `8.3` (`20230831`) | **Verified** | Local Ubuntu 24.04 + CI live HTTP server + OPcache + 6/6 checks |
| **`wallphp_loader_php8.4.so`** | Ubuntu Linux (`glibc`) | `x86_64` NTS | PHP `8.4` (`20240924`) | **Verified** | Multi-version CI build + live HTTP server + 6/6 security checks |
| **`wallphp_loader_php8.5.so`** | Ubuntu Linux (`glibc`) | `x86_64` NTS | PHP `8.5` | **Verified** | Multi-version CI build + live HTTP server + 6/6 security checks |
| **`wallphp_loader` (PHP 7.4 / 8.0)** | Linux (`glibc`) | `x86_64` NTS | PHP `7.4` / `8.0` (EOL) | **Planned** | Portable `#if PHP_VERSION_ID` source guards implemented; build against EOL `php-dev` when requested |
| **`php_wallphp.dll` (Windows Native Loader)** | Windows VC16 / VC17 | `x64` NTS/ZTS | PHP `8.3` / `8.4` | **Planned** | `native/wallphp-zend-ext/config.w32` prepared; Windows PHP SDK CI build scheduled |
| **WALLPHP Portable Envelope (`WALLPHP-ENV-V1`)** | Ubuntu & Windows (any host w/ `openssl`+`sodium`) | `x64` | PHP `8.3` / `8.4` / `8.5` | **Verified** | Independent Ubuntu & Windows live PHP CLI/HTTP/Laravel CI |
| **Alpine/musl & Linux ARM64 (`aarch64`)** | Linux (`musl` / `aarch64`) | `x86_64` / `arm64` | PHP `8.1`–`8.5` | **Planned** | Separate container CI evidence required before claiming `Verified` |
| **Hosting (cPanel/WHM & Hostinger)** | Provider-managed Linux | `x86_64` | Plan-specific | **Preflight** | Custom `.so` supported on VPS/Dedicated/Cloud; shared plans use Portable Envelope fallback |

## Mandatory PHP ABI Axes
Record exact PHP minor version and `ZEND_MODULE_API_NO`, CPU architecture, `NTS` vs `ZTS`, debug/release mode, Windows Visual C++ toolset or Linux `glibc`/`musl`, SAPI (`cli`, `cli-server`, `fpm-fcgi`, `apache2handler`), loaded `php.ini`, `extension_dir`, and `wallphp_loader_info()`. CLI and FPM/web are always inspected independently.

## Status vocabulary
- **`Verified`** — WALLPHP automated build and live test passed on the exact OS/arch/PHP ABI with retained CI evidence.
- **`Planned`** — Source/architecture prepared or scoped on roadmap; not yet compiled and live-tested on that exact ABI.
- **`Blocked`** — Missing loader, ABI mismatch, or shared-hosting restriction prohibiting custom Zend extensions.
- **`Unsupported`** — Explicitly incompatible ABI (for example, loading a Linux `.so` on Windows PHP).
- **`Unknown`** — Insufficient direct inspection evidence (for example, remote Web/FPM SAPI from a local desktop probe).

Only `Verified` denotes WALLPHP-tested support.