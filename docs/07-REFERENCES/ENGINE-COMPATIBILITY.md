# Engine Compatibility Evidence Registry (`v0.8.0`)

This document is the source of truth for WALLPHP engine capability and PHP ABI compatibility evidence. Every `Verified` cell maps directly to reproducible CI runs in [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) and [`.github/workflows/release.yml`](../../.github/workflows/release.yml).

## Required Fields for Every Compatibility Record

- Engine & encoder version (`wallphp-encoder 0.8.0`, `WPHP01`)
- Loader version (`wallphp_loader 0.8.0`) & exact `ZEND_MODULE_API_NO`
- Target PHP version, OS, CPU architecture, thread safety (`NTS`/`ZTS`), libc/toolset, and SAPI (`cli` vs. `fpm-fcgi`)
- Reproducible test suite (`demo-live-native`, `TestLiveNativeServerDemoAndPipelineIntegration`, `TestLiveNativeKeyRotationAndCommentStripping`)
- Canonical status: `Verified`, `Vendor-stated`, `Planned`, `Blocked`, `Unsupported`, or `Unknown`

## First-Party WALLPHP Native Engine (`WPHP01` + `wallphp_loader` v0.8.0)

| Target PHP | Linux x86_64 NTS (`wallphp_loader_php8.x.so`) | Windows x64 (`php_wallphp.dll`) | Portable Fallback (`WALLPHP-ENV-V1`) | Evidence |
|---|---|---|---|---|
| **PHP 8.1** | **`Verified`** | `Planned` | **`Verified`** | CI `native-php-loader-matrix (8.1)`: HTTP 200, OPcache, 6/6 fail-closed security checks |
| **PHP 8.2** | **`Verified`** | `Planned` | **`Verified`** | CI `native-php-loader-matrix (8.2)`: HTTP 200, OPcache, 6/6 fail-closed security checks |
| **PHP 8.3** | **`Verified`** | `Planned` | **`Verified`** | CI `native-php-loader-matrix (8.3)` + Ubuntu 24.04 (`Zend API 20230831`): HTTP 200, OPcache, dual-key rotation, comment stripping, core-dump disable, 6/6 security checks |
| **PHP 8.4** | **`Verified`** | `Planned` | **`Verified`** | CI `native-php-loader-matrix (8.4)` + Windows CI PHP 8.4 (Envelope) |
| **PHP 8.5** | **`Verified`** | `Planned` | **`Verified`** | CI `native-php-loader-matrix (8.5)`: HTTP 200, OPcache, 6/6 fail-closed security checks |
| **PHP 8.6+** | `Unknown` | `Unknown` | `Unknown` | Awaiting upstream release & exact Zend ABI CI verification |

> **Honesty Rule:** A green Linux x86_64 test never implies Windows or ARM64 compatibility. Windows `php_wallphp.dll` (VC16/VC17 PHP SDK) and Linux ARM64/Alpine loaders remain **`Planned`** until their own independent CI jobs pass.

## Optional Legacy Third-Party References (Not Required by WALLPHP)

WALLPHP requires **zero** third-party commercial PHPcube or ionCube licenses (`ADR-0003`). Reference URLs are retained solely for users migrating legacy projects:
- PHP supported versions: https://www.php.net/supported-versions.php
- PHPcube documentation (`Vendor-stated` Linux x86_64 PHP 8.3–8.5): https://phpcube.dev/
- ionCube documentation (`Vendor-stated` Encoder 15 / Loader): https://www.ioncube.com/loaders.php
