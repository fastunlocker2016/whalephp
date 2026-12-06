---
name: wallphp-php-compat
description: Enforce exact PHP Zend ABI matching, strict CLI vs Web/FPM SAPI separation, official PHPcube and ionCube adapter boundaries, Laravel-safe exclusion rules, and honest compatibility evidence across Ubuntu, Windows, cPanel, and Hostinger.
---

# WALLPHP PHP ABI, Runtime & Vendor Compatibility

Use this skill when building or reviewing `internal/runtimephp`, `internal/protection`, PHP/Laravel protection policies, cPanel/Hostinger preflight checks, or compatibility documentation.

## Authoritative References
- `docs/04-platforms/COMPATIBILITY-MATRIX.md`
- `docs/01-architecture/ARTIFACT-AND-EXTENSION-LAYOUT.md`
- `docs/01-architecture/ENGINE-DESIGN.md`
- `docs/02-encryption/PROTECTION-PIPELINE.md`
- `docs/04-platforms/DEPLOYMENT-PROFILES.md`
- `docs/07-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md`

## Core Compatibility Invariants

1. **Go Is Not a PHP Zend Extension:**
   - Desktop and Owner API binaries (`.exe` / Linux ELF) are Go programs.
   - PHP runtime loaders are native platform/ABI-specific C/C++ Zend extensions (`.so` on Linux, `.dll` on Windows). Never imply Go produces PHP Zend extensions or treat a loader binary as cross-platform.

2. **Mandatory PHP ABI Axes:**
   Always capture and match all exact dimensions before declaring compatibility:
   - Exact PHP minor version (e.g., `8.3`, `8.4`, `8.5`) and `ZEND_MODULE_API_NO`
   - CPU architecture (`x86_64` / `aarch64`)
   - Thread safety (`NTS` vs `ZTS`) and build mode (`Release` vs `Debug`)
   - OS ABI & runtime (`glibc` vs `musl` on Linux; exact Visual C++ toolset on Windows)
   - SAPI (`cli`, `fpm-fcgi`, `apache2handler`, `cgi-fcgi`), loaded `php.ini`, scanned INI dirs, `extension_dir`, and extension load order

3. **Strict CLI vs Web/FPM Separation:**
   - Never assume PHP CLI facts match PHP-FPM or Apache web SAPI.
   - When the desktop app cannot directly inspect a remote or web SAPI, explicitly record it as **`Unknown / not inspected`**.

4. **Canonical Status Vocabulary (Never Improvise):**
   - `Verified` — Automated WALLPHP test passed on the exact OS/arch/PHP ABI with retained evidence.
   - `Vendor-stated` — Documented by PHPcube/ionCube public docs, not yet WALLPHP-tested on that target.
   - `Planned` — Scoped in roadmap; not yet implemented or tested.
   - `Blocked` — Missing loader, ABI mismatch, or hosting restriction (e.g., shared host prohibits custom Zend extensions).
   - `Unsupported` — Explicitly excluded by vendor or ABI (e.g., Linux `.so` on Windows PHP).
   - `Unknown` — Insufficient inspection evidence.
   - Only `Verified` denotes WALLPHP-tested support. Ubuntu evidence never implies Windows support.

5. **Official Vendor Adapter Boundaries:**
   - **PHPcube (`Vendor-stated`):** Public docs list native `phpcube.so` loader for Linux `x86_64` on PHP 8.3/8.4/8.5. Do not claim Windows loader or ARM64 support without written vendor confirmation and approved binaries.
   - **ionCube (`Vendor-stated`):** Encoder 15 documents PHP syntax through 8.4 and runtime compatibility through PHP 8.5 with platform/VC-toolset-specific loaders.
   - **Hard Rules:** Never commit vendor binaries or loaders to git. Never bundle loaders without verified redistribution rights. Never emulate vendor CLIs, patch loaders, or bypass vendor licenses.

6. **Laravel-Safe Protection Policy:**
   - Never blindly encode every file in a Laravel project.
   - Keep `public/index.php`, `composer.json`, `composer.lock`, required `config/`, `database/migrations/`, public assets, and `vendor/` readable unless vendor and framework tests explicitly prove otherwise.
   - Verify framework boot, Composer autoload, `route:cache` / `config:cache`, migrations, queues, and feature tests against protected output.

7. **Hosting Preflight (cPanel / WHM & Hostinger):**
   - Check per-domain PHP version, SAPI, loader availability, Zend extension permissions, SSH/Composer, document root, and writable `storage/`.
   - If the host prohibits custom native extensions and the required loader is missing, mark deployment **`Blocked`**. Never modify production `php.ini` or restart web servers without operator approval.
