# 04 — Phase M04: PHP Compatibility Matrix (`v0.8.0`)

**Status:** Completed for Linux x86_64 PHP 8.1–8.5 (`Verified` in CI); Windows Native DLL & ARM64/PHP 8.6+ tracked under Phase 9  
**Canonical Matrix:** [`docs/04-platforms/COMPATIBILITY-MATRIX.md`](../04-platforms/COMPATIBILITY-MATRIX.md) | [`docs/07-REFERENCES/ENGINE-COMPATIBILITY.md`](../07-REFERENCES/ENGINE-COMPATIBILITY.md)

## Verified Compatibility Dimensions

WALLPHP tracks three independent compatibility axes — never collapsed into a single version flag:

1. **Source compatibility:** Whether the PHP/Laravel project parses cleanly on the target PHP minor version.
2. **Encoder compatibility:** Whether WALLPHP's first-party Rust `wallphp-encoder` (`WPHP01`) strips comments safely and seals the project with target PHP version constraints (`--min-php` / `--max-php`).
3. **Runtime loader compatibility:** Whether WALLPHP's ABI-matched native C Zend extension (`wallphp_loader_php8.x.so`) loads, verifies Ed25519 signatures, compiles opcodes in RAM, and passes live CLI + HTTP + OPcache + security checks on that exact PHP minor version, `ZEND_MODULE_API_NO`, architecture, NTS/ZTS, debug mode, and libc.

## Canonical Status Vocabulary

- **`Verified`:** Automated WALLPHP CI test passed on the exact OS/arch/PHP ABI with retained logs and checksums.
- **`Planned`:** Scoped in roadmap (`ADR-0003` / Phase 9); not yet CI-verified on that exact target.
- **`Blocked`:** Target host prohibits custom Zend extensions (use `WALLPHP Portable Envelope` fallback).
- **`Unsupported`:** Incompatible ABI (e.g., Linux `.so` on Windows PHP).
- **`Unknown`:** Target not yet inspected (e.g., remote Web/FPM SAPI not directly probed).

See [MVP-PLAN.md](MVP-PLAN.md) for the exact per-version evidence table across PHP 7.4 through PHP 8.6+.
