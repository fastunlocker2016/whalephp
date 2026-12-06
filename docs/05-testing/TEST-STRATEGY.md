# WALLPHP Test Strategy (`v0.8.0`)

## Test Pyramid
1. **Go Core & Owner API Tests:** Unit, negative, concurrency (`-race`), HTTP edge-case matrix, SQLite & MySQL migration tests, and authoritative `VERSION` sync tests (`internal/version`).
2. **Rust Cryptographic Core Tests (`native/wallphp-crypto-rs`):** RFC 5869 HKDF-SHA256 vectors, AES-256-GCM round-trip & tamper tests, RFC 8032 Ed25519 tests, exhaustive byte-by-byte bit-flip sweeps across `WPHP01` frames, PHP comment/docblock stripper tests (strings, heredocs, PHP 8 `#[Attribute]`, line-number preservation), and C FFI round-trip + `wallphp_native_peek_key_id` tests.
3. **Native PHP Zend Extension Live Matrix (`native/wallphp-zend-ext`):** Zero-warning C builds (`-Wall -Wextra`) and live PHP CLI + HTTP 200 + OPcache + 6/6 fail-closed attack vector + zero-downtime dual-key rotation + `hide_error_paths` tests across **PHP 8.1, 8.2, 8.3, 8.4, and 8.5** in CI (`native-php-loader-matrix`).
4. **Security Fuzzing:** Continuous smoke fuzzing in CI across `FuzzValidateRelativePath`, `FuzzScanForNullingIndicators` (`AN-001`–`AN-007`), `FuzzVerifyWebhookSignatures`, `FuzzSafeArchiveExtract`, `FuzzAuditLaravelSecurity` (`LSG-001`–`LSG-012`), `FuzzSafeExtractTarGz`, and `FuzzParseSHA256FromChecksumText`.
5. **Frontend & Accessibility Tests (`frontend/`):** `svelte-check`, 34 Vitest unit/component/accessibility tests across Dark Neutral and Crisp Daylight themes, keyboard navigation, and zero-source-map production builds (`sourcemap: false`).
6. **Cross-Platform Independent Build Verification:** Independent `ubuntu-latest` (`-tags desktop,production,webkit2_41`) and `windows-latest` (`-tags desktop,production` + NSIS Auto-Installer + Rust `wallphp-encoder.exe`) CI jobs with Wails stub-string regression guards.

## Automated CI & Security Gates
- **`.github/workflows/ci.yml` (12 jobs):** `go-ubuntu`, `go-windows`, `frontend`, `desktop-ubuntu`, `desktop-windows`, `native-php-loader-matrix` (PHP 8.1, 8.2, 8.3, 8.4, 8.5), `rust-native-windows`, and `hygiene-security`.
- **`.github/workflows/security-scan.yml` (3 jobs):** Tracked-file secret/binary audit, `VERSION` consistency verification, `wallphp-cli anti-null` (`AN-007` positive/negative test), relative doc-link checker, `govulncheck ./...`, zero-crate Rust `clippy -D warnings`, and `npm audit --omit=dev --audit-level=high` + zero `.map` check.
- **`.github/workflows/release.yml`:** Tag-driven (`v*.*.*`) release assembly with `SHA256SUMS.txt` and `build-provenance.json`.

## Reporting Honesty Invariant
Report exact commands, tool versions, and pass/fail counts. Never claim an unrun test passed, and never use a green Ubuntu run as evidence for Windows (or vice versa).