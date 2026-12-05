# 02 — Phase M02: Engine Contracts & First-Party Native Engine (`v0.8.0`)

**Status:** Completed (superseded by first-party WALLPHP Native Engine per [`ADR-0003`](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md))  
**Depends on:** Phase 1 Foundation  
**Goal:** Provide a clean, testable engine boundary led by WALLPHP's own first-party native PHP engine (`WPHP01`) and zero-extension portable fallback (`WALLPHP-ENV-V1`), without requiring any third-party commercial encoder licenses.

## Implemented Engines

1. **`wallphp-native` (Primary — 100% First-Party):**
   - Implemented in [`internal/nativeengine`](../../internal/nativeengine/nativeengine.go), backed by Rust [`native/wallphp-crypto-rs`](../../native/wallphp-crypto-rs/Cargo.toml) (`wallphp-encoder`) and C PHP Zend loader [`native/wallphp-zend-ext`](../../native/wallphp-zend-ext/wallphp_loader.c) (`wallphp_loader.so`).
   - Seals PHP files into `WPHP01` (AES-256-GCM + RFC 8032 Ed25519 verify-before-decrypt + RFC 5869 HKDF-SHA256 + `--strip-comments` + domain/expiry/path bindings).
   - Passes all cryptographic keys strictly via environment variables or `0600` key files — never via CLI arguments (`argv`).
2. **`sealed-envelope` (Shared-Host Fallback — 100% First-Party):**
   - Implemented in [`internal/protection`](../../internal/protection/pipeline.go) (`WALLPHP-ENV-V1`), enabling immediate encryption and live PHP execution on restricted shared hosts or Windows workstations where custom PHP Zend extensions cannot be installed.
3. **Optional Read-Only Third-Party Compatibility Probes (`internal/vendoradapter`):**
   - Retained strictly as optional read-only preflight inspection interfaces for users migrating from legacy PHPcube or ionCube installations. Zero vendor licenses or binaries are required or bundled by WALLPHP.

## Adapter Security & Testing Contract

- Explicit argument arrays (`exec.CommandContext`) — zero shell interpolation.
- Fixed working directory, cleaned environment, wall-clock timeouts, cancellation, and bounded stdout/stderr capture.
- Real live integration tests execute against actual PHP 8.1–8.5 runtimes in CI (`native-php-loader-matrix`), verifying CLI, HTTP 200, OPcache compatibility, zero-downtime multi-key keyring rotation, comment stripping, and fail-closed attack vectors.
