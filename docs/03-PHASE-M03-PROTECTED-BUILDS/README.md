# 03 — Phase M03: Isolated Protected Builds & Automated Batch Encryption (`v0.8.0`)

**Status:** Completed (Phases 3, 6, 7 & 8)  
**Goal:** Produce reproducible, isolated, integrity-verified protected PHP builds with zero source mutation and automated live runtime verification.

## Implemented Capabilities

- **Automated Multi-File, Folder & ZIP Import (`internal/app/auto_encrypt.go`):**
  - Supports dragging & dropping multiple `.php` files, entire folders, or `.zip` archives into **Protection Studio (`Alt+5`)** or running `wallphp-cli auto-encrypt <paths...>`.
  - Automatically manages isolated directories under `~/.wallphp/`:
    - `imports/<batch-id>/` (immutable staged input copy)
    - `encrypted/<batch-id>/` (protected output + Ed25519 `manifest.sig` + AI opt-out pack)
    - `exports/<batch-id>-protected.zip` (SHA-256 verified deployment archive)
    - `vault/<batch-id>.env` (owner-only `0600` key file strictly outside webroot)
- **Laravel-Safe Exclusions (`DefaultLaravelPolicy`):** Preserves `public/index.php`, Composer manifests, migrations, public assets, and `vendor/` by default while protecting proprietary application source.
- **Pre-Seal Hardening (`v0.8.0`):** Strips PHP developer comments and `/** ... */` docblocks (`--strip-comments`) while preserving PHP 8 `#[Attribute]`, strings, heredocs, and exact line numbers.
- **Fail-Closed Verification:** Runs `AN-001`–`AN-007` static anti-nulling & secret-leak checks, verifies Ed25519 `manifest.sig`, asserts original source SHA-256 hashes are 100% unchanged, and executes live PHP verification (`ValidateLiveNativeBuild` / `ValidateLiveEnvelopeBuild`).

## Build Isolation Invariants

- Original source directories remain strictly read-only.
- Archive ingestion rejects `../` traversal, absolute/UNC paths, symlink escapes, duplicate normalized paths, and ZIP bombs (`FuzzSafeArchiveExtract`).
- Runtime keys are never embedded inside exported ZIPs or logged in plaintext.
