# WALLPHP Security Threat Model (`v0.8.0`)

## Assets
Proprietary PHP/Laravel source code; `WPHP01` protected build artifacts; Ed25519 private signing seeds and AES-256 master keys (`0600` vaults & `wallphp.key_file` keyrings); WALLPHP Owner API signing keys and MoR webhook secrets; local SQLite workspaces and exported ZIP archives; release installers and ABI-specific `wallphp_loader` binaries.

## Trust Boundaries
1. Developer workstation ↔ Git / GitHub repository (anti-leak pre-commit hook & repository visibility boundary)
2. Wails Svelte 5 UI ↔ Go `DesktopApp` facade (UI is strictly presentational; all security decisions live in Go)
3. Go Core ↔ untrusted imported files / ZIP archives / Composer metadata
4. Go Core ↔ Rust `wallphp-encoder` child process (argument arrays only; secrets via env only)
5. Production PHP server ↔ `wallphp_loader.so` native Zend extension + `0600` `wallphp.key_file` keyring
6. Desktop client ↔ Owner API (`cmd/wallphp-api`) ↔ MySQL 8.x & Merchant-of-Record webhooks

## Threats and Implemented Controls

| Threat | Controls Implemented in WALLPHP `v0.8.0` |
|---|---|
| **Accidental source or key leak to Git/GitHub** | Private-source vs. public-binary repository separation (`SECURITY.md`), `.githooks/pre-commit` (`make install-hooks`), `.github/workflows/security-scan.yml`, and static `AN-007` secret-leak detector. |
| **Developer comments / docblocks leaking IP in opcodes** | Rust `strip_php_comments` (`--strip-comments`, default ON in `nativeengine.Adapter`) strips `//`, `#`, `/* ... */`, and `/** ... */` docblocks before encryption while preserving PHP 8 `#[Attribute]` and line numbers. |
| **Core dumps or non-root `ptrace` leaking RAM/opcodes** | `wallphp.disable_core_dumps=1` (default ON) calls `prctl(PR_SET_DUMPABLE, 0)` (Linux) and `setrlimit(RLIMIT_CORE, {0, 0})` (POSIX) in `PHP_MINIT`, plus Linux `TracerPid` detection. |
| **PHP debug / opcode-dumper introspection** | `wallphp.strict_runtime=1` rejects `xdebug`, `vld`, `uopz`, `runkit7`, `runkit`, `spx`, `xhprof`, `tideways_xhprof`, `pcov`, `zend_test`, and `phpdbg` SAPI fail-closed. |
| **Artifact tampering, file swapping, or unauthorized host reuse** | `WPHP01` Ed25519 verify-before-decrypt, per-file HKDF-SHA256 keys, AES-256-GCM AAD binding `product_id`, `rel_path`, `allowed_domain`, `expires_at_unix`, and PHP version bounds. |
| **Key compromise requiring emergency rotation** | Multi-key `0600` `wallphp.key_file` (`key.<key_id>.master` / `key.<key_id>.public`) via `wallphp_native_peek_key_id()` enables zero-downtime key rotation. |
| **Error messages leaking server filesystem layout** | Optional `wallphp.hide_error_paths=1` replaces script paths with `[protected-script]` in `E_COMPILE_ERROR` output. |
| **ZIP traversal & decompression bombs** | Canonical root confinement, symlink/reparse rejection, duplicate/case-fold collision checks, entry/size/ratio/depth caps, fuzzed via `FuzzSafeArchiveExtract`. |
| **Malicious PHP during inspection** | Never execute PHP or Composer hooks during read-only inspection; isolated build workspaces keep original source strictly read-only. |
| **Frontend source-map exposure** | Production Vite builds enforce `sourcemap: false` (verified in CI and `security-scan.yml`) and `AN-006` flags `.map` files. |
| **License forgery or webhook replay** | RFC 8032 Ed25519 signed entitlements (private keys server-side/offline only), HMAC webhook verification with timestamp replay window, and idempotent MySQL webhook ledger. |
| **Supply-chain vulnerability** | Zero external crates in Rust crypto core, `govulncheck ./...`, `npm audit --omit=dev --audit-level=high`, Dependabot, and `SHA256SUMS.txt` + `build-provenance.json`. |
| **Privileged `root` runtime inspection** | Honest threat-boundary disclosure; minimal plaintext RAM lifetime with `OPENSSL_cleanse` zeroization; keep ultra-secret algorithms behind a remote authenticated API you control. |

## Reverse-Engineering Reality (Honest Boundary)
Protected PHP programs must ultimately execute opcodes on the server CPU. A **privileged `root` / kernel / hypervisor administrator** controlling the host OS can always attach kernel instrumentation or modify the PHP binary itself. No PHP encoder or native loader can promise "100% unbreakable" secrecy against a hostile root host administrator. WALLPHP raises attack cost substantially while remaining completely transparent about this physical limit.

## Cryptographic Policy
Use only vetted standard cryptographic libraries (OpenSSL 3 `libcrypto` in Rust, Go stdlib `crypto/ed25519` + `crypto/aes` + `crypto/cipher` + `crypto/sha256` + `crypto/hmac`). Never invent custom ciphers, never log secrets, and never ship Ed25519 signing private keys in desktop clients, SQLite, or public repositories.