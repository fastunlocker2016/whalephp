# WALLPHP Security Threat Model (`v0.9.0` + Phase 10 `WPHP03` Roadmap)

Authoritative regulatory & blast-radius specification: [Anti-AI Decoding, Anti-Reverse-Engineering & Catastrophe-Prevention Regulations (`REG-01`–`REG-12`)](ANTI-AI-AND-ANTI-RE-REGULATIONS.md) | [Live Before & After Encryption Demo](../02-encryption/ENCRYPTION-DEMO-BEFORE-AFTER.md) | [ADR-0005](../07-decisions/ADR-0005-anti-ai-bytecode-hardening-and-catastrophe-isolation.md).

## Assets
Proprietary PHP/Laravel/Go/Rust source code; `WPHP02` (`WPHPBC02` binary Zend AST-bytecode) and `WPHP01` protected build artifacts; offline/HSM Ed25519 private signing seeds and per-tenant AES-256 master KDKs (`0600` vaults & `wallphp.key_file` keyrings); WALLPHP Owner API signing keys and MoR webhook secrets; local SQLite workspaces and exported ZIP archives; release installers and ABI-specific `wallphp_loader` binaries.

## Trust Boundaries
1. Developer workstation ↔ Git / GitHub repository (anti-leak pre-commit hook & private-source / public-binary boundary)
2. Wails Svelte 5 UI ↔ Go `DesktopApp` facade (UI is strictly presentational; all security decisions live in Go)
3. Go Core ↔ untrusted imported files / ZIP archives / Composer metadata / 4-language generated outputs
4. Go Core ↔ `wallphp_loader_compile_bytecode()` & Rust `wallphp-encoder` child processes (argument arrays only; secrets via env only)
5. Production PHP server ↔ `wallphp_loader.so` native Zend extension + `0600` `wallphp.key_file` keyring
6. Desktop client / Customer Tier-0 Client ↔ Owner API (`cmd/wallphp-api`) ↔ MySQL 8.x & Merchant-of-Record webhooks

## Threats and Implemented Controls

| Threat | Controls Implemented in WALLPHP `v0.9.0` (+ Phase 10 `ADR-0005`) |
|---|---|
| **Accidental source or key leak to Git/GitHub** | Private-source vs. public-binary repository separation (`SECURITY.md`), `.githooks/pre-commit` (`make install-hooks`), `.github/workflows/security-scan.yml`, and static `AN-007` secret-leak detector (`REG-07`). |
| **Static source, comments, or docblocks leaking IP to humans or AI** | **`WPHP02` (`WPHPBC02`) native binary Zend AST-bytecode** (`v0.9.0`, default ON) removes 100% of PHP source text, comments, and `/** ... */` docblocks (`doc_comment = NULL`) on disk AND in RAM; `WPHP01` retains `--strip-comments` (`REG-02`). |
| **AI / LLM-assisted semantic reconstruction from dumps or headers** | **v0.9.0:** Zero source text/docblocks, AES-256-GCM ciphertext on disk, IETF AIPREF (`Content-Usage: train-ai=n, ai-use=n` + `robots.txt` + `ai.txt`/`ai.json`/`tdmrep.json` + 6 IDE ignores), EU DSM Art. 4(3) & EU AI Act Art. 53(1)(c) legal reservation (`REG-08`, `REG-10`). **Phase 10 (`WPHP03`, `ADR-0005`):** AST local/private-symbol alpha-renaming (`WPHPBC03`) + opaque SHA-256 `relPath` AAD binding (`REG-03`). |
| **Catastrophic multi-tenant key compromise** | **NIST SP 800-57 blast-radius isolation (`REG-04`, `REG-05`, `REG-11`):** Per-tenant `key_id` & Master KDK, HKDF-SHA256 per-file DEK, multi-key zero-downtime `wallphp.key_file` rotation (`wallphp_native_peek_key_id`), Phase 10 `wallphp.revoked_keys` CKL (<15 min revocation SLA), and **Tier-0 Server-Side Split Execution** for irreplaceable crown-jewel algorithms. |
| **Core dumps or non-root `ptrace` leaking RAM/bytecode** | `wallphp.disable_core_dumps=1` (default ON) calls `prctl(PR_SET_DUMPABLE, 0)` (Linux) and `setrlimit(RLIMIT_CORE, {0, 0})` (POSIX) in `PHP_MINIT`, plus Linux `TracerPid` detection and `OPENSSL_cleanse` RAM wiping (`REG-06`). |
| **PHP debug / opcode-dumper introspection** | `wallphp.strict_runtime=1` rejects `xdebug`, `vld`, `uopz`, `runkit7`, `runkit`, `spx`, `xhprof`, `tideways_xhprof`, `pcov`, `zend_test`, and `phpdbg` SAPI fail-closed (`REG-06`). |
| **Artifact tampering, file swapping, or unauthorized host reuse** | `WPHP02`/`WPHP01` Ed25519 verify-before-decrypt, per-file HKDF-SHA256 keys, AES-256-GCM AAD binding `product_id`, `rel_path`, `allowed_domain`, `expires_at_unix`, `ZEND_MODULE_API_NO`, and PHP version bounds. |
| **Error messages leaking server filesystem layout** | Optional `wallphp.hide_error_paths=1` replaces script paths with `[protected-script]` in `E_COMPILE_ERROR` output (`REG-06`). |
| **ZIP traversal & decompression bombs** | Canonical root confinement, symlink/reparse rejection, duplicate/case-fold collision checks, entry/size/ratio/depth caps, fuzzed via `FuzzSafeArchiveExtract`. |
| **Malicious PHP during inspection** | Never execute PHP or Composer hooks during read-only inspection; isolated build workspaces keep original source strictly read-only. |
| **Frontend source-map exposure** | Production Vite builds enforce `sourcemap: false` (verified in CI and `security-scan.yml`) and `AN-006` flags `.map` files. |
| **License forgery or webhook replay** | RFC 8032 Ed25519 signed entitlements (private keys server-side/offline only), HMAC webhook verification with timestamp replay window, and idempotent MySQL webhook ledger. |
| **Supply-chain vulnerability** | Zero external crates in Rust crypto core and generated Rust apps, `govulncheck ./...`, `npm audit --omit=dev --audit-level=high`, Dependabot, and `SHA256SUMS.txt` + `build-provenance.json`. |
| **Privileged `root` runtime inspection** | Honest threat-boundary disclosure (`REG-12`); minimal bytecode RAM lifetime with `OPENSSL_cleanse` zeroization; mandate **Tier-0 Server-Side Split Execution** for algorithms that must never touch customer RAM (`REG-04`). |

## Reverse-Engineering Reality (Honest Boundary — `REG-12`)
Protected PHP programs must ultimately execute opcodes on the server CPU. A **privileged `root` / kernel / hypervisor administrator** controlling the host OS can always attach kernel instrumentation or modify the PHP binary itself. No PHP encoder or native loader can promise "100% unbreakable" secrecy against a hostile root host administrator. WALLPHP raises static, dynamic, cryptographic, and AI-decompilation cost substantially while keeping Tier-0 crown jewels strictly server-side.

## Cryptographic Policy (`REG-01`)
Use only vetted standard cryptographic libraries (OpenSSL 3 `libcrypto` in Rust, Go stdlib `crypto/ed25519` + `crypto/aes` + `crypto/cipher` + `crypto/sha256` + `crypto/hmac`). Never invent custom ciphers, never log secrets, and never ship Ed25519 signing private keys in desktop clients, SQLite, or public repositories. Per NIST SP 800-57 Rev. 6 IPD (Dec 2025), AES-256-GCM provides 128-bit post-quantum symmetric strength and `WPHP03` reserves signature upgrade hooks for hybrid Ed25519 + FIPS 204 ML-DSA.