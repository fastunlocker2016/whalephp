# WhalePHP (`v1.0.0`) — First-Party PHP Encryption & Native Bytecode Protection Platform

**Product:** WhalePHP (CLI/service binaries: `wallphp`, `wallphp-cli`, `wallphp-api`, `wallphp-encoder`; PHP Zend extension: **`whalephp`**)  
**Repository:** `fastunlocker2016/whalephp`  
**Tagline:** Protect. Verify. Deploy.

**WhalePHP `v1.0.0`** is a **100% first-party, proprietary PHP code protection platform** built with a **zero-external-crate Rust cryptographic core** (OpenSSL 3 `libcrypto`), a **native C PHP 8.1–8.5 Zend Engine loader extension (`whalephp.so` / `php_whalephp.dll`)**, a **Go 1.26+ modular monolith core & CLI**, and a **Wails v2 + Svelte 5 desktop application** — with **zero third-party PHPcube or ionCube dependencies or licenses**.

> **Honest Security Boundary (`REG-12`):** WhalePHP eliminates PHP source code, comments, docblocks, semantic local variable names, and disk filenames from protected releases, verifies Ed25519 signatures and CKL key revocation *before* AES-256-GCM decryption, and injects precompiled `WPHPBC03` binary Zend AST-bytecode directly into Zend's compiler in RAM with **zero userland `eval()`**. Per [`AGENTS.md`](AGENTS.md), no client-side PHP loader can mathematically stop a privileged `root` host administrator inspecting live CPU/RAM execution; keep irreplaceable Tier-0 algorithms behind an authenticated remote service boundary.

---

## What a WhalePHP `v1.0.0` Encrypted PHP File Looks Like (`WPHP03` / `WPHPBC03`)

Every protected `.php` file is **100% printable 7-bit ASCII** (immune to FTP ASCII-mode corruption, Git CRLF rewriting, and NUL-byte scanner false positives), contains **zero plaintext PHP source**, **zero comments/docblocks**, **zero semantic local variable names**, and **zero disk filename leaks**:

```php
<?php
// WhalePHP Protected File - WPHP03 Native Binary Bytecode
// Requires the WhalePHP Zend Engine Loader Extension (whalephp)
if (!extension_loaded('whalephp')) {
    if (PHP_SAPI === 'cli') {
        fwrite(STDERR, "This application requires the WhalePHP loader extension.\n");
    } else {
        http_response_code(500);
        echo "This application requires the WhalePHP loader extension.\n";
    }
    exit(1);
}
/* WHALEPHP:B64:eyJhbGciOiJFZDI1NTE5IiwiZW5jIjoiQTI1NkdDTSIsImtkZiI6IkhLREYtU0hBMjU2IiwiZm10IjoiV1BIUDAzIiwiYmMiOiJXUEhQQkMwMyJ9
   eyJraWQiOiJ0ZW5hbnQtYWNtZS12MSIsInByb2QiOiJhY21lLWJpbGxpbmciLCJwYXRoIjoic2hhMjU2OjkzMWUwMDJiOWQwMWRjY2Q2N2E1N2E0NjdlYjY1YzU3NDM3MDI5ZWFmODc3MjZkYThhMzU5YTE5YWVhNjliZGUiLCJkb21haW4iOiJsb2NhbGhvc3QsMTI3LjAuMC4xLGJpbGxpbmcuYWNtZS5leGFtcGxlIiwiZXhwIjoxODkzNDU2MDAwLCJmbGFncyI6MjQ3fQ
   V1BIUDAxAQD3AAAA5DgBAI9fAQA9KxVrAAAAAIDY23AAAAAADgB0ZW5hbnQtYWNtZS12MQwAYWNt
   ZS1iaWxsaW5nRwBzaGEyNTY6OTMxZTAwMmI5ZDAxZGNjZDY3YTU3YTQ2N2ViNjVjNTc0MzcwMjll
   YWY4NzcyNmRhOGEzNTlhMTlhZWE2OWJkZSgAbG9jYWxob3N0LDEyNy4wLjAuMSxiaWxsaW5nLmFj
   bWUuZXhhbXBsZQmHBDxHoKIx9onFp4ojxfaWveuyGEue8l12Ia/TDQAArWsa3rTDZZC25KVXJOXG
   ... (wrapped 76-char authenticated AES-256-GCM + Ed25519 binary WPHP03 frame) ...
   WHALEPHP:END */
```

- **Line 1 (JOSE Header):** `{"alg":"Ed25519","enc":"A256GCM","kdf":"HKDF-SHA256","fmt":"WPHP03","bc":"WPHPBC03"}` — verified in constant time (`CRYPTO_memcmp`) against the Ed25519-signed binary frame.
- **Line 2 (Claims Summary):** Key ID (`kid`), product (`prod`), opaque `sha256:<hex>` relative-path hash (`path` — zero filename leakage on disk), domain lock (`domain`), expiry (`exp`), and flags (`flags`).
- **Body:** Base64-encoded binary frame containing AES-256-GCM encrypted `WPHPBC03` binary Zend AST-bytecode (scope-safe local variable alpha-renaming `$unitPriceCents` → `$_w0`, zero docblocks) + 64-byte RFC 8032 Ed25519 signature.

See the full byte-accurate live capture in [Live Before & After Encryption Demo](docs/02-encryption/ENCRYPTION-DEMO-BEFORE-AFTER.md) and the full wire spec in [`WHALEPHP-FORMAT-SPEC.md`](docs/02-encryption/WHALEPHP-FORMAT-SPEC.md).

---

## System Architecture

```mermaid
flowchart LR
    subgraph Desktop["WhalePHP Desktop & CLI (Go 1.26+ · Wails v2 · Svelte 5 · pure-Go SQLite)"]
        UI["Svelte 5 UI (Presentational Only)"]
        App["Go Application Core\nauto-encrypt · protect · codegen · audit-regulations"]
        Vault["Owner-Only 0600 Vault\n~/.wallphp/vault (Outside Webroot)"]
        UI <--> App
        App --> Vault
    end

    subgraph BuildPipeline["Isolated Protection Pipeline (Zero Source Mutation)"]
        BC["whalephp_compile_bytecode()\nWPHPBC03 AST + Local Var Alpha-Renaming"]
        Enc["Rust wallphp-encoder (0 Crates · OpenSSL 3)\nHKDF-SHA256 + AES-256-GCM + Ed25519 -> WPHP03 ASCII"]
        BC --> Enc
    end

    subgraph ProdServer["Customer PHP 8.1–8.5 Server (CLI / PHP-FPM / OPcache)"]
        Ext["whalephp.so / php_whalephp.dll\nzend_compile_file() + zend_ast_process()"]
        CKL["Fail-Closed Checks\nCKL Revocation · Ed25519 · Domain · Expiry · Opaque Path · 10 Debugger Blocks"]
        Zend["Zend Compiler + OPcache\nzend_add_system_entropy() · 0 userland eval()"]
        Ext --> CKL --> Zend
    end

    App --> BC
    Enc -->|WPHP03 .php + SHA-256 ZIP| Ext
```

---

## Key Capabilities (`v1.0.0`)

1. **100% First-Party `WPHP03` / `WPHPBC03` Native Engine ([ADR-0006](docs/07-decisions/ADR-0006-whalephp-v1-armored-wphp03-and-repo-reorg.md)):**
   - **Rust Cryptographic Core (`native/wallphp-crypto-rs`, 0 external crates):** Uses OpenSSL 3 `libcrypto` for AES-256-GCM, RFC 8032 Ed25519, RFC 5869 HKDF-SHA256, `RAND_bytes`, `CRYPTO_memcmp`, and `OPENSSL_cleanse`. Backward-compatible with `WPHP02` and `WPHP01`.
   - **Native C PHP Zend Extension (`native/wallphp-zend-ext` → `whalephp`):** Registers `extension_loaded('whalephp')`, hooks `zend_compile_file` + `zend_ast_process` beneath OPcache (including PHP 8.5 built-in OPcache), isolates `opcache.file_cache` via `zend_add_system_entropy()`, supports PIE `composer.json` installation, and compiles cleanly across **PHP 8.1, 8.2, 8.3, 8.4, and 8.5**.
   - **7/7 Live Fail-Closed Security Suite:** Verifies bit-flip tamper rejection, wrong-key rejection, expired license rejection, unauthorized domain lock rejection, relocated/swapped opaque-path rejection, missing-loader guard exit, and **`whalephp.revoked_keys` / `revoked.<id>=1` CKL key revocation** before decryption.
   - **Zero-Extension Shared-Host Fallback:** Built-in `WALLPHP-ENV-V1` (AES-256-GCM + Ed25519) Portable Envelope when a shared host forbids custom PHP extensions.
2. **Automated Multi-File Import & 1-Click Encryption:** Drag & drop `.php` files, folders, or `.zip` archives into **Protection Studio (`Alt+5`)** or run `wallphp-cli auto-encrypt` for automatic isolated staging (`~/.wallphp/{imports,encrypted,exports,vault}`), SHA-256 ZIP export, `0600` keyring generation, and live PHP verification.
3. **Automated `REG-01`–`REG-12` Compliance & Anti-Nulling Auditor:** `wallphp-cli audit-regulations` and `wallphp-cli anti-null` (`AN-001`–`AN-007`) enforce anti-leak, anti-AI, Ed25519 manifest integrity, and production hygiene rules automatically.
4. **4-Language Proprietary Code Studio (`Alt+4`):** Clean, runnable project generation & native compiler verification for **Laravel 13**, **Pure Modern PHP 8.3–8.5**, **Go**, and **Rust** with optional 1-click `WPHP03` bytecode protection.
5. **Runtime Bootstrapper & Owner API:** SHA-256 verified portable toolchain installer (`internal/bootstrap`), local-first pure-Go SQLite desktop state, and provider-agnostic Merchant-of-Record Owner API (`cmd/wallphp-api`, MySQL 8.x, Paddle Billing / Polar.sh / Stripe).

---

## Quickstart: Build, Encrypt & Test Locally

### Linux / Ubuntu 24.04 (Build Native `whalephp.so`, Rust Encoder, CLI & Desktop)

```bash
# 1. Install build prerequisites (Ubuntu 24.04)
sudo apt-get update && sudo apt-get install -y \
  build-essential libssl-dev pkg-config php-dev libgtk-3-dev libwebkit2gtk-4.1-dev jq

# 2. Activate local anti-leak git pre-commit hook (one-time per clone)
make install-hooks

# 3. Verify Rust core (0 external crates) and build whalephp_php8.x.so + wallphp-encoder
make test-rust
make build-native

# 4. Build hardened CLI & API binaries
make build-cli build-api
./bin/wallphp-cli version --json
./bin/wallphp-cli native-status

# 5. Run live WPHP03/WPHPBC03 PHP HTTP server demo + 7/7 fail-closed security suite
./bin/wallphp-cli demo-live-native

# 6. Auto-encrypt PHP files/folders in 1 command & verify REG-01..REG-12 compliance
./bin/wallphp-cli auto-encrypt ./my-php-project/
./bin/wallphp-cli audit-regulations --target ~/.wallphp/encrypted/<batch-id>

# 7. Run Desktop GUI (native GTK/WebKit2GTK 4.1) or headless loopback browser preview
make build-desktop-linux && ./bin/wallphp
# or:
./bin/wallphp-cli serve-preview --addr 127.0.0.1:4173 --dist frontend/dist
```

### Windows (1-Click Auto-Installer or Local PowerShell Build)

1. **GitHub Actions Artifacts (Zero Build Required):** Open the latest green **WALLPHP CI** run and download **`wallphp-windows-installer-amd64`** (`WALLPHP-Setup-Windows-amd64.exe`, which bundles `wallphp.exe`, `wallphp-cli.exe`, `wallphp-api.exe`, and Rust `wallphp-encoder.exe` + `libcrypto-3-x64.dll`), or portable **`wallphp-desktop-windows-amd64`** / **`wallphp-cli-api-windows-amd64`**.
2. **Build Locally on Windows PowerShell** (requires Node.js `>=22.22.2` and Go `1.24+`; **always include `-tags desktop,production`** for `cmd/wallphp`):
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   npm run doctor
   .\scripts\install-wallphp-windows.ps1
   ```
   Manual Windows build:
   ```powershell
   npm run setup && npm run check && npm test && npm run build
   New-Item -ItemType Directory -Force -Path bin | Out-Null
   go build -tags desktop,production -trimpath -buildvcs=false "-ldflags=-s -w -H windowsgui" -o bin\wallphp.exe .\cmd\wallphp
   go build                          -trimpath -buildvcs=false "-ldflags=-s -w"               -o bin\wallphp-cli.exe .\cmd\wallphp-cli
   go build                          -trimpath -buildvcs=false "-ldflags=-s -w"               -o bin\wallphp-api.exe .\cmd\wallphp-api
   ```

### Server Installation (`php.ini`)

```ini
; Load ABI-matched WhalePHP extension (Linux x86_64 NTS example for PHP 8.3)
extension=/usr/lib/php/whalephp/whalephp_php8.3.so

; Owner-only 0600 keyring stored strictly OUTSIDE webroot
whalephp.key_file=/etc/whalephp/whalephp.keyring
whalephp.strict_runtime=1
whalephp.disable_core_dumps=1
whalephp.hide_error_paths=1
; Optional instant Compromised Key List revocation (also supports revoked.<key_id>=1 in key_file)
; whalephp.revoked_keys=compromised-tenant-2026q1
```

---

## PHP Compatibility Matrix (Evidence-Backed)

| Target | Zend API (`ZEND_MODULE_API_NO`) | Status | Evidence |
|---|---|---|---|
| **PHP 8.1** (Ubuntu Linux x86_64 NTS) | `20210902` | **Verified** | GitHub Actions live `WPHP03` / `WPHPBC03` + 7/7 fail-closed suite |
| **PHP 8.2** (Ubuntu Linux x86_64 NTS) | `20220829` | **Verified** | GitHub Actions live `WPHP03` / `WPHPBC03` + 7/7 fail-closed suite |
| **PHP 8.3** (Ubuntu Linux x86_64 NTS) | `20230831` | **Verified** | Local Ubuntu 24.04 + GitHub Actions live `WPHP03` / `WPHPBC03` + OPcache parity |
| **PHP 8.4** (Ubuntu Linux x86_64 NTS) | `20240924` | **Verified** | GitHub Actions live `WPHP03` / `WPHPBC03` + 7/7 fail-closed suite |
| **PHP 8.5** (Ubuntu Linux x86_64 NTS) | `20250925` | **Verified** | GitHub Actions live `WPHP03` / `WPHPBC03` + built-in OPcache + `zend_ast_fcc` |
| **Windows x64** (`wallphp-encoder.exe` + Desktop + CLI + `WALLPHP-ENV-V1`) | Go / Rust / PHP 8.4 | **Verified** | GitHub Actions `windows-latest` CI + NSIS installer |
| **Windows VC16/VC17 `php_whalephp.dll`** & **Linux ARM64 / musl** | Exact per-ABI | **Planned** | `config.w32` & PIE `composer.json` shipped; native runner compilation pending |

Full details: [Platform & PHP Compatibility Matrix](docs/04-platforms/COMPATIBILITY-MATRIX.md).

---

## Documentation Directory (`docs/` — 7 Canonical Sections)

| Section | Key Documents |
|---|---|
| **Index** | [Full Documentation Index](docs/README.md) |
| **1. Architecture** | [System Architecture](docs/01-architecture/SYSTEM-ARCHITECTURE.md) · [Engine Design](docs/01-architecture/ENGINE-DESIGN.md) · [Artifact Layout](docs/01-architecture/ARTIFACT-AND-EXTENSION-LAYOUT.md) · [Database](docs/01-architecture/DATABASE.md) · [Infrastructure](docs/01-architecture/INFRASTRUCTURE.md) · [Billing](docs/01-architecture/PAYMENT-AND-BILLING-SYSTEM.md) · [Skills & Plugins](docs/01-architecture/SKILL-AND-PLUGIN-SYSTEM.md) · [UI/UX](docs/01-architecture/UI-UX.md) · [Design System](docs/01-architecture/DESIGN-SYSTEM.md) |
| **2. Encryption** | [`WPHP03` / `WPHPBC03` Format Spec](docs/02-encryption/WHALEPHP-FORMAT-SPEC.md) · [Live Before/After Demo](docs/02-encryption/ENCRYPTION-DEMO-BEFORE-AFTER.md) · [Protection Pipeline](docs/02-encryption/PROTECTION-PIPELINE.md) · [4-Language Code Generation](docs/02-encryption/CODE-GENERATION.md) |
| **3. Security** | [Threat Model](docs/03-security/THREAT-MODEL.md) · [Anti-AI & Anti-RE Regulations (`REG-01`–`REG-12`)](docs/03-security/ANTI-AI-AND-ANTI-RE-REGULATIONS.md) · [AI Protection & Anti-Nulling (`AN-001`–`AN-007`)](docs/03-security/AI-PROTECTION-AND-ANTI-NULLING.md) · [Reverse-Engineering Threats](docs/03-security/REVERSE-ENGINEERING-THREATS.md) · [Privacy Policy](docs/03-security/PRIVACY-POLICY.md) |
| **4. Platforms** | [PHP Compatibility Matrix](docs/04-platforms/COMPATIBILITY-MATRIX.md) · [Deployment Profiles](docs/04-platforms/DEPLOYMENT-PROFILES.md) |
| **5. Testing** | [Testing Strategy](docs/05-testing/TEST-STRATEGY.md) |
| **6. Roadmap** | [Canonical Roadmap (`v1.0.0`)](docs/06-roadmap/ROADMAP.md) · [Master Engineering Plan](docs/06-roadmap/ENGINEERING-PLAN.md) · [Engineering Mind Map](docs/06-roadmap/ENGINEERING-MIND-MAP.md) |
| **7. Decisions** | [ADR-0001](docs/07-decisions/ADR-0001-platform-boundaries.md) · [ADR-0002](docs/07-decisions/ADR-0002-payments-plugins-ai-policy.md) · [ADR-0003](docs/07-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md) · [ADR-0004](docs/07-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md) · [ADR-0005](docs/07-decisions/ADR-0005-anti-ai-bytecode-hardening-and-catastrophe-isolation.md) · [ADR-0006](docs/07-decisions/ADR-0006-whalephp-v1-armored-wphp03-and-repo-reorg.md) |
| **Governance** | [`SECURITY.md`](SECURITY.md) · [`PRIVACY.md`](PRIVACY.md) · [`CHANGELOG.md`](CHANGELOG.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`VERSION`](VERSION) · [`AGENTS.md`](AGENTS.md) |

---

## Non-Negotiable Engineering Rules

- Never promise 100% compatibility across untested PHP ABIs, 100% unbreakable secrecy against a privileged `root` host administrator, or unrun test passes.
- Never commit compiled binaries (`.so`, `.dll`, `.exe`, `.a`, `.lib`), private keys, `.env`, `.keyring`, SQLite DBs, or third-party vendor loaders.
- Never upload customer source code silently to remote servers or AI models; keep all signing private keys server-side or offline.
- Never overwrite original source files during protection builds; build strictly into isolated output directories.
- Never collect or store raw payment card data (hosted MoR checkout/portals only; PCI-DSS SAQ-A).
