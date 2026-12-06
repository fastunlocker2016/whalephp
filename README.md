# WALLPHP — Independent Proprietary PHP Encryption, Code Generation & Security Platform

**Working name:** WALLPHP  
**Repository:** fastunlocker2016/whalephp (slug retained pending approval)  
**Tagline:** Generate. Protect. Validate. Deploy.

WALLPHP is a **100% first-party, independent proprietary platform** — from development to production — for automated **native binary PHP bytecode protection** (`WPHP02`/`WPHPBC02` via Rust cryptographic core + narrow C PHP Zend extension `wallphp_loader.so` / `php_wallphp.dll`), **4-language proprietary source code generation** (**Laravel 13**, **Pure Modern PHP 8.3–8.5**, **Go 1.24–1.26**, **Rust 2021**), AI-policy/anti-nulling verification, Merchant-of-Record licensing, and server deployment validation built with **Go 1.26+**, **Rust**, **Wails v2**, **Svelte 5**, pure-Go **SQLite**, and a **MySQL 8.x** Owner API.

> **100% First-Party Ownership & Honesty Notice ([ADR-0003](docs/11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md), [ADR-0004](docs/11-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md)):** WALLPHP **does not require any third-party PHPcube or ionCube licenses**. Both the Rust native encoder (`wallphp-encoder`, `WPHP02` binary bytecode + `WPHP01` legacy framing: AES-256-GCM + Ed25519 + HKDF-SHA256 via vetted OpenSSL 3 `libcrypto`) and the native PHP Zend extension (`wallphp_loader`, precompiling PHP into binary `WPHPBC02` Zend AST-bytecode and injecting it directly into the Zend compiler in RAM with **zero PHP source text on disk or in RAM** and **zero userland `eval()`**) are owned and shipped by WALLPHP, with a built-in zero-extension `WALLPHP Portable Envelope` fallback for restricted shared hosts. Per `AGENTS.md`, WALLPHP **never promises** 100% compatibility across untested PHP ABIs or 100% unbreakable secrecy against a privileged root host administrator.

---

## Quickstart: Where to Find the Executables (`.exe` / Linux)

Compiled binaries (`wallphp.exe`, `wallphp-cli.exe`, `wallphp-api.exe`) are **intentionally excluded from git** (`.gitignore` and CI security hygiene disallow tracking native executables, private keys, or vendor loaders in source control). You have **two ways** to get the executables:

### Option A — 1-Click Windows Auto-Installer (Recommended, Zero Build Required)

Every successful **WALLPHP CI** workflow run on GitHub Actions uploads a clickable Windows Auto-Installer plus portable checksummed executables (retained 14 days):

1. Open the repository's **Actions** tab on GitHub (`WALLPHP CI` workflow) and click the latest green run.
2. Scroll to **Artifacts** at the bottom of the run page and download:
   - **`wallphp-windows-installer-amd64`** *(Recommended)* → extract and double-click **`WALLPHP-Setup-Windows-amd64.exe`**! Installs `wallphp.exe` (Desktop GUI), `wallphp-cli.exe`, and `wallphp-api.exe` into `%LOCALAPPDATA%\WALLPHP` (no admin password needed, safe with spaces in usernames), adds it to your User `PATH`, creates Desktop & Start Menu shortcuts, and offers to launch **`wallphp.exe --auto-bootstrap`** automatically to download verified portable runtimes.
   - **`wallphp-desktop-windows-amd64`** → portable standalone **`wallphp.exe`** (built with `-tags desktop,production -H windowsgui`) + `SHA256SUMS.txt`.
   - **`wallphp-cli-api-windows-amd64`** → portable **`wallphp-cli.exe`** + **`wallphp-api.exe`** + `SHA256SUMS.txt`.
   - *(Ubuntu equivalents: `wallphp-desktop-ubuntu-amd64` and `wallphp-cli-api-ubuntu-amd64`)*
3. Verify the checksum on Windows PowerShell before launching (optional):
   ```powershell
   Get-FileHash .\WALLPHP-Setup-Windows-amd64.exe -Algorithm SHA256
   Get-Content .\INSTALLER-SHA256SUMS.txt
   ```

### Option B — Build & Auto-Install Locally on Windows

**Prerequisites:**
- **Node.js 22 LTS (`>=22.22.2`)** — required for Vite 8 + Vitest 5 + jsdom 31 (`winget install OpenJS.NodeJS.LTS`)
- **Go 1.24+** (`winget install GoLang.Go`)
- **Optional PHP 8.3+ CLI** (or let WALLPHP's built-in SHA-256 verified Auto-Bootstrapper download portable Windows PHP 8.4 NTS automatically!)

**One-command local build & auto-install (Windows PowerShell):**

```powershell
# 1. Allow this session's PowerShell script (safe, process-only)
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# 2. Check environment prerequisites
npm run doctor

# 3. Build production Wails binaries (-tags desktop,production), install into %LOCALAPPDATA%\WALLPHP,
#    add User PATH, create Desktop & Start Menu shortcuts, and launch wallphp.exe --auto-bootstrap:
.\scripts\install-wallphp-windows.ps1
```

Or build into `.\bin\` without installing into `%LOCALAPPDATA%\WALLPHP`:

```powershell
.\scripts\windows-setup-and-run.ps1 -LaunchGui
```

After a local build, all three Windows executables live in **`.\bin\`**:

| Executable | Location after local build | Purpose |
|---|---|---|
| **Desktop GUI** | `bin\wallphp.exe` | Native Wails v2 + Svelte 5 Desktop Application (`-tags desktop,production -H windowsgui`) |
| **Headless CLI** | `bin\wallphp-cli.exe` | Terminal inspection, PHP encryption, Laravel 13 Code Studio, live tests, loopback preview |
| **Owner API** | `bin\wallphp-api.exe` | HTTPS/MySQL licensing & Merchant-of-Record webhook backend |
| **Checksums** | `bin\SHA256SUMS.txt` | SHA-256 verification digests for all three binaries |

**Manual Windows build commands** (always include **`-tags desktop,production`** for `cmd/wallphp`!):

```powershell
npm run setup                                                                       # installs frontend/package-lock.json
npm run check                                                                       # svelte-check + TypeScript
npm test                                                                            # 34 Vitest UI & a11y tests
npm run build                                                                       # builds frontend/dist (required BEFORE go build!)
New-Item -ItemType Directory -Force -Path bin | Out-Null
go build -tags desktop,production -trimpath -buildvcs=false "-ldflags=-s -w -H windowsgui" -o bin\wallphp.exe .\cmd\wallphp
go build                          -trimpath -buildvcs=false "-ldflags=-s -w"               -o bin\wallphp-cli.exe .\cmd\wallphp-cli
go build                          -trimpath -buildvcs=false "-ldflags=-s -w"               -o bin\wallphp-api.exe .\cmd\wallphp-api
```

### Option C — Build Locally on Ubuntu 24.04 / Linux (Produces `bin/wallphp`)

```bash
# Install GTK3 + WebKit2GTK 4.1 development libraries (Ubuntu 24.04)
sudo apt-get update && sudo apt-get install -y libgtk-3-dev libwebkit2gtk-4.1-dev pkg-config jq

# Install deps, run checks/tests, compile ./bin/{wallphp,wallphp-cli,wallphp-api} (-tags desktop,production,webkit2_41), and run live PHP demo
./scripts/unix-setup-and-run.sh --run-cli-demo

# Launch the native Desktop GUI (on a desktop Linux session):
./bin/wallphp

# Or launch the loopback browser preview (works on headless/remote machines too):
./bin/wallphp-cli serve-preview --addr 127.0.0.1:4173 --dist frontend/dist
```

---

## Launching & Managing WALLPHP

### 1. Fully Automated Multi-File PHP Import & 1-Click Encryption (GUI & CLI)
- **Desktop GUI (`Protection Studio · Alt+5`):**
  1. Drag & drop **one or multiple `.php` files**, an entire **project folder**, or a **`.zip` archive** into the drop zone (or click **Import PHP Files (Multi-Select)** / **1-Click Test: Encrypt Sample PHP Files**).
  2. With **Auto-encrypt immediately** enabled (default), WALLPHP automatically stages immutable copies in `~/.wallphp/imports/<batch-id>/`, selects the best available first-party engine (`WALLPHP Native Engine WPHP02/WPHPBC02` binary bytecode when `wallphp_loader` is ready, or `WALLPHP Portable Envelope` for immediate Windows/Linux execution), encrypts all eligible PHP files into isolated `~/.wallphp/encrypted/<batch-id>/`, creates a SHA-256 verified archive at `~/.wallphp/exports/<batch-id>-protected.zip`, saves runtime keys into owner-only `0600` `~/.wallphp/vault/<batch-id>.env` (strictly outside webroot), and runs live PHP execution + plaintext-vs-encrypted parity proof!
  3. Click **Download Verified ZIP** or **Copy Run Command** directly from the result card or **Recent Automated Encrypted Batches** history.
- **1-Command Terminal CLI:**
  ```bash
  ./bin/wallphp-cli auto-encrypt file1.php file2.php index.php
  # or encrypt a whole folder / ZIP archive automatically:
  ./bin/wallphp-cli auto-encrypt ./my-php-project/
  ```
- **Desktop GUI (`wallphp.exe` / `wallphp`) & Automatic Runtime Bootstrapper:**
  - **Launch:** Double-click `WALLPHP Desktop` on your Desktop / Start Menu (or run `bin\wallphp.exe` / `./bin/wallphp`).
  - Open **Runtime & Engines (`Alt+8`) → Environment & Compiler Auto-Bootstrapper** to inspect **Go**, **Rust**, **WALLPHP Native Engine**, **PHP**, **Composer**, **Node.js**, and **Git**, and 1-click download any missing portable open-source toolchains into `%USERPROFILE%\.wallphp\toolchains\` (verified via mandatory SHA-256 checksums over strict official HTTPS allowlists).
- **Local Data Storage (100% Automatic):**
  - Windows: `%USERPROFILE%\.wallphp\{imports,encrypted,exports,vault,generated,toolchains,reports,wallphp.db}`
  - Linux / macOS: `~/.wallphp/{imports,encrypted,exports,vault,generated,toolchains,reports,wallphp.db}`

### 2. Terminal CLI (`wallphp-cli.exe` / `wallphp-cli`)

```powershell
# List all CLI commands
.\bin\wallphp-cli.exe --help

# Inspect local runtimes/compilers & auto-download missing SHA-256 verified portable components
.\bin\wallphp-cli.exe bootstrap --status
.\bin\wallphp-cli.exe bootstrap --dry-run
.\bin\wallphp-cli.exe bootstrap --auto --accept-official-downloads
.\bin\wallphp-cli.exe bootstrap --verify

# Inspect WALLPHP's own Rust encoder & native PHP Zend extension (wallphp_loader.so · WPHP02 bytecode)
./bin/wallphp-cli native-status

# Run complete 100% first-party Native Binary PHP Bytecode Server Demo (WPHP02 + real PHP HTTP server + 6/6 fail-closed attacks)
./bin/wallphp-cli demo-live-native

# Encrypt your own PHP project with WALLPHP Native Bytecode Engine (WPHP02 · domain lock + expiry + zero eval() + zero source mutation)
./bin/wallphp-cli protect --src "/path/to/my-php-app" --out "/path/to/protected-out" --engine wallphp-native --domain "localhost,127.0.0.1"

# Build WALLPHP's Rust cryptographic core & ABI-matched PHP Zend loader locally (Linux/macOS; requires rustc/cargo + php-dev + libssl-dev)
make test-rust && make build-native

# Run portable zero-extension fallback PHP demo (works on restricted shared hosting without custom extensions)
.\bin\wallphp-cli.exe demo-live-php

# Unified 4-Language Proprietary Code Studio (Pure Modern PHP, Go, Rust, or Laravel 13) with real native compiler/test gates
./bin/wallphp-cli generate --lang php     --name "Acme Billing" --verify --protect-bytecode
./bin/wallphp-cli generate --lang go      --name "Acme Gateway" --module "github.com/acme/gateway" --verify
./bin/wallphp-cli generate --lang rust    --name "Acme Engine"  --verify
./bin/wallphp-cli generate --lang laravel --name "Acme Portal"  --verify

# Generate a modular Laravel 13 project, run Security Guard audit (LSG-001..LSG-012), or run the full Laravel lab
.\bin\wallphp-cli.exe generate-laravel --name "Acme Portal" --out "C:\path\to\acme-out"
.\bin\wallphp-cli.exe audit-laravel --path "C:\path\to\acme-out"
.\bin\wallphp-cli.exe demo-live-laravel

# Inspect local PHP CLI ABI fingerprint (Web/FPM SAPI explicitly reported Unknown unless probed separately)
.\bin\wallphp-cli.exe php-info --bin php
```

### 3. Owner API (`wallphp-api.exe` / `wallphp-api`)
- Binds `127.0.0.1:8090` by default (reads signing keys, webhook secrets, and MySQL DSN exclusively from environment variables — never hardcoded or stored in desktop clients).

---

## NPM & Windows Troubleshooting

| Symptom / Error | Cause | Exact Fix |
|---|---|---|
| `Wails applications will not build without the correct build tags` | `cmd/wallphp` was compiled with plain `go build` without `-tags desktop,production`. | Rebuild with **`-tags desktop,production`** (Windows/macOS) or **`-tags desktop,production,webkit2_41`** (Ubuntu), or run **`.\scripts\install-wallphp-windows.ps1`** / download **`WALLPHP-Setup-Windows-amd64.exe`** from CI Artifacts. |
| `npm error code ENOENT: Could not read package.json` | Older clones only had `frontend/package.json`, not a root `package.json`. | Pull latest branch (includes root `package.json`) and run `npm run setup` (or `npm --prefix frontend ci`). |
| `npm warn EBADENGINE` / `ERR_REQUIRE_ESM` / `SyntaxError` during `npm ci` or `npm test` | Node.js is older than `22.22.2` (required by Vitest 5 + jsdom 31; Vite 8 needs `>=20.19.0` or `>=22.12.0`). | Upgrade to Node.js 22 LTS (`winget install OpenJS.NodeJS.LTS` or `nvm install 22 && nvm use 22`), then re-open terminal and run `npm run doctor`. |
| `npm.ps1 cannot be loaded because running scripts is disabled` (`PSSecurityException`) | Default Windows PowerShell execution policy blocks `.ps1` shims. | Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in PowerShell, or run `npm.cmd` / Command Prompt (`cmd.exe`). |
| `Cannot find module '@rolldown/binding-win32-x64-msvc'` or `lightningcss` native binding error | `frontend/node_modules` was copied from WSL/Linux or interrupted mid-install. | Run `.\scripts\windows-setup-and-run.ps1 -CleanNpm` (or delete `frontend\node_modules` and run `npm --prefix frontend ci --no-audit --no-fund`). |
| `wallphp.exe` opens a blank white window | `go build ./cmd/wallphp` was run before building `frontend/dist/`. | Run `npm run build` first (confirm `frontend\dist\index.html` exists), then rebuild `bin\wallphp.exe`. |
| Cannot find `.exe` anywhere in cloned repository | `.exe` files are excluded from git by `.gitignore` and CI security policy. | Download from GitHub Actions Artifacts (**Option A**) or build into `bin\wallphp.exe` (**Option B**). |

---

## Automated Bytecode Protection, Anti-Leak Hardening & Version Control (`v0.9.0`)

WALLPHP enforces defense-in-depth from developer workstation to production PHP server so proprietary source code and cryptographic secrets do not leak:

1. **Automated Native Binary PHP Bytecode (`WPHP02` / `WPHPBC02` · [ADR-0004](docs/11-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md)):**
   - Precompiles eligible PHP files via `wallphp_loader_compile_bytecode()` into bounds-checked, ABI-pinned (`ZEND_MODULE_API_NO`) binary `WPHPBC02` Zend AST-bytecode (all comments/docblocks stripped), then seals them in Rust `WPHP02` frames (AES-256-GCM + Ed25519 + HKDF-SHA256 + `FLAG_BYTECODE_PAYLOAD`).
   - At runtime, `wallphp_loader` decrypts in RAM, verifies Ed25519 + ABI + domain + expiry, injects the reconstructed binary AST directly into Zend's compiler via `zend_ast_process` (compiles to opcodes, caches cleanly in OPcache), and zeroes memory immediately — **zero PHP source text on disk or in RAM** and **zero userland `eval()`**.
2. **Repository Confidentiality ([`SECURITY.md`](SECURITY.md)):** Keep proprietary application and commercial source repositories **Private** on GitHub; publish only compiled, SHA-256-checksummed, Ed25519-signed distribution artifacts (protected builds, `wallphp_loader_php8.x.so`, installers, `SHA256SUMS.txt`, and `build-provenance.json`) to public or customer channels.
3. **Local Anti-Leak Git Hooks (`make install-hooks`):** Activates [`.githooks/pre-commit`](.githooks/pre-commit), automatically blocking `.env`, private keys (`.pem`/`.key`), `.keyring`, `WALLPHP_NATIVE_KEY`/`WALLPHP_ENVELOPE_KEY`, live API tokens, SQLite DBs, and compiled binaries (`.so`/`.dll`/`.exe`/`.a`/`.lib`) before commit.
4. **Production Engine Hardening (`WPHP02` / `WPHP01` + `wallphp_loader` v0.9.0):**
   - **OS Kernel Core-Dump & Ptrace Guard (`wallphp.disable_core_dumps=1`, default ON):** Calls `prctl(PR_SET_DUMPABLE, 0)` (Linux) and `setrlimit(RLIMIT_CORE, {0, 0})` (POSIX) in `PHP_MINIT` so crashes cannot dump decrypted bytecode/opcodes/keys to core files.
   - **Zero-Downtime Key Rotation (`wallphp.key_file`):** Supports simultaneous `key.<key_id>.master` / `key.<key_id>.public` entries in a `0600` keyring outside webroot so rolling deployments decrypt both old and rotated `WPHP02`/`WPHP01` artifacts inside the same PHP process.
   - **Expanded Anti-Introspection & Path Redaction:** Blocks `xdebug`, `vld`, `uopz`, `runkit7`, `spx`, `xhprof`, `tideways_xhprof`, `pcov`, `zend_test`, `phpdbg` SAPI, and Linux `TracerPid`, plus optional `wallphp.hide_error_paths=1`.
5. **Authoritative Semantic Versioning & Automated Releases:** Single [`VERSION`](VERSION) file (`0.9.0`) synchronized across Go (`internal/version` `-ldflags`), Rust (`wallphp-crypto-rs`), C (`wallphp_loader`), Svelte UI, and NSIS (`/DAPP_VERSION`). Pushing a `v*.*.*` tag triggers [`.github/workflows/release.yml`](.github/workflows/release.yml) alongside continuous [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and [`.github/workflows/security-scan.yml`](.github/workflows/security-scan.yml).

```bash
# Activate local anti-leak git pre-commit hooks (one-time per clone)
make install-hooks

# Inspect authoritative version, commit SHA, and build timestamp
./bin/wallphp-cli version --json
```

---

## Product pillars

1. **Protection Studio (100% First-Party Automated Binary Bytecode Engine):** precompile and encrypt PHP/Laravel apps with WALLPHP's own Rust cryptographic core (`WPHP02`/`WPHP01`) and native PHP Zend extension (`wallphp_loader.so` / `php_wallphp.dll`) featuring binary `WPHPBC02` AST-bytecode, AES-256-GCM, Ed25519 verify-before-decrypt, HKDF-SHA256 path binding, zero-downtime key rotation, OS core-dump disable, license expiry, domain locks, anti-debugger guards, and zero userland `eval()` — plus WALLPHP Portable Envelope fallback for restricted shared hosts. Zero PHPcube or ionCube licenses required.
2. **Code Studio (4-Language Proprietary Generator):** generate clean, idiomatic, runnable projects in **Laravel 13**, **Pure Modern PHP 8.3–8.5**, **Go 1.24–1.26**, and **Rust 2021** (zero external crates) with real language-native verification gates (`php -l`, `LSG-001`–`LSG-012`, `gofmt`/`go vet`/`go test -race`/`go build`, `cargo fmt`/`cargo clippy -D warnings`/`cargo test`/`cargo build`, `AN-001`–`AN-007`) and optional 1-click `WPHP02` bytecode protection for PHP/Laravel outputs.
3. **AI Policy & Anti-Nulling Guard:** emit standardized static AI opt-out directives (`robots.txt` with `__usage_ai-training`, `Content-Usage`, `/.well-known/ai.txt`, `ai.json`, `tdmrep.json`, `.aiignore` pack) and enforce fail-closed Ed25519 `manifest.sig` + SHA-256 + static anti-nulling & secret-leak checks (`AN-001`–`AN-007`).
4. **Runtime, Compiler & Extension Manager:** inspect Go, Rust, PHP, Composer, and Node.js compilers/runtimes plus exact PHP CLI vs. Web/FPM ABI prerequisites and `wallphp_loader` multi-version readiness.
5. **Validation Lab:** test generated and encrypted applications on real PHP HTTP servers across independent Ubuntu (PHP 8.1–8.5 matrix) and Windows environments.
6. **Owner Console & MoR Billing:** manage customers, plans, provider-agnostic Merchant-of-Record webhooks (Paddle Billing, Polar.sh, Stripe), Ed25519-signed license entitlements, activations, and audit logs.

Code generation and source protection are separate pipelines. Generated Laravel, PHP, Go, or Rust code remains clean and editable unless you explicitly opt into 1-click `AutoProtectBytecode` (`--protect-bytecode`) or run Protection Studio.

## Technology direction

| Layer | Baseline |
|---|---|
| Primary application language | Go 1.26+ (modular monolith, authoritative `VERSION` + `-ldflags` provenance) |
| First-party native PHP bytecode & loader (`ADR-0003`, `ADR-0004`) | **Rust (`native/wallphp-crypto-rs`, zero external crates, OpenSSL 3 `libcrypto`) + Narrow C PHP Zend Extension (`native/wallphp-zend-ext` → `wallphp_loader.so` / `config.w32`, `WPHP02`/`WPHPBC02` binary AST-bytecode)** |
| Desktop shell | Wails v2 (`v2.17.x`; Ubuntu 24.04 `-tags desktop,production,webkit2_41`, Windows WebView2 `-tags desktop,production` + NSIS Auto-Installer with bundled `wallphp-encoder.exe`) |
| Desktop UI | Svelte 5 + TypeScript + Vite 8 (presentational only; 10 views; 41 RPC methods; Dark Neutral & Crisp Daylight themes; production source maps disabled) |
| Local desktop database | SQLite via pure-Go `modernc.org/sqlite` (zero CGO) |
| Owner API & database | Single modular Go HTTPS service (`cmd/wallphp-api`) + MySQL 8.x |
| Billing & MoR | Provider-agnostic `PaymentProvider` — Paddle Billing (primary), Polar.sh (secondary), Stripe (enterprise); hosted checkout/portals only (PCI-DSS SAQ-A); Lemon Squeezy excluded (Nov 2026 / Mar 2027 sunset) |
| Skills & plugins | Workspace Agent Skills (`.agents/skills/`, `agentskills.io`) + Tier-1 compiled Go / Ed25519-signed declarative Skill Packs + Tier-2 planned pure-Go `wazero` Wasm (Go native `.so` rejected) |
| AI policy & anti-nulling | IETF `__usage_ai-training` & `Content-Usage`, `draft-car-ai-txt-wellknown-00`, W3C `tdmrep.json`, `.aiignore` pack + Ed25519 `manifest.sig` & static tamper/secret-leak scanner (`AN-001`–`AN-007`) |
| Shared-host fallback | WALLPHP Portable Envelope (`WALLPHP-ENV-V1` AES-256-GCM + Ed25519) for shared hosts forbidding custom PHP extensions |

Go executables are not PHP Zend extensions. WALLPHP's own `wallphp_loader` uses the native PHP Zend C ABI backed by our Rust cryptographic static library (`ADR-0003`, `ADR-0004`), matching each target PHP minor version (`ZEND_MODULE_API_NO`), OS, architecture, NTS/ZTS, debug mode, compiler runtime, and libc.

## Documentation

### Security, Version Control & Release Governance
- [Security & anti-leak policy](SECURITY.md)
- [Changelog (SemVer)](CHANGELOG.md)
- [Contributing & release tagging guide](CONTRIBUTING.md)
- [Authoritative `VERSION` file](VERSION)
- [Local anti-leak pre-commit hook](.githooks/pre-commit) & [hook installer](scripts/install-git-hooks.sh)
- [CI workflow](.github/workflows/ci.yml) | [Security & leak scan workflow](.github/workflows/security-scan.yml) | [SemVer release workflow](.github/workflows/release.yml)

### Core Architecture & Infrastructure
- [Documentation index](docs/README.md)
- [Product charter](docs/00-product/PRODUCT-CHARTER.md)
- [System architecture](docs/01-architecture/SYSTEM-ARCHITECTURE.md)
- [Engine design](docs/01-architecture/ENGINE-DESIGN.md)
- [Artifact and extension layout](docs/01-architecture/ARTIFACT-AND-EXTENSION-LAYOUT.md)
- [Payment and billing system](docs/01-architecture/PAYMENT-AND-BILLING-SYSTEM.md)
- [Skill and plugin system](docs/01-architecture/SKILL-AND-PLUGIN-SYSTEM.md)
- [Infrastructure architecture](docs/02-INFRASTRUCTURE/INFRASTRUCTURE.md)
- [Database design (SQLite + MySQL)](docs/02-INFRASTRUCTURE/DATABASE.md)

### Desktop UX & Design System
- [Desktop UI/UX specification](docs/01-DESIGN/UI-UX.md)
- [Desktop design system](docs/01-DESIGN/DESIGN-SYSTEM.md)

### Pipelines, Compatibility & Testing
- [Code generation](docs/02-code-generation/CODE-GENERATION.md)
- [Protection pipeline](docs/03-protection/PROTECTION-PIPELINE.md)
- [Live Before & After Encryption Demo (`WPHPBC02` / `WPHP02` / Phase 10 `WPHP03`)](docs/03-protection/ENCRYPTION-DEMO-BEFORE-AFTER.md)
- [Compatibility matrix](docs/04-platforms/COMPATIBILITY-MATRIX.md)
- [Test strategy](docs/06-testing/TEST-STRATEGY.md)

### Security, Privacy & AI Policy
- [Threat model](docs/05-security/THREAT-MODEL.md)
- [Anti-AI Decoding, Anti-Reverse-Engineering & Catastrophe-Prevention Regulations (`REG-01`–`REG-12`)](docs/05-security/ANTI-AI-AND-ANTI-RE-REGULATIONS.md)
- [AI protection and anti-nulling specification](docs/05-security/AI-PROTECTION-AND-ANTI-NULLING.md)
- [Privacy summary](PRIVACY.md)
- [Formal privacy policy (GDPR & 2026 CCPA/CPRA)](docs/05-security/PRIVACY-POLICY.md)
- [Repository AI ignore policy](.aiignore)
- [AI directive templates](policies/ai-directives/robots.txt) (`robots.txt`), [`ai.txt`](policies/ai-directives/well-known/ai.txt), [`ai.json`](policies/ai-directives/well-known/ai.json), [`tdmrep.json`](policies/ai-directives/well-known/tdmrep.json), and [`ide-ignore.template`](policies/ai-directives/ide-ignore.template)

### Engineering Plans, Decisions & Workspace Setup
- [Master engineering plan](docs/07-implementation/ENGINEERING-PLAN.md)
- [Engineering mind map](docs/07-implementation/ENGINEERING-MIND-MAP.md)
- [Phase 1 implementation blueprint](docs/07-implementation/PHASE-1-IMPLEMENTATION-BLUEPRINT.md)
- [Roadmap](docs/08-roadmap/ROADMAP.md)
- [Deployment profiles & production hardening](docs/10-operations/DEPLOYMENT-PROFILES.md)
- [ADR-0001: Platform boundaries](docs/11-decisions/ADR-0001-platform-boundaries.md)
- [ADR-0002: Payments, plugins, tooling, and AI policy](docs/11-decisions/ADR-0002-payments-plugins-ai-policy.md)
- [ADR-0003: First-party native PHP encryption engine & Rust core](docs/11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md)
- [ADR-0004: Automated native binary PHP bytecode (`WPHP02`/`WPHPBC02`) & 4-language Code Studio](docs/11-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md)
- [ADR-0005: Phase 10 Anti-AI bytecode hardening (`WPHP03`), key revocation & Tier-0 split execution](docs/11-decisions/ADR-0005-anti-ai-bytecode-hardening-and-catastrophe-isolation.md)
- [Antigravity instructions](AGENTS.md) and [cloud environment setup](.agents/environment.json)
- [Windows auto-installer script](scripts/install-wallphp-windows.ps1), [NSIS installer spec](packaging/windows/wallphp-installer.nsi), [Windows setup & build script](scripts/windows-setup-and-run.ps1), and [Unix setup & build script](scripts/unix-setup-and-run.sh)

## Non-negotiable engineering rules

- No universal 100% compatibility, 100% security, 100% AI-undetectability, or unbreakable-protection claims.
- Static AI directives govern compliant AI systems and IDEs; technical integrity and native Zend encryption raise attack cost significantly but cannot stop a privileged `root` host administrator inspecting local CPU execution.
- Never redistribute PHPcube/ionCube binaries unless the vendor license permits it, and never bypass or decode third-party encoders.
- Never upload source code remotely by default or transmit workspace contents to AI models silently.
- Never collect or store raw payment card data (hosted MoR checkout/portals only; PCI-DSS SAQ-A).
- Never overwrite source during a protection build.
- Never label generated code production-ready until it passes required gates.
- Never store signing private keys in desktop clients, MySQL tables, or public repositories.
