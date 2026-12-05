# WALLPHP — Secure Code Generation & Protection Platform

**Working name:** WALLPHP  
**Repository:** fastunlocker2016/whalephp (slug retained pending approval)  
**Tagline:** Generate. Protect. Validate. Deploy.

WALLPHP is a local-first, multi-language application generation, PHP protection orchestration, AI-policy/anti-nulling verification, Merchant-of-Record licensing, and deployment-validation platform built with **Go 1.24+**, **Wails v2**, **Svelte 5**, pure-Go **SQLite**, and a **MySQL 8.x** Owner API.

> **Delivery & Honesty Notice:** Phases 1–4 are implemented (`cmd/wallphp`, `cmd/wallphp-cli`, `cmd/wallphp-api`, `frontend/`, and modular Go services under `internal/`) with independent Ubuntu and Windows CI checks. WALLPHP **does not** promise 100% compatibility, 100% security, 100% AI undetectability, or guaranteed production readiness. Official third-party encoders (PHPcube / ionCube) are integrated only through licensed vendor CLIs and are never bundled or bypassed.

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
npm test                                                                            # 33 Vitest UI & a11y tests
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

### 1. Desktop GUI (`wallphp.exe` / `wallphp`) & Automatic Runtime Bootstrapper
- **Launch:** Double-click `WALLPHP Desktop` on your Desktop / Start Menu (or run `bin\wallphp.exe` / `./bin/wallphp`).
- **Automatic Environment & Compiler Download (Optional & Verified):**
  - On startup, `wallphp.exe` locally probes your system for **PHP CLI (8.3/8.4 + extensions)**, **Composer 2**, **Go Compiler**, **Node.js 22+ LTS**, and **Git** (zero network calls until opted in).
  - Open **Runtime & Engines (`Alt+3`) → Environment & Compiler Auto-Bootstrapper** to preview and 1-click download any missing open-source runtimes/compilers into isolated **`%USERPROFILE%\.wallphp\toolchains\`** (or `~/.wallphp/toolchains/`) — verified with **mandatory SHA-256 checksums** over a strict HTTPS allowlist (`downloads.php.net`, `windows.php.net`, `getcomposer.org`, `go.dev`, `dl.google.com`, `nodejs.org`) and safe archive extraction, with portable `php.ini` auto-configured for Windows PHP!
  - To auto-download missing portable components immediately whenever `wallphp.exe` starts, either toggle **Auto-Download Missing Portable Runtimes on Startup** in **Privacy & Settings (`Alt+0`)** or launch with **`.\bin\wallphp.exe --auto-bootstrap`**. *(Always blocked fail-closed when Strict Offline Mode is enabled; commercial PHPcube/ionCube encoders are never auto-downloaded or bypassed.)*
- **Navigation:** 10 views accessible by sidebar or keyboard shortcuts **`Alt+1`** through **`Alt+9`** and **`Alt+0`**:
  1. `Alt+1` Overview
  2. `Alt+2` Projects (read-only registration & bounded scan)
  3. `Alt+3` Runtime & Engines (Environment Auto-Bootstrapper, exact CLI vs Web/FPM ABI fingerprint & vendor preflight)
  4. `Alt+4` Code Studio (Laravel 13 scaffolding, `LSG-001`–`LSG-012` Security Guard, Live Protected Laravel Lab)
  5. `Alt+5` Protection Studio (isolated PHP encryption builds, zero-plaintext verification & anti-tamper lab)
  6. `Alt+6` AI Policy & Integrity (`robots.txt`, `ai.txt`, `ai.json`, `tdmrep.json`, `.aiignore`, anti-nulling scanner)
  7. `Alt+7` Plugins & Skills (Ed25519-verified skill packs & capability guardrails)
  8. `Alt+8` Jobs & Reports (SHA-256 verified JSON/Markdown audit reports)
  9. `Alt+9` Licensing & Billing (offline Ed25519 license verification & MoR readiness)
  10. `Alt+0` Privacy & Settings (local-first defaults, Startup Auto-Bootstrap toggle, Dark Neutral / Crisp Daylight themes)
- **Local Data Storage:** Pure-Go SQLite database, managed portable toolchains, and generated reports are stored locally in:
  - Windows: `%USERPROFILE%\.wallphp\wallphp.db`, `%USERPROFILE%\.wallphp\toolchains\`, and `%USERPROFILE%\.wallphp\reports\`
  - Linux/macOS: `~/.wallphp/wallphp.db`, `~/.wallphp/toolchains/`, and `~/.wallphp/reports/`

### 2. Terminal CLI (`wallphp-cli.exe` / `wallphp-cli`)

```powershell
# List all CLI commands
.\bin\wallphp-cli.exe --help

# Inspect local runtimes/compilers & auto-download missing SHA-256 verified portable components
.\bin\wallphp-cli.exe bootstrap --status
.\bin\wallphp-cli.exe bootstrap --dry-run
.\bin\wallphp-cli.exe bootstrap --auto --accept-official-downloads
.\bin\wallphp-cli.exe bootstrap --verify

# Run complete live PHP encryption + HTTP 200 + zero-plaintext + 4-vector tamper verification
.\bin\wallphp-cli.exe demo-live-php

# Encrypt your own PHP project into an isolated output folder (source is NEVER modified)
.\bin\wallphp-cli.exe protect --src "C:\path\to\my-php-app" --out "C:\path\to\protected-out" --engine sealed-envelope --live-test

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

## Product pillars

1. **Code Studio:** generate editable Laravel 13/PHP (and planned Go/Rust) application projects with modular profiles, Laravel Security Guard (`LSG-001`–`LSG-012`), and language-native quality gates.
2. **Protection Studio:** orchestrate isolated PHP protection workspaces (sealed-envelope AES-256-GCM + Ed25519 manifest integrity verification and licensed PHPcube / ionCube Encoder 15 CLI adapters) with hardened archive handling.
3. **AI Policy & Anti-Nulling Guard:** emit standardized static AI opt-out directives (`robots.txt` with `__usage_ai-training`, `Content-Usage`, `/.well-known/ai.txt`, `ai.json`, `tdmrep.json`, `.aiignore` pack) and enforce fail-closed Ed25519 `manifest.sig` + SHA-256 + static anti-nulling checks (`AN-001`–`AN-006`).
4. **Runtime & Extension Manager:** inspect exact PHP ABI and CLI vs. Web/FPM prerequisites; block mismatched combinations cleanly and stage only vendor-authorized runtime files.
5. **Validation Lab:** test generated and protected applications on independent Ubuntu and Windows environments and cPanel/Hostinger preflight profiles.
6. **Owner Console & MoR Billing:** manage customers, plans, provider-agnostic Merchant-of-Record webhooks (Paddle Billing, Polar.sh, Stripe), Ed25519-signed license entitlements, activations, and audit logs.

Code generation and source protection are separate pipelines. Generated Laravel, Go or Rust code is not automatically encrypted. Third-party native PHP bytecode encoding requires a compatible licensed vendor runtime engine.

## Technology direction

| Layer | Baseline |
|---|---|
| Primary application language | Go 1.24+ (modular monolith) |
| Desktop shell | Wails v2 (`v2.12.x`; Ubuntu 24.04 `-tags webkit2_41`, Windows WebView2) |
| Desktop UI | Svelte 5 + TypeScript + Vite 8 (presentational only; 10 views; Dark Neutral & Crisp Daylight themes) |
| Local desktop database | SQLite via pure-Go `modernc.org/sqlite` (zero CGO) |
| Owner API & database | Single modular Go HTTPS service (`cmd/wallphp-api`) + MySQL 8.x |
| Billing & MoR | Provider-agnostic `PaymentProvider` — Paddle Billing (primary), Polar.sh (secondary), Stripe (enterprise); hosted checkout/portals only (PCI-DSS SAQ-A); Lemon Squeezy excluded (Nov 2026 / Mar 2027 sunset) |
| Skills & plugins | Workspace Agent Skills (`.agents/skills/`, `agentskills.io`) + Tier-1 compiled Go / Ed25519-signed declarative Skill Packs + Tier-2 planned pure-Go `wazero` Wasm (Go native `.so` rejected) |
| AI policy & anti-nulling | IETF `__usage_ai-training` & `Content-Usage`, `draft-car-ai-txt-wellknown-00`, W3C `tdmrep.json`, `.aiignore` pack + Ed25519 `manifest.sig` & static tamper scanner |
| PHP protection | Isolated sealed-envelope verification + official licensed PHPcube / ionCube Encoder 15 adapters |
| Native PHP ABI work | C/C++ or Rust with narrow C ABI, only if justified by ADR |

Go executables are not PHP Zend extensions. A real PHP extension must match the exact PHP ABI, OS, architecture, thread-safety mode, debug mode, compiler/runtime and libc combination.

## Documentation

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
- [Compatibility matrix](docs/04-platforms/COMPATIBILITY-MATRIX.md)
- [Test strategy](docs/06-testing/TEST-STRATEGY.md)

### Security, Privacy & AI Policy
- [Threat model](docs/05-security/THREAT-MODEL.md)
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
- [ADR-0001: Platform boundaries](docs/11-decisions/ADR-0001-platform-boundaries.md)
- [ADR-0002: Payments, plugins, tooling, and AI policy](docs/11-decisions/ADR-0002-payments-plugins-ai-policy.md)
- [Antigravity instructions](AGENTS.md) and [cloud environment setup](.agents/environment.json)
- [Windows auto-installer script](scripts/install-wallphp-windows.ps1), [NSIS installer spec](packaging/windows/wallphp-installer.nsi), [Windows setup & build script](scripts/windows-setup-and-run.ps1), and [Unix setup & build script](scripts/unix-setup-and-run.sh)

## Non-negotiable engineering rules

- No universal 100% compatibility, 100% security, 100% AI-undetectability, or unbreakable-protection claims.
- Static AI directives govern compliant AI systems and IDEs; technical integrity and vendor encoding raise attack cost but cannot stop a privileged host administrator inspecting runtime execution.
- Never redistribute PHPcube/ionCube binaries unless the vendor license permits it, and never bypass or decode third-party encoders.
- Never upload source code remotely by default or transmit workspace contents to AI models silently.
- Never collect or store raw payment card data (hosted MoR checkout/portals only; PCI-DSS SAQ-A).
- Never overwrite source during a protection build.
- Never label generated code production-ready until it passes required gates.
- Never store signing private keys in desktop clients, MySQL tables, or public repositories.
