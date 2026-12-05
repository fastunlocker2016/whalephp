# WALLPHP — Design Architecture Overview (`v0.8.0`)

> **Canonical detailed specs:** [`docs/01-architecture/SYSTEM-ARCHITECTURE.md`](../01-architecture/SYSTEM-ARCHITECTURE.md) | [`docs/01-architecture/ENGINE-DESIGN.md`](../01-architecture/ENGINE-DESIGN.md) | [`docs/11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md`](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md)

## Architectural Principles

- **Modular Monolith in Go:** Go 1.26+ owns desktop application orchestration, safe filesystem/archive handling, Laravel 13 Code Studio, protection pipeline, anti-nulling/secret-leak auditing, and the single deployable Owner API service.
- **First-Party Native PHP Engine (`ADR-0003`):** Rust (`native/wallphp-crypto-rs`, zero external crates, OpenSSL 3 `libcrypto`) provides memory-safe `WPHP01` encryption, PHP comment/docblock stripping, and FFI verification; a narrow C PHP Zend extension (`native/wallphp-zend-ext`) hooks `zend_compile_file()` directly into Zend opcodes in RAM with zero userland `eval()`.
- **Local-First, Presentational UI:** Svelte 5 + TypeScript renders state and collects operator intent; all security, cryptographic, filesystem, and licensing decisions execute inside Go services.

## System Context

```mermaid
flowchart TB
  USER["WALLPHP Operator"] --> DESKTOP["WALLPHP Desktop (Wails v2 + Svelte 5) & CLI"]
  DESKTOP --> LOCAL[("Local SQLite (pure-Go) & 0600 Vault")]
  DESKTOP --> RUST["First-Party Rust Encoder (wallphp-encoder · WPHP01)"]
  DESKTOP <-->|Optional HTTPS / JSON| OWNER["WALLPHP Owner API (Go)"]
  OWNER --> CENTRAL[("MySQL 8.x")]
  RUST --> PROD["Production PHP 8.1–8.5 Server (wallphp_loader.so)"]
  PROD --> KEYRING["0600 Multi-Key Keyring (wallphp.key_file)"]
```

## Desktop & Protection Component Model

```mermaid
flowchart LR
  subgraph UI["Wails v2 + Svelte 5 UI (10 Views)"]
    OV["Overview & Code Studio"]
    PS["Protection Studio (Multi-File Auto-Encrypt)"]
    RT["Runtime, AI Policy & Settings"]
  end
  subgraph CORE["Go Application Core (internal/)"]
    APP["app (DesktopApp & AutoEncrypt)"]
    SCAN["scanner & archive (Fuzzed Safe I/O)"]
    CODEGEN["codegen (Laravel 13 & LSG-001..012)"]
    PROT["protection & nativeengine"]
    AI["aipolicy (AI Opt-Out & AN-001..AN-007)"]
    BOOT["bootstrap (SHA-256 Toolchains)"]
    VER["version (SemVer ldflags)"]
  end
  SQLITE[("modernc.org/sqlite")]
  ENC["Rust wallphp-encoder (WPHP01)"]
  ZEND["C Zend wallphp_loader.so"]

  OV --> APP
  PS --> APP
  RT --> APP
  APP --> SCAN
  APP --> CODEGEN
  APP --> PROT
  APP --> AI
  APP --> BOOT
  APP --> VER
  APP --> SQLITE
  PROT --> ENC
  PROT --> ZEND
```

## Build, Strip, Seal & Runtime Load Sequence

```mermaid
sequenceDiagram
  actor User
  participant UI as Svelte 5 UI
  participant Core as Go Core
  participant Rust as wallphp-encoder (Rust)
  participant PHP as PHP Server + wallphp_loader.so

  User->>UI: Drop PHP files / folder / ZIP & click Auto-Encrypt
  UI->>Core: AutoEncryptImportedFiles()
  Core->>Core: Copy immutable inputs -> ~/.wallphp/imports/
  Core->>Rust: wallphp-encoder encrypt --strip-comments (keys via env only)
  Rust-->>Core: Signed WPHP01 (Ed25519 + AES-256-GCM + HKDF-SHA256)
  Core->>Core: Sign manifest.sig + run AN-001..AN-007 leak scan + build ZIP
  Core->>PHP: Live smoke test with wallphp_loader.so (or Portable Envelope)
  PHP->>PHP: prctl(PR_SET_DUMPABLE=0) + peek key_id + verify Ed25519 + decrypt in RAM + zeroize
  PHP-->>Core: Live HTTP 200 / CLI parity verified
  Core-->>UI: Verified ZIP path + 0600 key vault path + run command
```

## Actual Repository Layout

```text
VERSION                     # Authoritative SemVer (0.8.0)
cmd/
  wallphp/                  # Wails v2 Desktop GUI (-tags desktop,production)
  wallphp-cli/              # Headless CLI, Auto-Encrypt, Live Lab & Loopback Preview
  wallphp-api/              # Go HTTPS Owner API (MySQL + MoR Webhooks + Ed25519 Licensing)
internal/
  aipolicy/                 # Static AI opt-out pack, Ed25519 manifests & AN-001..AN-007
  app/                      # DesktopApp facade, RPC bridge & automated batch encryption
  archive/                  # Fuzzed safe ZIP validator/extractor
  billing/                  # Paddle Billing, Polar.sh, Stripe MoR webhook adapters
  bootstrap/                # SHA-256 verified toolchain auto-bootstrapper
  codegen/                  # Laravel 13 modular generator & LSG-001..LSG-012 auditor
  licensing/                # Offline-verifiable Ed25519 license entitlements
  nativeengine/             # First-party Rust encoder & PHP Zend loader integration
  ownerapi/                 # Rate-limited HTTPS Owner API server
  protection/               # Isolated build pipeline & Portable Envelope fallback
  runtimephp/               # Exact PHP ABI fingerprint inspector (CLI vs Web/FPM)
  scanner/                  # Bounded read-only safe filesystem scanner
  storage/sqlite/           # Pure-Go modernc.org/sqlite repository
  version/                  # SemVer & build provenance (-ldflags)
native/
  wallphp-crypto-rs/        # Zero-crate Rust WPHP01 crypto core, comment stripper & CLI
  wallphp-zend-ext/         # Narrow C PHP Zend extension (wallphp_loader.so / config.w32)
frontend/                   # Svelte 5 + TypeScript + Vite 8 SPA (sourcemap: false)
packaging/windows/          # NSIS 3 per-user Windows Auto-Installer
.githooks/                  # Local pre-commit anti-leak hook
.github/workflows/          # ci.yml, security-scan.yml, release.yml
```