# WALLPHP — Engineering Mind Map (`v0.9.0`)

**Purpose:** Visual and hierarchical map linking every WALLPHP engineering domain — Product Pillars, Go/Wails/Svelte Core, First-Party Rust + C Zend `WPHP02` Bytecode Engine, 4-Language Code Studio, AI Policy & Anti-Nulling, Privacy & Compliance, MoR Billing & Licensing, Skill & Plugin System, UX/UI Design System, and Multi-Version PHP CI — into one consistent architectural reference.

---

## 1. Visual Engineering Mind Map (All 8 Domains)

```mermaid
flowchart LR
  ROOT["WALLPHP v0.9.0 — Generate · Protect (WPHP02 Bytecode) · Validate · Deploy"]

  ROOT --> D1["1. Product Pillars"]
  ROOT --> D2["2. Go / Wails / Svelte / Rust / C Core"]
  ROOT --> D3["3. AI Policy, Anti-Nulling & Anti-RE"]
  ROOT --> D4["4. Privacy & Compliance"]
  ROOT --> D5["5. MoR Billing & Licensing"]
  ROOT --> D6["6. Skill & Plugin System"]
  ROOT --> D7["7. UX / UI & Design System"]
  ROOT --> D8["8. Infrastructure, PHP 8.1-8.5 ABI & CI"]

  D1 --> D1A["4-Language Code Studio (Laravel 13 · Pure PHP · Go · Rust · LSG-001..012)"]
  D1 --> D1B["Automated Protection Studio (WPHP02 Binary Bytecode · WPHP01 · WALLPHP-ENV-V1)"]
  D1 --> D1C["1-Click Multi-File Auto-Encrypt & 0600 Key Vault (~/.wallphp/)"]
  D1 --> D1D["Validation Lab (Live CLI/HTTP/OPcache · PHP 8.1-8.5 · 6-Vector Fail-Closed)"]
  D1 --> D1E["Owner Console (Customers, Licenses, Key Rotation, Audits)"]

  D2 --> D2A["Go 1.26 Modular Monolith (cmd/wallphp · cmd/wallphp-cli 41-RPC · internal/*)"]
  D2 --> D2B["First-Party Rust Crypto Core (native/wallphp-crypto-rs · OpenSSL 3 · 0 Crates)"]
  D2 --> D2C["Narrow C Zend Loader (native/wallphp-zend-ext · WPHPBC02 AST-Bytecode · Zero eval)"]
  D2 --> D2D["Wails v2 Desktop Shell (Ubuntu webkit2_41 · Windows WebView2 + NSIS Installer)"]
  D2 --> D2E["Svelte 5 + TypeScript + Vite 8 (10 Views · Presentational UI · sourcemap:false)"]
  D2 --> D2F["Pure-Go SQLite (modernc.org/sqlite) + Safe Scanner & Hardened ZIP"]

  D3 --> D3A["Static AI Opt-Out Directives (IETF __usage_ai-training · Content-Usage)"]
  D3 --> D3B["Well-Known & IDE Policies (ai.txt · ai.json · tdmrep.json · .aiignore)"]
  D3 --> D3C["Ed25519 Signed Manifests (manifest.sig · Per-File SHA-256)"]
  D3 --> D3D["Static Tamper & Secret-Leak Scan (AN-001..AN-007 · LSG-001..LSG-012)"]
  D3 --> D3F["Runtime Hardening (PR_SET_DUMPABLE=0 · RLIMIT_CORE=0 · 10 Debugger Blocks · Key Rotation)"]
  D3 --> D3E["Honest Security Boundary (Zero Source on Disk/RAM · Not Root-Admin-Proof)"]

  D4 --> D4A["Local-First Default (Zero Auto Upload · Zero AI Egress)"]
  D4 --> D4B["GDPR Art. 6 / 13 / 15-22 (Lawful Basis · Rights · Retention)"]
  D4 --> D4C["2026 CCPA / CPRA (Zero Sale/Sharing · Zero ADMT)"]
  D4 --> D4D["PCI-DSS SAQ-A Separation (Hosted MoR Checkout Only)"]

  D5 --> D5A["PaymentProvider Interface (Lemon Squeezy Excluded - Mar 2027 Sunset)"]
  D5 --> D5B["Paddle Billing Primary MoR (Go SDK · HMAC + 5s Replay Guard)"]
  D5 --> D5C["Polar.sh Secondary MoR (Standard Webhooks · License Keys)"]
  D5 --> D5D["Stripe Enterprise Adapter (Billing / Managed Payments)"]
  D5 --> D5E["Go Owner API + MySQL 8.x (Idempotent Webhooks · Ed25519 Authority)"]

  D6 --> D6A["Workspace Agent Skills (.agents/skills/ · agentskills.io)"]
  D6 --> D6B["Tier-1 Runtime Skill Packs (Ed25519 Signed · Deny-by-Default Scopes)"]
  D6 --> D6C["Tier-2 Wasm Sandbox - Planned (Pure-Go wazero · Zero CGO)"]
  D6 --> D6D["Rejected: Go Native .so Plugins (No Windows · Unsandboxed)"]

  D7 --> D7A["10 Desktop Views (Overview through Privacy & Settings · Alt+1..Alt+0)"]
  D7 --> D7B["Dual Neutral Themes (Slate/Charcoal Dark · Crisp Daylight)"]
  D7 --> D7C["Ocean-Teal Accent & Type (#0D9488/#14B8A6 · Inter · JetBrains Mono)"]
  D7 --> D7D["WCAG 2.1 AA & Keyboard-Only (Focus Rings · Reduced Motion · Zero Clichés)"]

  D8 --> D8A["Independent OS CI Runners (Ubuntu 24.04 != Windows Evidence)"]
  D8 --> D8B["PHP 8.1-8.5 ABI Matrix (20210902 .. 20250925 · NTS · OPcache)"]
  D8 --> D8C["Hosting Preflight (cPanel/WHM · Hostinger · Shared-Host Envelope Fallback)"]
  D8 --> D8D["Governance & Gates (VERSION · pre-commit · security-scan.yml · 7 Go Fuzzers)"]
```

---

## 2. Domain Interconnection & Trust Boundary Map

```mermaid
flowchart TD
  subgraph DESKTOP["Local Desktop Host (Untrusted Source to Isolated Output)"]
    UI["Svelte 5 UI (10 Views · Presentational Only)"]
    CLI["CLI & Loopback 41-Method RPC (cmd/wallphp-cli)"]
    CORE["Go 1.26 Application Core (internal/app)"]
    SQLITE[("Local SQLite (modernc.org/sqlite)")]
    SCAN["Safe Scanner & Hardened ZIP (internal/scanner · internal/archive)"]
    CODEGEN["4-Language Code Studio (Laravel 13 · PHP · Go · Rust · LSG-001..012)"]
    PROT["Protection Pipeline & Auto-Encrypt (internal/protection · internal/nativeengine)"]
    RUST["Rust WPHP02/WPHP01 Core & wallphp-encoder (native/wallphp-crypto-rs)"]
    ZEND["C PHP Zend Extension wallphp_loader.so (native/wallphp-zend-ext · WPHPBC02)"]
    AIPOL["AI Policy & Anti-Nulling / Secret-Leak Guard (AN-001..AN-007)"]
    SKILLS["Tier-1 Signed Skill Host / Planned wazero"]
    PHP["PHP Runtime Inspector (CLI vs Web/FPM)"]
    LIC["Offline/Online Ed25519 License Client"]

    UI --> CORE
    CLI --> CORE
    CORE --> SQLITE
    CORE --> SCAN
    CORE --> CODEGEN
    CORE --> PROT
    PROT --> RUST
    PROT --> ZEND
    PROT --> SCAN
    CORE --> AIPOL
    CORE --> SKILLS
    CORE --> PHP
    CORE --> LIC
  end

  subgraph CLOUD["Optional Network Boundary (HTTPS · Explicit Consent)"]
    API["Go Owner API (cmd/wallphp-api)"]
    MYSQL[("MySQL 8.x (Orders/Licenses/Audits)")]
    KMS["HSM / Offline Ed25519 Signing Keys"]
    MOR["MoR Checkout & Webhooks (Paddle / Polar / Stripe)"]

    LIC <-->|"HTTPS JSON (Minimized Telemetry)"| API
    MOR -->|"Signed Webhooks into payment_events"| API
    API --> MYSQL
    API --> KMS
  end

  BROWSER["System Browser (PCI-DSS SAQ-A)"] -->|"Hosted Checkout / Portal"| MOR
```

---

## 3. Automated `WPHP02` Bytecode & 4-Language Generation Lifecycle

```mermaid
flowchart LR
  IN["Imported PHP Files/ZIP OR Generated PHP/Laravel Project"] --> SCAN["Bounded Scan & AN-001..AN-007 Preflight"]
  SCAN --> COMP["Zend Bytecode Compile (wallphp_loader_compile_bytecode -> WPHPBC02)"]
  COMP --> ENC["Rust wallphp-encoder --bytecode (HKDF-SHA256 + AES-256-GCM + Ed25519)"]
  ENC --> POL["Attach Static AI Opt-Out Pack & Sign manifest.sig"]
  POL --> VER["Live PHP CLI/HTTP/OPcache + 6/6 Fail-Closed Security Checks"]
  VER --> PKG["Verified Protected ZIP + 0600 Key Vault Outside Webroot"]
```

---

## 4. Domain Summary Reference

- **1. Code Studio (`internal/codegen`, `ADR-0004`):** Unified 4-language generator (`Laravel 13`, `Pure Modern PHP 8.3–8.5`, `Go 1.24–1.26`, `Rust 2021` zero-crate air-gapped default), Laravel Security Guard (`LSG-001`–`LSG-012` + `AN-001`–`AN-007`), real native compiler/test verification (`php -l`/tests, `gofmt`/`go vet`/`go test -race`, `cargo fmt`/`clippy -D warnings`/`cargo test`), and 1-click **`WPHP02` bytecode handoff** for PHP & Laravel projects.
- **2. First-Party Native Bytecode Protection (`native/wallphp-crypto-rs`, `native/wallphp-zend-ext`, `ADR-0003`, `ADR-0004`):** Automated precompiled binary **`WPHPBC02`** Zend AST-bytecode sealed in authenticated **`WPHP02`** frames (`FLAG_BYTECODE_PAYLOAD = 1 << 4`), plus `WPHP01` comment-stripped mode and `WALLPHP-ENV-V1` shared-host fallback. Zero PHPcube or ionCube licenses required.
- **3. Runtime Hardening & Anti-Leak (`v0.8.0`–`v0.9.0`):** `PR_SET_DUMPABLE=0` + `RLIMIT_CORE=0`, zero-downtime `wallphp.key_file` rotation (`wallphp_native_peek_key_id`), `wallphp.hide_error_paths=1`, 10 blocked introspection extensions + `phpdbg` + `TracerPid`, `OPENSSL_cleanse` RAM wiping, `AN-001`–`AN-007`, `.githooks/pre-commit`, and `security-scan.yml`.
- **4. Verification & Fuzzing:** 7 Go fuzz targets (`FuzzValidateRelativePath`, `FuzzSafeArchiveExtract`, `FuzzVerifyWebhookSignatures`, `FuzzScanForNullingIndicators`, `FuzzAuditLaravelSecurity`, envelope/protection fuzzers), Rust `clippy -D warnings`, multi-version Linux PHP `8.1`–`8.5` live server CI matrix, native Windows x64 Desktop + NSIS Installer + Rust encoder CI, and Svelte 5 Vitest + headless browser WCAG 2.1 AA QA.
