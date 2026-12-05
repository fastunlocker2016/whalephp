# WALLPHP — Engineering Mind Map

**Purpose:** Visual and hierarchical map linking every WALLPHP engineering domain—Product Pillars, Go/Wails/Svelte Core, AI Policy & Anti-Nulling, Privacy & Compliance, MoR Billing & Licensing, Skill & Plugin System, UX/UI Design System, and Infrastructure/PHP Compatibility/CI—into a single architectural reference.

---

## 1. Visual Engineering Mind Map (All 8 Domains)

```mermaid
flowchart LR
  ROOT["WALLPHP Platform — Generate · Protect · Validate · Deploy"]

  ROOT --> D1["1. Product Pillars"]
  ROOT --> D2["2. Go / Wails / Svelte Core"]
  ROOT --> D3["3. AI Policy & Anti-Nulling"]
  ROOT --> D4["4. Privacy & Compliance"]
  ROOT --> D5["5. MoR Billing & Licensing"]
  ROOT --> D6["6. Skill & Plugin System"]
  ROOT --> D7["7. UX / UI & Design System"]
  ROOT --> D8["8. Infrastructure, PHP ABI & CI"]

  D1 --> D1A["Phase 4 Code Studio (Laravel 13 ^13.0 · LSG-001..LSG-012 · Go · Rust)"]
  D1 --> D1B["Phase 3 Protection Studio (WALLPHP-ENV-V1 · Hardened ZIP · PHPcube/ionCube CLI)"]
  D1 --> D1C["Runtime & Extension Manager (CLI vs Web/FPM · ABI Axes)"]
  D1 --> D1D["Validation Lab (Live Protected Laravel · PHP 8.3-8.5 · Ubuntu/Win)"]
  D1 --> D1E["Owner Console (Customers, Licenses, Audits)"]

  D2 --> D2A["Go 1.24 Modular Monolith (cmd/wallphp · cmd/wallphp-cli 26-RPC · internal/*)"]
  D2 --> D2B["Wails v2 Desktop Shell (Ubuntu webkit2_41 · Win WebView2)"]
  D2 --> D2C["Svelte 5 + TypeScript + Vite (10 Views · Presentational UI Only)"]
  D2 --> D2D["Pure-Go SQLite (modernc.org/sqlite · Zero CGO)"]
  D2 --> D2E["Safe Scanner & Hardened ZIP (internal/scanner · internal/archive)"]
  D2 --> D2F["Codegen & Protection Core (internal/codegen · internal/protection · Job FSM)"]

  D3 --> D3A["Static AI Opt-Out Directives (IETF __usage_ai-training · Content-Usage)"]
  D3 --> D3B["Well-Known & IDE Policies (ai.txt · ai.json · tdmrep.json · .aiignore)"]
  D3 --> D3C["Anti-Nulling Integrity (Ed25519 manifest.sig · SHA-256)"]
  D3 --> D3D["Static Tamper & RE-Surface Scan (AN-001..AN-006 · LSG-009/LSG-012)"]
  D3 --> D3F["7-Layer Anti-RE Hardening (-trimpath -s -w · Server Keys · Debugger Preflight)"]
  D3 --> D3E["Honest Security Boundary (Raises Cost · Not Admin-Proof)"]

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
  D8 --> D8B["PHP ABI Matrix (ZEND_MODULE_API_NO · NTS/ZTS · libc)"]
  D8 --> D8C["Hosting Preflight (cPanel/WHM · Hostinger · Fail Blocked)"]
  D8 --> D8D["Cloud Dev Setup & Gates (.agents/environment.json · SBOM · 5 Go Security Fuzzers)"]
```

---

## 2. Domain Interconnection & Trust Boundary Map

```mermaid
flowchart TD
  subgraph DESKTOP["Local Desktop Host (Untrusted Source to Isolated Output)"]
    UI["Svelte 5 UI (10 Views · Presentational Only)"]
    CLI["CLI & Loopback 26-Method RPC (cmd/wallphp-cli)"]
    CORE["Go 1.24 Application Core (internal/app)"]
    SQLITE[("Local SQLite (modernc.org/sqlite)")]
    SCAN["Safe Scanner & Hardened ZIP (internal/archive)"]
    CODEGEN["Laravel 13 Codegen & Security Guard (LSG-001..LSG-012)"]
    PROT["Protection Pipeline (DefaultLaravelPolicy · WALLPHP-ENV-V1)"]
    AIPOL["AI Policy & Anti-Nulling Verifier (AN-001..AN-006)"]
    SKILLS["Tier-1 Signed Skill Host / Future wazero"]
    PHP["PHP Runtime Inspector (CLI vs Web/FPM)"]
    VEND["Licensed Vendor Adapters (PHPcube / ionCube)"]
    LIC["Offline/Online Ed25519 License Client"]

    UI --> CORE
    CLI --> CORE
    CORE --> SQLITE
    CORE --> SCAN
    CORE --> CODEGEN
    CORE --> PROT
    CORE --> AIPOL
    CORE --> SKILLS
    CORE --> PHP
    PROT --> VEND
    PROT --> SCAN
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

## 3. End-to-End Protection, Anti-Nulling & Billing Lifecycle

```mermaid
flowchart LR
  SRC["Read-Only Project Source"] --> ING["Safe Scan & Bounded Archive Check"]
  ING --> PLAN["Dry-Run Plan & Laravel Exclusions"]
  PLAN --> PRE["PHP ABI & Vendor License Preflight"]
  PRE --> ISO["Fresh Isolated Workspace"]
  ISO --> ENC["WALLPHP-ENV-V1 or Official PHPcube / ionCube Adapter"]
  ENC --> POL["Attach Static AI Opt-Out Pack"]
  POL --> SIGN["Ed25519 Manifest Sign (manifest.sig)"]
  SIGN --> AN["Anti-Nulling & SHA-256 Fail-Closed Verify"]
  AN --> TEST["Exact Target Runtime Validation"]
  TEST --> PKG["Deployment Bundle & Evidence Report"]
```

### 3.1 End-to-End Laravel 13 Generate -> Security Guard -> Protect -> Live Verify Sequence

```mermaid
sequenceDiagram
  autonumber
  actor DEV as Developer
  participant CS as Code Studio UI
  participant GEN as Laravel 13 Generator
  participant GUARD as Security Guard (LSG-001..LSG-012)
  participant PROT as Protection Pipeline
  participant BOX as Isolated Sandbox
  participant PHP as Live PHP 8.3/8.4/8.5

  DEV->>CS: Configure Laravel 13 spec (^13.0, PHP ^8.3, mode, layer profile)
  CS->>GEN: PlanLaravelGeneration and GenerateLaravelApp
  GEN->>GEN: Preflight 13 Laravel extensions and scaffold (official_composer or blueprint)
  GEN->>BOX: Write fresh isolated Laravel 13 workspace (zero real .env secrets)
  GEN-->>CS: Return Scaffolded plan and file manifest (never 100% production-ready)

  CS->>GUARD: AuditLaravelSecurity (read-only, symlink-safe)
  GUARD->>BOX: Evaluate LSG-001..LSG-012 and AN-001..AN-006
  GUARD-->>CS: Report triaged findings and Security-reviewed gate verdict

  CS->>PROT: ExecuteProtection with DefaultLaravelPolicy() + WALLPHP-ENV-V1
  PROT->>BOX: Copy readable boot/config/routes/views and exclude vendor, tests, .map
  PROT->>BOX: Seal app/** with AES-256-GCM + Ed25519, emit public-key-only bootstrap and manifest.sig
  PROT->>BOX: Verify zero proprietary plaintext in stubs and reopen-verify output ZIP

  PROT->>PHP: Run native syntax/test gates (php -l, artisan test or smoke harness)
  PHP-->>PROT: Return CLI pass evidence with WALLPHP_ENVELOPE_KEY
  PROT->>PHP: Start loopback PHP server and probe protected routes
  PHP-->>PROT: Return HTTP 200 verified response from decrypted business logic

  PROT->>PHP: Execute 4 fail-closed tamper checks (ciphertext flip, wrong key, missing key, AAD swap)
  PHP-->>PROT: Reject all 4/4 tamper vectors fail-closed (non-zero exit / RuntimeException)
  PROT-->>CS: Emit SHA-256 verified evidence report (Deployment-validated for tested fingerprint)
  CS-->>DEV: Present honest quality and protection boundary report
```

---

## 4. Complete Hierarchical Engineering Mind Map

### 1. Product Pillars (`docs/00-product/PRODUCT-CHARTER.md`)
- **Code Studio (Phase 4)**
  - Dual-mode Laravel 13 (`^13.0`, PHP 8.3–8.5) scaffolding: allowlisted official Composer (`official_composer`) and deterministic zero-network offline blueprint (`blueprint`), with 13-extension PHP preflight (`ctype`, `curl`, `dom`, `fileinfo`, `filter`, `hash`, `mbstring`, `openssl`, `pcre`, `pdo`, `session`, `tokenizer`, `xml` plus `pdo_sqlite`/`sodium` for local tests and envelopes)
  - Read-only **Laravel Security Guard (`LSG-001`–`LSG-012` + `AN-001`–`AN-006`)** auditing debug flags, hardcoded secrets/committed `.env`, mass assignment, raw SQL sinks, unescaped Blade output, dangerous PHP execution/deserialization sinks, `env()` misuse, wildcard CORS/CSRF, security headers/AI opt-out directives, stray `public/` entrypoints, Composer stability/lockfile hygiene, and symlink escapes
  - Live Protected Laravel Lab executing end-to-end generate -> audit -> `WALLPHP-ENV-V1` seal -> live PHP 8.3/8.4/8.5 `artisan test` + HTTP 200 + 4/4 fail-closed anti-tamper checks inside an isolated sandbox
  - Idiomatic Go HTTP service templates (`cmd/`, `internal/`, SQL migrations, tests, `govulncheck`) and Rust service templates (Axum, typed config/errors, `clippy -D warnings`, audit)
  - 10–20 logical architectural layers (`minimal`, `standard`, default 14-layer `enterprise` profile; no empty abstractions)
  - Honest quality progression: `Planned` -> `Scaffolded` -> `Buildable` -> `Tested` -> `Security-reviewed` -> `Deployment-validated` -> `Release candidate` (never automatically labeled 100% production-ready)
- **Protection Studio (Phase 3)**
  - Built-in portable `WALLPHP-ENV-V1` cryptographic envelope (NIST AES-256-GCM + RFC 8032 Ed25519 + path/product AAD + `sodium_memzero()` scrubbing) for confidentiality at rest, tamper verification, and live PHP validation — explicitly separated from native Zend bytecode compilation
  - Licensed vendor adapters only for native Zend bytecode: official PHPcube CLI & ionCube Encoder 15 (`Vendor-stated` until customer-licensed exact-target test passes)
  - Input modes: single file, file list, manifest, directory, hardened ZIP archive (`internal/archive`)
  - Laravel-safe exclusions via `DefaultLaravelPolicy()` (preserve entrypoints, config, migrations, Blade templates, `vendor/`, assets; exclude `.git/`, `tests/`, `*.map`, logs/caches)
  - Preserves source read-only; writes strictly to fresh isolated output workspace and reopen-verifies output ZIPs
- **Runtime & Extension Manager**
  - Strict CLI vs Web/FPM SAPI separation (`Unknown / not inspected` when web SAPI unavailable)
  - Full PHP ABI axes: minor version, `ZEND_MODULE_API_NO`, arch, NTS/ZTS, debug/release, glibc/musl, Windows VC toolset
  - Read-only cPanel/WHM and Hostinger preflight; marks restricted shared hosts `Blocked`
- **Validation Lab**
  - Tests source before protection and protected artifacts against exact target loader/runtime (CLI, HTTP 200, and 4/4 fail-closed tamper checks)
  - Independent Ubuntu and Windows evidence records with commit SHA and artifact hashes
- **Owner Console**
  - Customers, roles, products, plans, license lifecycle, device activations, key rotation, audits

### 2. Go / Wails / Svelte Desktop Core (`docs/01-architecture/SYSTEM-ARCHITECTURE.md`, `PHASE-1-IMPLEMENTATION-BLUEPRINT.md`)
- **Runtime & Build**
  - `Go 1.24` modular monolith (`cmd/wallphp`, `cmd/wallphp-cli` with loopback-only 26-method HTTP RPC preview server, inward dependency graph across `internal/app`, `internal/scanner`, `internal/archive`, `internal/codegen`, `internal/protection`, `internal/aipolicy`, `internal/runtimephp`, `internal/vendoradapter`, `internal/licensing`, `internal/billing`, `internal/skills`, `internal/plugins`, `internal/report`)
  - `Wails v2` (`v2.17.x`): Ubuntu 24.04 `-tags webkit2_41` (`libgtk-3-dev` + `libwebkit2gtk-4.1-dev`), Windows `WebView2`; `Wails v3` (Go 1.26) tracked separately
  - `Svelte 5` + `TypeScript` + `Vite` (10 views, presentational only; zero security logic in frontend)
- **Persistence**
  - Local SQLite via pure-Go `modernc.org/sqlite` (zero CGO)
  - Embedded versioned migrations (`schema_migrations`, `projects`, `scan_profiles`, `jobs`, `job_events`, `reports`, `installed_skills`, `ai_policy_profiles`, `preferences`)
- **Safety Primitives**
  - Root-confined scanner refusing symlinks and Windows reparse points
  - Resource caps: max files, per-file size, total bytes, directory depth, wall-clock timeout
  - Hardened archive engine (`internal/archive`) rejecting traversal (`../`), absolute/drive/UNC paths, duplicate/case-fold collisions, bombs, encrypted/nested traps, with reopen verification and `FuzzSafeArchiveExtract`
  - Persistent cancellable job state machine (`queued -> preflight -> running -> succeeded|failed|cancelled`)
  - Deterministic reports verified via SHA-256 digest before marking `succeeded`

### 3. AI Policy & Anti-Nulling (`docs/05-security/AI-PROTECTION-AND-ANTI-NULLING.md`)
- **Static AI Opt-Out Directives (Compliant Crawlers & Agents)**
  - `robots.txt`: Oct 30, 2026 unified IETF AIPREF token `User-agent: __usage_ai-training` (`draft-kelley-aipref-training-preference-signal`) + explicit `Disallow` list (`GPTBot`, `OAI-SearchBot`, `ChatGPT-User`, `ClaudeBot`, `Claude-Web`, `anthropic-ai`, `Google-Extended`, `CCBot`, `Bytespider`, `PerplexityBot`, `Applebot-Extended`, `Meta-ExternalAgent`, `Amazonbot`, `Diffbot`, `cohere-ai`)
  - HTTP Response Headers: `Content-Usage: train-ai=n, ai-use=n` (`draft-ietf-aipref-vocab-08` / `draft-ietf-aipref-attach-05`) + `X-Robots-Tag: noai, noimageai, noindex`
  - Well-Known Declarations: `/.well-known/ai.txt` & `/.well-known/ai.json` (`draft-car-ai-txt-wellknown-00`) + `/.well-known/tdmrep.json` (W3C TDM Reservation Protocol, EU Directive 2019/790 Art. 4(3))
  - IDE Ignore Pack: `.aiignore`, `.cursorignore`, `.claudeignore`, `.copilotignore`, `.geminiignore`, `.codeiumignore`
- **Technical Anti-Nulling, Anti-Tamper & 7-Layer Anti-Reverse-Engineering Controls (`docs/09-research/REVERSE-ENGINEERING-THREATS.md`)**
  - Layer 1: Server-side crown-jewel isolation (`cmd/wallphp-api` / HSM / offline Ed25519 signing keys; desktop ships public keys only)
  - Layer 2: Hardened Go & frontend builds (`-trimpath -buildvcs=false -ldflags="-s -w"`, `build.sourcemap: false`, Authenticode & Ed25519 signed updates)
  - Layer 3: Portable `WALLPHP-ENV-V1` AES-256-GCM + Ed25519 envelopes (confidentiality at rest + anti-tamper) and licensed native bytecode compilation via PHPcube V2 (`PHPCUBE\x02` AES-256 + HMAC-SHA256 + Ed25519, in-RAM `phpcube.so`, `ptrace`/`TracerPid`, `explicit_bzero`) & ionCube Encoder 15 (compiled bytecode, Dynamic/External Keys)
  - Layer 4: Ed25519-signed build manifests (`manifest.sig`) + per-file SHA-256 fail-closed audit + static scanner (`AN-001`–`AN-006` integrated with Laravel Security Guard `LSG-009`/`LSG-012`: NUL bytes, obfuscated `eval`/`base64`, nulled markers, `runkit`/`uopz` hooks, missing AI directives, `.map` source maps & `phpinfo`/`xdebug` debug leaks)
  - Layer 5: Runtime debugger & introspection preflight in `internal/runtimephp` and `WALLPHP_STRICT_RUNTIME=1` flagging/blocking active `xdebug`, `vld`, `uopz`, `runkit*`, `spx`, `tideways`, `xhprof` modules
  - Layer 6–7: Isolated build workspaces, zero-AI-egress desktop default, zero source in DB/logs, static AI directives, contractual EULA deterrence & rapid key rotation/revocation
- **Mandatory Honesty Invariant**
  - Static directives apply to compliant AI systems; 7-layer technical hardening raises attack cost and detects tampering, while software executing locally on a privileged-admin host cannot be mathematically guaranteed impossible to reverse-engineer
  - Zero claims of "100% undetectable by AI", "impossible to reverse-engineer", or "impossible to decode"; zero decoding/bypass of third-party encoders

### 4. Privacy & Regulatory Compliance (`PRIVACY.md`, `docs/05-security/PRIVACY-POLICY.md`)
- **Local-First Architecture**
  - Source files, paths, scan reports, and builds stay on user's machine by default
  - Strict air-gapped / offline toggle disables all outbound network calls
  - Explicit disclosure and consent required before any optional remote processing
- **Minimized Optional Licensing Data**
  - Email, license status, hashed license key, salted device hash only
  - Redacted diagnostic export previewed by user before saving
- **Legal Frameworks**
  - GDPR Art. 6 lawful bases, Art. 13 transparency, Art. 15–22 data subject rights, retention schedules, breach notification
  - 2026 CCPA/CPRA compliance: zero sale/sharing of personal information, zero AI training / ADMT profiling
  - PCI-DSS SAQ-A payment isolation via hosted MoR portals (WALLPHP never handles raw cards)

### 5. MoR Billing & Licensing (`docs/01-architecture/PAYMENT-AND-BILLING-SYSTEM.md`, `DATABASE.md`)
- **Dec 2026 Market Reality**
  - Lemon Squeezy excluded due to confirmed sunset (new sign-ups closed Nov 16, 2026; payment processing ends Mar 31, 2027)
- **Provider-Agnostic Go Adapter (`PaymentProvider`)**
  - **Primary (B2B / Desktop MoR):** Paddle Billing (`github.com/PaddleHQ/paddle-go-sdk`, `Paddle-Signature` `ts=...;h1=...` HMAC-SHA256 + 5s replay window, global VAT/GST/Sales Tax)
  - **Secondary (Developer / GitHub-Native MoR):** Polar.sh (100+ markets MoR, Standard Webhooks, native license key quotas/rotation)
  - **Enterprise Direct Option:** Stripe Billing / Managed Payments / Stripe Tax
- **Owner Authority & MySQL Schema (`cmd/wallphp-api`)**
  - Tables: `users`, `products`, `plans`, `orders`, `subscriptions`, `payment_events` (idempotency key), `licenses`, `activations`, `audit_logs`, `signing_keys`
  - Verified webhooks automatically grant/renew/suspend/revoke entitlements on purchase/refund/chargeback
  - Ed25519 private signing keys held strictly server-side/HSM/offline; desktop verifies offline/online via public key + `kid`
  - Clear 3-way separation: WALLPHP License vs Vendor Encoder License vs Customer Application License

### 6. Skill & Plugin System (`docs/01-architecture/SKILL-AND-PLUGIN-SYSTEM.md`)
- **Layer A — Workspace Agent Skills (`.agents/skills/`)**
  - Conforms strictly to `agentskills.io` (`SKILL.md` YAML frontmatter: `name` matching directory name, lowercase alphanumeric + hyphens, concise `description`, `< 300` lines, progressive disclosure)
  - Five core repository skills: `wallphp-architecture`, `wallphp-security-audit`, `wallphp-php-compat`, `wallphp-billing-licensing`, `wallphp-release-gate`
- **Layer B — WALLPHP Runtime Skills & Plugins**
  - Reject Go native `.so` plugins permanently (no Windows, ABI-locked, unsandboxed)
  - **Tier 1 (Phase 1+):** Compiled typed Go adapters + Ed25519-signed declarative Skill Packs (`skill.manifest.json`, SHA-256 content pins, deny-by-default scopes: `fs:read`, `php:inspect`, `policy:ai`, `crypto:verify`, `payment:webhook`, `vendor:preflight`, `report:export`)
  - **Built-in 6 Core Packs:** Safe Scanner, PHP Runtime Inspector, AI-Policy & Anti-Nulling Guard, Payment MoR Adapter Registry, PHPcube/ionCube Preflight Contracts, Privacy Compliance Pack (+ Laravel/Go/Rust/Hosting packs)
  - **Tier 2 (Phase 3+ ADR-backed):** Pure-Go `wazero` WebAssembly sandbox (zero CGO, cross-platform Ubuntu/Windows, zero default FS/network access, capability-mediated host calls)

### 7. UX / UI & Design System (`docs/01-DESIGN/UI-UX.md`, `DESIGN-SYSTEM.md`)
- **10 Desktop Views (`Alt+1`–`Alt+0`):** Overview, Projects, Inspection & Dry-Run, Code Studio, Protection Studio, AI Policy & Anti-Nulling, Skills & Plugins, Runtime & Engines, Billing & Licensing, Privacy & Settings
- **Visual System:** Slate/Charcoal Dark Neutral (`#0F1115` / `#161920`) + Crisp Daylight (`#F8FAFC` / `#FFFFFF`), restrained Ocean-Teal accent (`#0D9488` / `#14B8A6` + AA light text `#0F766E`), semantic-only status colors, locally bundled `Inter` + `JetBrains Mono`, 4/8px spacing grid, hairline `1px` borders
- **Zero Visual Clichés:** No purple-on-dark, no neon glows, no pulsing badges, no gradient headlines, no grid/mesh backgrounds, no over-nested cards
- **Accessibility & Honesty:** Full keyboard-only operation, `2px` `:focus-visible` rings, verified WCAG 2.1 AA contrast (`>= 4.5:1` text, `>= 3.0:1` UI controls), `prefers-reduced-motion`, 6 operational states, explicit destructive confirmations, canonical status badges (`Verified`, `Vendor-stated`, `Planned`, `Blocked`, `Unsupported`, `Unknown`)

### 8. Infrastructure, PHP Compatibility & CI (`docs/02-INFRASTRUCTURE/INFRASTRUCTURE.md`, `COMPATIBILITY-MATRIX.md`)
- **Cloud & Local Developer Setup:** `.agents/environment.json` (idempotent non-interactive Ubuntu 24.04 bootstrap for Go 1.24, Node 22, `libgtk-3-dev`, `libwebkit2gtk-4.1-dev`, `pkg-config`, module/npm prefetch)
- **CI / Validation Matrix & 5 Go Security Fuzzers:** Separate Ubuntu 24.04 (`-tags webkit2_41`) and Windows x64 (`WebView2`) workflows; 5 native Go fuzz targets (`FuzzValidateRelativePath`, `FuzzSafeArchiveExtract`, `FuzzVerifyWebhookSignatures`, `FuzzScanForNullingIndicators`, `FuzzAuditLaravelSecurity`), process failure tests, SBOM, `govulncheck`, secret scan, signed release manifests
- **Owner API Production Ops:** Single modular Go HTTPS service, MySQL 8.x, TLS, rate limiting, `Content-Usage` & `X-Robots-Tag` headers, HSM/offline signing keys, encrypted backups + restore verification, structured redacted logging
