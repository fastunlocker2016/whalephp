# WALLPHP System Architecture (`v0.9.0`)

## Style
Use a modular monolith for the desktop (`cmd/wallphp`: **Go 1.26.0** + Wails v2 `v2.17.x` + Svelte 5/TypeScript + pure-Go `modernc.org/sqlite`), a companion non-interactive CLI and loopback-only **41-method** HTTP JSON-RPC preview server (`cmd/wallphp-cli`), a **first-party Rust cryptographic core + narrow C PHP Zend native bytecode extension** (`native/wallphp-crypto-rs` + `native/wallphp-zend-ext`, approved by [ADR-0003](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md) and [ADR-0004](../11-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md)), and one separate Go Owner API (`cmd/wallphp-api`: Go 1.26.0 + MySQL 8.x). Everything from development to production is 100% first-party WALLPHP — zero PHPcube or ionCube licenses required.

## Context Diagram
```mermaid
flowchart TB
  OP["Developer / Release Engineer"] --> UI["WALLPHP Desktop (Wails v2 + Svelte 5 · 10 Views)"]
  OP --> CLI["CLI and Loopback Preview Server (cmd/wallphp-cli · 41-Method HTTP RPC)"]
  UI --> CORE["Go 1.26 Application Core (cmd/wallphp · internal/app)"]
  CLI --> CORE
  CORE --> LOCAL[("Local SQLite (modernc.org/sqlite)")]
  CORE --> ARCHIVE["Hardened ZIP Engine (internal/archive · FuzzSafeArchiveExtract)"]
  CORE --> GEN["4-Language Code Studio (Laravel 13 · Pure PHP · Go · Rust · LSG-001..012)"]
  CORE --> AIPOL["AI Policy, Anti-Nulling & Secret-Leak Guard (AN-001..AN-007)"]
  CORE --> SKILLS["Skill and Plugin Host (Tier-1 Signed / Planned wazero)"]
  CORE --> BOOT["Environment & Compiler Bootstrapper (PHP · Composer · Go · Rust · Node)"]
  CORE --> PROTECT["Protection Orchestrator & 1-Click Auto-Encrypt (internal/protection · internal/nativeengine)"]
  PROTECT --> NATIVE["WALLPHP Native Bytecode Engine (Rust wallphp-encoder · WPHP02/WPHPBC02 + WPHP01)"]
  NATIVE --> LOADER["WALLPHP Native Zend Loader (wallphp_loader.so · zend_ast_process + Zero Source in RAM)"]
  PROTECT --> FALLBACK["WALLPHP Portable Envelope (WALLPHP-ENV-V1 · Shared-Host Zero-Extension Fallback)"]
  PROTECT --> LIVEVAL["Live PHP Server, OPcache & 6-Vector Fail-Closed Security Validator"]
  CORE --> VALIDATE["Validation Lab"]
  VALIDATE --> UBUNTU["Ubuntu 24.04 & Multi-Version PHP 8.1-8.5 Bytecode Loader Matrix"]
  VALIDATE --> WINDOWS["Windows x64 Desktop, NSIS Installer & Rust Native Encoder"]
  VALIDATE --> REPORT["Evidence and Build Report"]
  CORE <-->|"HTTPS / JSON (Minimized License Data)"| API["Go Owner API (cmd/wallphp-api)"]
  API --> DB[("Owner MySQL 8.x")]
  API --> KMS["Ed25519 Signing Custody (KMS / HSM / Offline)"]
  MOR["MoR Billing (Paddle / Polar / Stripe · PCI SAQ-A)"] -->|"Signed Webhooks"| API
```

## Desktop & Native Modules
1. **Desktop Shell** — **10-view desktop navigation** (`Overview`, `Projects`, `Inspection & Dry-Run`, `Code Studio`, `Protection Studio`, `AI Policy & Anti-Nulling`, `Skills & Plugins`, `Runtime & Engines`, `Billing & Licensing`, `Privacy & Settings`), Dark Neutral / Crisp Daylight themes, keyboard-only navigation (`Alt+1`–`Alt+0`), and WCAG 2.1 AA accessibility ([UI/UX](../01-DESIGN/UI-UX.md), [Design System](../01-DESIGN/DESIGN-SYSTEM.md)).
2. **Project Registry (`internal/project`)** — read-only source root references, framework/stack detection, and dependency metadata.
3. **4-Language Code Studio & Laravel Security Guard (`internal/codegen`)** — unified modular generator and native compiler/test gate runner for **Laravel 13** (`official_composer` + air-gapped `blueprint`), **Pure Modern PHP (8.3–8.5)**, **Go (1.24–1.26)**, and **Rust (2021, zero external crates default)**, plus read-only **Laravel Security Guard (`LSG-001`–`LSG-012` + `AN-001`–`AN-007`)** and 1-click **`WPHP02` bytecode auto-protection** handoff for PHP & Laravel outputs ([Code Generation](../02-code-generation/CODE-GENERATION.md)).
4. **Safe Scanner & Hardened Archive Guard (`internal/scanner`, `internal/archive`)** — bounded inventory, symlink/reparse-point refusal, path confinement, hardened ZIP engine fuzzed via `FuzzSafeArchiveExtract`, exclusions, and source SHA-256 hashes.
5. **AI Policy, Anti-Nulling & Secret-Leak Guard (`internal/aipolicy`)** — static AI opt-out policy packs (`robots.txt` with `__usage_ai-training`, `Content-Usage`, `/.well-known/ai.txt`, `ai.json`, `tdmrep.json`, `.aiignore` pack), fail-closed Ed25519 `manifest.sig` + SHA-256 verifier, and static tamper/secret-leak scanner (`AN-001`–`AN-007`) ([AI Protection & Anti-Nulling](../05-security/AI-PROTECTION-AND-ANTI-NULLING.md)).
6. **Skill & Plugin Host (`internal/skills`, `internal/plugins`)** — Tier-1 compiled Go adapters and Ed25519-signed declarative Skill Packs (`skill.manifest.json`, deny-by-default scopes), plus planned Tier-2 pure-Go `wazero` Wasm sandbox; Go native `.so` plugins are rejected ([Skill & Plugin System](SKILL-AND-PLUGIN-SYSTEM.md)).
7. **First-Party WALLPHP Native Bytecode Engine (`native/wallphp-crypto-rs`, `native/wallphp-zend-ext`, `internal/nativeengine`, `internal/protection`)** — automated **`WPHP02` / `WPHPBC02`** binary Zend AST-bytecode compiler (`wallphp_loader_compile_bytecode`), Rust cryptographic core (Ed25519 verify-before-decrypt + HKDF-SHA256 + AES-256-GCM + domain lock + expiry + path binding + `OPENSSL_cleanse` via vetted OpenSSL 3 `libcrypto`), and narrow C Zend extension (`wallphp_loader.so`) hooking `zend_compile_file` + `zend_ast_process` (zero PHP source on disk or in RAM, zero userland `eval()`, OS core-dump disable, multi-key rotation), plus `WPHP01` and `WALLPHP-ENV-V1` shared-host fallback ([Protection Pipeline](../03-protection/PROTECTION-PIPELINE.md), [ADR-0003](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md), [ADR-0004](../11-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md)).
8. **Environment & Compiler Bootstrapper (`internal/bootstrap`)** — inspects PHP CLI, Composer 2, Go, Rust (`rustc` + `cargo`), Node.js LTS, WALLPHP Native Engine, and Git; downloads only SHA-256 verified open-source toolchains from strict HTTPS allowlists into `.wallphp/toolchains/`.
9. **Runtime Inspector (`internal/runtimephp`)** — exact PHP ABI/SAPI inspection (strict CLI vs. Web/FPM separation), `wallphp_loader_info()` ABI/bytecode verification, debugger/introspection module detection, and cPanel/Hostinger read-only preflight.
10. **Package Builder, Version Control & Windows Auto-Installer (`internal/version`, `VERSION`, `packaging/windows/`)** — isolated output layout, SemVer `-ldflags`, canonical Ed25519 signed manifests, `0600` key vaults, verified ZIP bundles, and 1-click per-user Windows NSIS Auto-Installer (`WALLPHP-Setup-Windows-amd64.exe`).
11. **Validation Coordinator** — independent Ubuntu (incl. multi-version PHP 8.1–8.5 `WPHP02` bytecode loader CI matrix) and Windows target testing, live CLI/HTTP/OPcache server tests, and reproducible evidence records.
12. **License Client (`internal/licensing`)** — offline/online Ed25519 entitlement verification via pinned public keys (`kid`), salted device fingerprint, and hosted MoR portal handoff ([Payment & Billing System](PAYMENT-AND-BILLING-SYSTEM.md)).
13. **Report Service (`internal/report`)** — deterministic SHA-256 verified JSON and Markdown reports.
14. **CLI & Loopback Preview Server (`cmd/wallphp-cli`)** — non-interactive CLI subcommands (`inspect`, `protect`, `auto-encrypt`, `native-status`, `demo-live-native`, `demo-live-php`, `generate`, `generate-laravel`, `audit-laravel`, `demo-live-laravel`, `bootstrap`, `php-info`, `ai-directives`, `anti-null`, `plugins`, `skills`, `privacy`, `verify-license`, `version`, `serve-preview`) plus a loopback-only (`127.0.0.1`) **41-method** HTTP JSON-RPC preview server wired directly to `internal/app`.

## Build State Machine
```mermaid
stateDiagram-v2
  [*] --> Draft
  Draft --> Preflight
  Preflight --> Blocked: prerequisite failure
  Preflight --> Ready: checks pass
  Ready --> Running
  Running --> Validating
  Running --> Failed
  Running --> Cancelled
  Validating --> Passed
  Validating --> Failed
  Passed --> Packaged
  Blocked --> Draft
  Failed --> Draft
  Cancelled --> Draft
  Packaged --> [*]
```

Persist transitions with UTC timestamps and redacted diagnostics. A process exit code alone does not prove a valid deployment.

## Data Ownership
- **Local SQLite (`modernc.org/sqlite`):** 9 local tables (`schema_migrations`, `projects`, `scan_profiles`, `jobs`, `job_events`, `reports`, `installed_skills`, `ai_policy_profiles`, `preferences`) — never stores customer source code, private signing keys, or raw payment credentials.
- **Owner MySQL 8.x (`cmd/wallphp-api`):** 10 authoritative tables (`users`, `products`, `plans`, `orders`, `subscriptions`, `payment_events`, `licenses`, `activations`, `audit_logs`, `signing_keys` public-only) — see [Database Design](../02-INFRASTRUCTURE/DATABASE.md).
- **Merchant of Record (Paddle Billing / Polar.sh / Stripe):** hosted checkout and billing portals collect payment cards and tax/VAT data under PCI-DSS SAQ-A; Lemon Squeezy is excluded due to its Nov 2026 / Mar 2027 sunset.
- **Filesystem & Vault:** read-only source trees, isolated workspaces, managed `~/.wallphp/{imports,encrypted,exports,vault}` directories (`0700`/`0600` on vault strictly outside webroot), and redacted logs.
- **Signing Key Custody:** Ed25519 private signing keys stay exclusively server-side (KMS/HSM) or offline; desktop clients verify via pinned public keys only.

## Privacy, AI Policy, and Honest Security Boundaries
Local-first with zero automatic upload and zero silent AI egress by default ([Privacy Policy](../05-security/PRIVACY-POLICY.md)). Static AI opt-out directives govern compliant AI crawlers, platforms, and IDEs. **WALLPHP Native Bytecode Engine (`WPHP02` / `WPHPBC02`)** eliminates PHP source text both on disk and in RAM during compilation, enforces Ed25519 verify-before-decrypt, HKDF-SHA256 path binding, domain lock, expiry, OS core-dump disable, multi-key rotation, and strict anti-debugger guards (zero userland `eval()` and zero third-party licenses), while `WPHP01` and `WALLPHP-ENV-V1` cover cross-minor and zero-extension shared-host deployments. Neither mechanism can stop a privileged `root` host administrator inspecting live runtime execution, and WALLPHP never claims 100% security, universal untested compatibility, or automatic 100% production readiness.

## Companion Architecture Documents
- [Engine Design](ENGINE-DESIGN.md)
- [Artifact and Extension Layout](ARTIFACT-AND-EXTENSION-LAYOUT.md)
- [Code Generation Architecture](../02-code-generation/CODE-GENERATION.md)
- [Protection Pipeline](../03-protection/PROTECTION-PIPELINE.md)
- [Payment and Billing System](PAYMENT-AND-BILLING-SYSTEM.md)
- [Skill and Plugin System](SKILL-AND-PLUGIN-SYSTEM.md)
- [Infrastructure Architecture](../02-INFRASTRUCTURE/INFRASTRUCTURE.md)
- [Database Design](../02-INFRASTRUCTURE/DATABASE.md)
- [AI Protection and Anti-Nulling](../05-security/AI-PROTECTION-AND-ANTI-NULLING.md)
- [ADR-0001: Platform Boundaries](../11-decisions/ADR-0001-platform-boundaries.md)
- [ADR-0002: Payments, Plugins, Tooling, and AI Policy](../11-decisions/ADR-0002-payments-plugins-ai-policy.md)
- [ADR-0003: First-Party Native PHP Engine & Rust Core](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md)
- [ADR-0004: Native Binary PHP Bytecode (`WPHP02`) & Multi-Language Code Studio](../11-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md)