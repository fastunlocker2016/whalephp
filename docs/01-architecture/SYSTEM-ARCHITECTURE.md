# WALLPHP System Architecture

## Style
Use a modular monolith for the desktop (`cmd/wallphp`: Go 1.24 + Wails v2 `v2.17.x` + Svelte 5/TypeScript + pure-Go `modernc.org/sqlite`) and one separate Go Owner API (`cmd/wallphp-api`: Go 1.24 + MySQL 8.x). Desktop owns scanning, code-generation orchestration, AI-policy/anti-nulling verification, signed Skill Packs, official vendor invocation, packaging, and local validation. The Owner API owns customer accounts, provider-agnostic Merchant-of-Record (MoR) billing webhooks, and Ed25519 license authority. No microservices are needed for MVP.

## Context diagram
```mermaid
flowchart TB
  OP["Developer / Release Engineer"] --> UI["WALLPHP Desktop (Wails v2 + Svelte 5)"]
  UI --> CORE["Go 1.24 Application Core (cmd/wallphp)"]
  CORE --> LOCAL[("Local SQLite (modernc.org/sqlite)")]
  CORE --> GEN["Code Generation Engine"]
  CORE --> AIPOL["AI Policy and Anti-Nulling Guard"]
  CORE --> SKILLS["Skill and Plugin Host (Tier-1 Signed / Planned wazero)"]
  CORE --> PROTECT["Protection Orchestrator"]
  PROTECT --> CUBE["Official PHPcube Adapter"]
  PROTECT --> ION["Official ionCube 15 Adapter"]
  CORE --> VALIDATE["Validation Lab"]
  VALIDATE --> UBUNTU["Ubuntu 24.04 Targets (-tags webkit2_41)"]
  VALIDATE --> WINDOWS["Windows x64 Targets (WebView2)"]
  VALIDATE --> REPORT["Evidence and Build Report"]
  CORE <-->|"HTTPS / JSON (Minimized License Data)"| API["Go Owner API (cmd/wallphp-api)"]
  API --> DB[("Owner MySQL 8.x")]
  API --> KMS["Ed25519 Signing Custody (KMS / HSM / Offline)"]
  MOR["MoR Billing (Paddle / Polar / Stripe · PCI SAQ-A)"] -->|"Signed Webhooks"| API
```

## Desktop modules
1. **Desktop Shell** — 8-view navigation, projects, Dark Neutral / Crisp Daylight themes, keyboard-only navigation, and WCAG 2.1 AA accessibility ([UI/UX](../01-DESIGN/UI-UX.md), [Design System](../01-DESIGN/DESIGN-SYSTEM.md)).
2. **Project Registry** — read-only source root references, framework/stack detection, and dependency metadata.
3. **Code Generation Orchestrator** — official Laravel/Go/Rust templates, 10–20 layer profiles, diff preview, and native verification gates.
4. **Safe Scanner & Archive Guard** — bounded inventory, symlink/reparse-point refusal, path confinement, hardened ZIP validation, exclusions, and source SHA-256 hashes.
5. **AI Policy & Anti-Nulling Guard** — static AI opt-out policy packs (`robots.txt` with `__usage_ai-training`, `Content-Usage`, `/.well-known/ai.txt`, `ai.json`, `tdmrep.json`, `.aiignore` pack), fail-closed Ed25519 `manifest.sig` + SHA-256 verifier, and static tamper/nulling scanner ([AI Protection & Anti-Nulling](../05-security/AI-PROTECTION-AND-ANTI-NULLING.md)).
6. **Skill & Plugin Host** — Tier-1 compiled Go adapters and Ed25519-signed declarative Skill Packs (`skill.manifest.json`, deny-by-default scopes), plus planned Phase 3+ Tier-2 pure-Go `wazero` Wasm sandbox; Go native `.so` plugins are rejected ([Skill & Plugin System](SKILL-AND-PLUGIN-SYSTEM.md)).
7. **Build Pipeline** — persistent cancellable job state machine, isolated workspaces, and redacted event stream.
8. **Vendor Adapter Host** — allowlisted executable discovery, version/license checks, argument-array process supervision, and bounded redacted output.
9. **Runtime Inspector** — exact PHP ABI/SAPI inspection (strict CLI vs. Web/FPM separation), loader detection, and cPanel/Hostinger read-only preflight.
10. **Package Builder** — isolated output layout, canonical manifests, signatures, and deployment guidance.
11. **Validation Coordinator** — independent Ubuntu and Windows target testing, smoke tests, and reproducible evidence records.
12. **License Client** — offline/online Ed25519 entitlement verification via pinned public keys (`kid`), salted device fingerprint, and hosted MoR portal handoff ([Payment & Billing System](PAYMENT-AND-BILLING-SYSTEM.md)).
13. **Report Service** — deterministic SHA-256 verified JSON and Markdown reports.

```mermaid
flowchart LR
  UI["Svelte 5 UI (Presentational Only)"] --> APP["Go Application Services (internal/app)"]
  APP --> PROJECT["Project Registry / Safe Scanner"]
  APP --> GEN["Code Generator"]
  APP --> AIPOL["AI Policy and Anti-Nulling"]
  APP --> SKILLS["Skill and Plugin Registry"]
  APP --> PIPE["Build Pipeline and Archive Guard"]
  PIPE --> ADAPT["Official Vendor Adapters"]
  APP --> RUNTIME["PHP Runtime Inspector"]
  APP --> PACK["Package Builder"]
  APP --> TEST["Validation Coordinator"]
  APP --> LIC["License Client (Ed25519 Verify)"]
  APP --> REPORT["Report Service"]
  APP --> DB[("SQLite (modernc.org/sqlite)")]
  LIC <-->|"HTTPS"| API["Go Owner API (cmd/wallphp-api)"]
  API --> BILL["PaymentProvider (Paddle / Polar / Stripe)"]
  API --> KMS["KMS / HSM Ed25519 Signing"]
  API --> MYSQL[("MySQL 8.x")]
```

## Build state machine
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

## Data ownership
- **Local SQLite (`modernc.org/sqlite`):** 9 local tables (`schema_migrations`, `projects`, `scan_profiles`, `jobs`, `job_events`, `reports`, `installed_skills`, `ai_policy_profiles`, `preferences`) — never stores customer source code, private signing keys, or raw payment credentials.
- **Owner MySQL 8.x (`cmd/wallphp-api`):** 10 authoritative tables (`users`, `products`, `plans`, `orders`, `subscriptions`, `payment_events`, `licenses`, `activations`, `audit_logs`, `signing_keys` public-only) — see [Database Design](../02-INFRASTRUCTURE/DATABASE.md).
- **Merchant of Record (Paddle Billing / Polar.sh / Stripe):** hosted checkout and billing portals collect payment cards and tax/VAT data under PCI-DSS SAQ-A; Lemon Squeezy is excluded due to its Nov 2026 / Mar 2027 sunset.
- **Filesystem & OS Vault:** read-only source trees, isolated workspaces, managed report directories, bounded redacted logs, and OS credential store for cached entitlements/session tokens.
- **Signing Key Custody:** Ed25519 private signing keys stay exclusively server-side (KMS/HSM) or offline; desktop clients verify via pinned public keys only.

## Privacy, AI policy, and hosting boundaries
Local-first with zero automatic upload and zero silent AI egress by default ([Privacy Policy](../05-security/PRIVACY-POLICY.md)). Static AI opt-out directives govern compliant AI crawlers, platforms, and IDEs; cryptographic integrity and licensed vendor encoders raise attack cost and detect tampering without stopping a privileged host administrator inspecting local execution. Windows desktop is a control plane, not a PHP runtime loader. Hosting providers are targets, not machines WALLPHP assumes it controls.

## Companion architecture documents
- [Engine Design](ENGINE-DESIGN.md)
- [Artifact and Extension Layout](ARTIFACT-AND-EXTENSION-LAYOUT.md)
- [Payment and Billing System](PAYMENT-AND-BILLING-SYSTEM.md)
- [Skill and Plugin System](SKILL-AND-PLUGIN-SYSTEM.md)
- [Infrastructure Architecture](../02-INFRASTRUCTURE/INFRASTRUCTURE.md)
- [Database Design](../02-INFRASTRUCTURE/DATABASE.md)
- [AI Protection and Anti-Nulling](../05-security/AI-PROTECTION-AND-ANTI-NULLING.md)
- [ADR-0001: Platform Boundaries](../11-decisions/ADR-0001-platform-boundaries.md)
- [ADR-0002: Payments, Plugins, Tooling, and AI Policy](../11-decisions/ADR-0002-payments-plugins-ai-policy.md)