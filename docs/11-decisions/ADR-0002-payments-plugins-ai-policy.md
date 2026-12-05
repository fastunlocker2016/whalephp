# ADR-0002: Pure-Go SQLite, Wails v2 Baseline, Provider-Agnostic MoR Billing, Secure Skill/Plugin Tiers, and Honest AI-Policy Guardrails

- **Status:** Proposed
- **Date:** 2026-12-05
- **Extends:** [ADR-0001: Go-first modular platform with vendor PHP adapters](ADR-0001-platform-boundaries.md)

---

## Context

Following [ADR-0001](ADR-0001-platform-boundaries.md), WALLPHP requires concrete architectural commitments across five areas before Phase 1 implementation and Phase M05 commercialization begin:

1. Local desktop SQLite driver portability across Ubuntu 24.04 and Windows x64.
2. Desktop shell version and Go toolchain baseline (Wails v2 vs Wails v3).
3. Merchant of Record (MoR) and billing architecture under December 2026 market conditions — specifically the confirmed wind-down of Lemon Squeezy.
4. Extensibility architecture covering both workspace agent skills and runtime plugins/capability packs without introducing unsafe dynamic code execution.
5. Technical and policy guardrails for AI opt-out directives and anti-nulling tamper defense that remain strictly honest under `AGENTS.md` security invariants.

---

## Decisions

### Decision 1: Pure-Go `modernc.org/sqlite` for Local Desktop Storage

- Adopt **`modernc.org/sqlite`** (pure Go, zero CGO) as the SQLite driver for the WALLPHP desktop application (`internal/storage/sqlite`).
- Enforce `PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 5000`, parameterized SQL, and versioned SQL migrations.
- **Rejected alternative:** CGO-based `github.com/mattn/go-sqlite3`, which requires GCC/MinGW cross-compilation setup on Windows and increases build fragility across independent CI runners.

### Decision 2: Wails v2 (`v2.17.0` Line) on Go 1.24 as Current Baseline (Deferring Wails v3)

- Standardize the current desktop baseline on **Go 1.24** and **Wails v2 (`v2.17.0` line)** with Svelte 5 + TypeScript + Vite:
  - **Ubuntu 24.04:** Build against `libgtk-3-dev` + `libwebkit2gtk-4.1-dev` + `pkg-config` using **`-tags webkit2_41`**.
  - **Windows x64:** Target native **Microsoft Edge WebView2** with zero CGO for SQLite.
- **Deferred alternative:** **Wails v3**, which requires **Go 1.26** and **GTK4 / WebKitGTK 6.0** on Linux. Wails v3 is tracked for a future ADR-governed upgrade once Go 1.26, Linux distribution packaging, and accessibility parity are verified across independent Ubuntu and Windows runners.

### Decision 3: Provider-Agnostic `PaymentProvider` MoR Architecture (Excluding Lemon Squeezy)

- Implement all billing integrations in the Go Owner API (`cmd/wallphp-api`, `internal/billing`) behind a single **`PaymentProvider`** interface using **hosted checkout and customer billing portals only (PCI-DSS SAQ-A)**.
- **Exclude Lemon Squeezy** for all new integrations based on verified December 2026 lifecycle status: new store sign-ups closed **November 16, 2026**, payment processing ends **March 31, 2027**, and Stripe's recommended migration target (**Stripe Managed Payments**, 37 eligible countries) currently lacks built-in license keys and PayPal support.
- Select three provider adapters behind `PaymentProvider`:
  1. **Primary B2B / Desktop MoR:** **Paddle Billing** (5% + \$0.50 standard, official Go SDK `github.com/PaddleHQ/paddle-go-sdk`, `Paddle-Signature` `ts=...;h1=...` HMAC-SHA256 verification with 5-second replay window, global VAT/GST/Sales Tax remittance, no payout fee in most countries).
  2. **Secondary Developer / GitHub-Native MoR:** **Polar.sh** (100+ markets MoR, EU OSS/UK VAT/US Sales Tax, tiered pricing from Starter Free + 5.00% + \$0.50 down to Scale \$400/mo + 3.40% + \$0.30 plus +1.5% international card surcharge, Standard Webhooks verification, optional License Keys benefit).
  3. **Enterprise / Direct PSP Option:** **Stripe Billing + Stripe Managed Payments / Stripe Tax** for enterprise invoicing and direct contracts.
- **Single license authority:** Regardless of billing provider, the **Go Owner API + MySQL** remains the sole authority for **Ed25519-signed license entitlements**, idempotent webhook ingestion (`payment_events`), activation limits, and revocation. WALLPHP licenses never replace PHPcube or ionCube vendor licenses.

### Decision 4: Dual-Layer Skill System and Tiered Secure Plugins (Rejecting Go Native `.so`)

- Separate workspace agent skills from WALLPHP runtime plugins:
  - **Workspace Agent Skills (`.agents/skills/`):** Conform strictly to the **`agentskills.io`** open standard (`SKILL.md` YAML frontmatter with `name` matching folder name, `description`, optional `license`/`compatibility`/`metadata`, progressive 3-stage loading, and `scripts/`/`references/`/`assets/`).
  - **Runtime Tier 1 (Phase 1+ immediate):** Compiled typed Go plugin/adapter interfaces (`internal/plugins`) plus **Ed25519-signed declarative Skill Packs** (`internal/skills`, `skill.manifest.json` + `skill.manifest.sig`, SHA-256 file pinning, explicit deny-by-default scopes: `fs:read`, `php:inspect`, `policy:ai`, `crypto:verify`, `payment:webhook`, `vendor:preflight`, `report:export`).
  - **Runtime Tier 2 (Phase 3+ ADR-backed):** Pure-Go **`wazero`** WebAssembly sandbox (zero CGO, Ubuntu & Windows parity, memory-safe, zero default FS/network access, capability-mediated Go host functions), gated on a Phase 3 security and fuzzing review.
- **Explicitly rejected:** Go native `plugin` (`.so`), because it lacks Windows support, is ABI-locked to exact Go compiler and dependency versions, requires CGO, and provides zero runtime sandboxing.

### Decision 5: Honest Layered AI-Policy Directives and Ed25519 Anti-Nulling Guardrails

- Ship defense-in-depth static policy and integrity tooling (`builtin.ai-policy-guard` + `pack.security-compliance`):
  - **Static AI opt-out directives:** `robots.txt` using the October 30, 2026 unified IETF AIPREF policy token (`User-agent: __usage_ai-training`, `draft-kelley-aipref-training-preference-signal`) plus explicit crawler `Disallow` rules; HTTP headers `Content-Usage: train-ai=n, ai-use=n` (`draft-ietf-aipref-vocab-08` / `draft-ietf-aipref-attach-05`) and `X-Robots-Tag: noai, noimageai, noindex`; well-known manifests `/.well-known/ai.txt` and `/.well-known/ai.json` (`draft-car-ai-txt-wellknown-00`) and W3C `/.well-known/tdmrep.json` (EU Directive 2019/790 Art. 4(3)); and IDE/agent ignore templates (`.aiignore`, `.cursorignore`, `.claudeignore`, `.copilotignore`, `.geminiignore`, `.codeiumignore`).
  - **Technical anti-nulling and tamper-detection controls:** Ed25519-signed build manifests (`manifest.sig`), per-file SHA-256 verification failing closed on unsigned/stripped/mismatched files, static Anti-Nulling scanning (detecting null-byte payloads, license-bypass patterns, and suspicious `eval`/`base64_decode`/`gzinflate` injection stubs), strict zero-AI-egress defaults in WALLPHP desktop core, and optional layering with user-licensed official vendor encoders (PHPcube / ionCube).
- **Mandatory honesty invariant:** Static directives and legal clauses govern **compliant** AI crawlers, model providers, and IDEs; technical integrity checks and licensed vendor encoders **raise attack cost** and detect tampering, but **cannot guarantee impossibility of decoding or stop a privileged host administrator inspecting local runtime execution**. WALLPHP never promises "100% security", "100% undetectable by AI", or "impossible to decode", and never implements decoding or bypass of third-party encoders.

---

## Consequences

### Positive

- **Zero CGO for local storage and future Wasm sandboxing:** `modernc.org/sqlite` and future `wazero` keep Ubuntu 24.04 and Windows x64 builds clean and predictable.
- **Vendor resilience in billing:** Excluding retiring Lemon Squeezy and decoupling MoR adapters behind `PaymentProvider` protects WALLPHP from future billing-vendor churn while keeping Ed25519 entitlement verification identical across providers.
- **Reduced PCI and privacy footprint:** Hosted MoR checkout/portals keep WALLPHP in PCI-DSS SAQ-A, and KMS/HSM private key custody keeps Ed25519 secrets out of MySQL and desktop binaries.
- **Safe, auditable extensibility:** Declarative signed Skill Packs deliver framework/hosting/compliance extensibility in Phase 1 without arbitrary code execution, while leaving a clean path to `wazero` Wasm in Phase 3+.
- **Credible security posture:** Combining standardized Dec 2026 AI opt-out signals, cryptographic manifest integrity, and transparent threat limits avoids misleading security claims.

### Trade-offs and Risks

- **Wails v2 maintenance horizon:** Staying on Go 1.24 + Wails v2 defers Wails v3 features (multi-window improvements, GTK4/WebKitGTK 6.0) until a future planned migration.
- **Pure-Go SQLite throughput:** `modernc.org/sqlite` can be slightly slower than CGO SQLite on extreme bulk writes; acceptable for desktop metadata workloads and monitored via benchmarks.
- **Multi-provider billing complexity:** Maintaining Paddle, Polar, and Stripe adapters increases webhook test matrix size; mitigated by shared `NormalizedEvent` contract tests and starting production rollout with Paddle Billing first, Polar.sh second, and Stripe on enterprise demand.
- **Offline license revocation lag:** Disconnected desktop clients cannot receive immediate revocation until online refresh or `offline_grace_until` expiration.
- **Non-compliant AI scrapers:** Malicious actors ignoring `robots.txt`/`Content-Usage`/`tdmrep.json` are outside static-policy enforcement; technical layering and legal remedies remain necessary complements.

---

## Revisit Criteria

Revisit this ADR if any of the following occur:

1. Wails v3 reaches long-term stability with Go 1.26 and verified Ubuntu LTS (GTK4/WebKitGTK 6.0) and Windows WebView2 accessibility/CI parity.
2. Benchmark evidence demonstrates `modernc.org/sqlite` cannot meet local desktop latency budgets under realistic project sizes.
3. Paddle Billing, Polar.sh, or Stripe materially changes MoR geographic coverage, pricing, SDK support, or webhook security specifications.
4. Phase 3 product requirements demonstrate a concrete, reviewed use case requiring `wazero` Wasm procedural plugins (triggering a dedicated Tier-2 sandbox security ADR).
5. IETF AIPREF (`Content-Usage` / `__usage_ai-training`), `draft-car-ai-txt-wellknown`, or W3C TDM specifications advance to final RFC/Recommendation with breaking syntax changes.

---

## Related Documents

- [ADR-0001: Go-first modular platform with vendor PHP adapters](ADR-0001-platform-boundaries.md)
- [Payment and Billing System](../01-architecture/PAYMENT-AND-BILLING-SYSTEM.md)
- [Skill and Plugin System](../01-architecture/SKILL-AND-PLUGIN-SYSTEM.md)
- [Infrastructure Architecture](../02-INFRASTRUCTURE/INFRASTRUCTURE.md)
- [Database Design](../02-INFRASTRUCTURE/DATABASE.md)
- [AI Protection and Anti-Nulling Specification](../05-security/AI-PROTECTION-AND-ANTI-NULLING.md)
- [Privacy Policy](../05-security/PRIVACY-POLICY.md)
