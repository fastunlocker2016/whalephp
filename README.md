# WALLPHP — Secure Code Generation & Protection Platform

**Working name:** WALLPHP  
**Repository:** fastunlocker2016/whalephp (slug retained pending approval)  
**Tagline:** Generate. Protect. Validate. Deploy.

WALLPHP is the proposed evolution of WHALE PHP PROTECT into a local-first, multi-language application generation, PHP protection orchestration, AI-policy/anti-nulling verification, Merchant-of-Record licensing, and deployment-validation platform.

> **Status:** This repository currently contains the canonical architecture, security, privacy, UX, billing, skill/plugin, and implementation specifications. Application code (`cmd/wallphp`, `cmd/wallphp-api`, `frontend/`) is not yet implemented, and this repository is not yet a production encoder, proprietary runtime loader, or guarantee of production-ready generated applications.

## Product pillars

1. **Code Studio:** generate editable Laravel/PHP, Go and Rust application projects with 10–20 logical layer profiles and language-native quality gates.
2. **Protection Studio:** integrate official, licensed PHPcube and ionCube Encoder 15 CLI workflows via isolated workspaces and hardened archive handling.
3. **AI Policy & Anti-Nulling Guard:** emit standardized static AI opt-out directives (`robots.txt` with `__usage_ai-training`, `Content-Usage`, `/.well-known/ai.txt`, `ai.json`, `tdmrep.json`, `.aiignore` pack) and enforce fail-closed Ed25519 `manifest.sig` + SHA-256 + static anti-nulling checks.
4. **Runtime & Extension Manager:** inspect exact PHP ABI and CLI vs. Web/FPM prerequisites; block mismatched combinations cleanly and stage only vendor-authorized runtime files.
5. **Validation Lab:** test generated and protected applications on independent Ubuntu and Windows environments and cPanel/Hostinger preflight profiles.
6. **Owner Console & MoR Billing:** manage customers, plans, provider-agnostic Merchant-of-Record webhooks (Paddle Billing, Polar.sh, Stripe), Ed25519-signed license entitlements, activations, and audit logs.

Code generation and source protection are separate pipelines. Generated Laravel, Go or Rust code is not automatically encrypted. PHP protection requires a compatible licensed runtime engine.

## Technology direction

| Layer | Baseline |
|---|---|
| Primary application language | Go 1.24 (modular monolith) |
| Desktop shell | Wails v2 (`v2.17.x`; Ubuntu 24.04 `-tags webkit2_41`, Windows WebView2; Wails v3 / Go 1.26 tracked via future ADR) |
| Desktop UI | Svelte 5 + TypeScript + Vite (presentational only; 8 views; Dark Neutral & Crisp Daylight themes) |
| Local desktop database | SQLite via pure-Go `modernc.org/sqlite` (zero CGO) |
| Owner API & database | Single modular Go 1.24 HTTPS service (`cmd/wallphp-api`) + MySQL 8.x |
| Billing & MoR | Provider-agnostic `PaymentProvider` — Paddle Billing (primary), Polar.sh (secondary), Stripe (enterprise); hosted checkout/portals only (PCI-DSS SAQ-A); Lemon Squeezy excluded (Nov 2026 / Mar 2027 sunset) |
| Skills & plugins | Workspace Agent Skills (`.agents/skills/`, `agentskills.io`) + Tier-1 compiled Go / Ed25519-signed declarative Skill Packs + Tier-2 planned pure-Go `wazero` Wasm (Go native `.so` rejected) |
| AI policy & anti-nulling | IETF `__usage_ai-training` & `Content-Usage`, `draft-car-ai-txt-wellknown-00`, W3C `tdmrep.json`, `.aiignore` pack + Ed25519 `manifest.sig` & static tamper scanner |
| PHP protection | Official licensed PHPcube / ionCube Encoder 15 adapters |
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

## Non-negotiable engineering rules

- No universal 100% compatibility, 100% security, 100% AI-undetectability, or unbreakable-protection claims.
- Static AI directives govern compliant AI systems and IDEs; technical integrity and vendor encoding raise attack cost but cannot stop a privileged host administrator inspecting runtime execution.
- Never redistribute PHPcube/ionCube binaries unless the vendor license permits it, and never bypass or decode third-party encoders.
- Never upload source code remotely by default or transmit workspace contents to AI models silently.
- Never collect or store raw payment card data (hosted MoR checkout/portals only; PCI-DSS SAQ-A).
- Never overwrite source during a protection build.
- Never label generated code production-ready until it passes required gates.
- Never store signing private keys in desktop clients, MySQL tables, or public repositories.

## Current delivery status

Wave 1 architecture, security, privacy, AI-policy, billing, skill/plugin, UX/design-system, engineering plans, cloud setup, and workspace agent skills are documented. The desktop application, scanner, database implementation, Owner API, and UI are not yet implemented. Roadmap items remain planned until code is merged and independent Ubuntu and Windows CI/test evidence exists.
