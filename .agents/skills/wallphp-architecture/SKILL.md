---
name: wallphp-architecture
description: Enforce WALLPHP modular monolith boundaries, Go 1.24/Wails v2/Svelte 5/pure-Go SQLite desktop stack, MySQL Owner API split, Tier-1 signed skills and Tier-2 wazero Wasm plugin rules, and ADR discipline before changing architecture or adding packages.
---

# WALLPHP Architecture Guardrails

Use this skill whenever designing features, creating packages, modifying Wails bindings, changing storage schemas, or adding integrations in WALLPHP (`whalephp`).

## Authoritative References
Read these files before modifying architecture:
- `AGENTS.md` and `.agents/rules/architecture.md`
- `docs/01-architecture/SYSTEM-ARCHITECTURE.md`
- `docs/01-architecture/SKILL-AND-PLUGIN-SYSTEM.md`
- `docs/01-architecture/INFRASTRUCTURE.md` and `DATABASE.md`
- `docs/06-roadmap/ENGINEERING-PLAN.md`
- `docs/07-decisions/ADR-0001-platform-boundaries.md` and `ADR-0002-payments-plugins-ai-policy.md`

## Core Architecture Invariants

1. **Modular Monolith First:**
   - Desktop application (`cmd/wallphp`) is a modular Go 1.24 monolith.
   - Owner licensing and billing authority (`cmd/wallphp-api`) is one separate Go 1.24 HTTPS service.
   - Do not introduce microservices, message brokers, or extra databases without an approved ADR backed by measured need.

2. **Strict Stack & Platform Baseline:**
   - **Desktop Shell:** Wails v2 (`v2.17.x`). On Ubuntu 24.04, always build with `-tags webkit2_41` (`libgtk-3-dev`, `libwebkit2gtk-4.1-dev`, `pkg-config`). On Windows, target WebView2. Do not switch to Wails v3 / Go 1.26 without an ADR.
   - **Frontend:** Svelte 5 + TypeScript + Vite (`frontend/`). Components are strictly **presentational**. All path validation, archive verification, cryptographic signature checks, license decisions, and process execution belong in Go services.
   - **Database Split:** Local desktop metadata uses pure-Go `modernc.org/sqlite` (zero CGO). Server-side accounts, orders, subscriptions, webhooks, licenses, activations, and audits use `MySQL 8.x`. Never store source code, private signing keys, or raw payment card data in SQLite or MySQL.

3. **Product Pillar Separation:**
   Keep these five domains cleanly decoupled with inward-pointing Go interfaces:
   - Code generation (`internal/codegen`) — template output is never proof of correctness until language-native gates pass.
   - Protection orchestration (`internal/protection`, `internal/archive`, `internal/scanner`) — official licensed PHPcube/ionCube adapters only; read-only source, isolated output.
   - Runtime & ABI inspection (`internal/runtimephp`) — Go binaries are not PHP Zend extensions (`.so`/`.dll`).
   - Packaging & validation (`internal/report`, `internal/aipolicy`, `internal/antinulling`).
   - Licensing & MoR billing (`internal/licensing`, `internal/billing`).

4. **Skill & Plugin Architecture Rules:**
   - **Never** use Go native `plugin` (`.so`) packages (unsupported on Windows, ABI-locked to exact Go versions, unsandboxed).
   - **Tier 1 (Phase 1+):** Compiled typed Go interfaces plus Ed25519-signed declarative Skill Packs (`skill.manifest.json`, SHA-256 content pins, deny-by-default scopes: `fs:read`, `php:inspect`, `policy:ai`, `crypto:verify`, `payment:webhook`, `vendor:preflight`, `report:export`).
   - **Tier 2 (Phase 3+):** Pure-Go `wazero` WebAssembly sandbox (zero CGO, cross-platform, memory-safe, zero default FS/network access) only when approved by ADR and security review.

5. **UX & Design System Discipline:**
   - Follow `docs/01-architecture/UI-UX.md` and `docs/01-architecture/DESIGN-SYSTEM.md` across all 8 views (`Overview`, `Projects`, `Inspection & Dry-Run`, `AI Policy & Anti-Nulling`, `Skills & Plugins`, `Runtime & Engines`, `Billing & Licensing`, `Privacy & Settings`).
   - Reject forbidden UI clichés (purple-on-dark gradients, neon glows, pulsing badges, gradient headlines, grid/mesh backgrounds, over-nested cards).

## Pre-Change Checklist
1. Verify dependency direction: `frontend` -> Wails bindings -> `internal/app` -> domain interfaces -> adapters.
2. Confirm no new language (C/C++/Rust/C#), database, runtime, or service boundary is introduced without writing an ADR in `docs/07-decisions/`.
3. Verify SQLite migrations are versioned, parameterized, transactional, and tested against temporary databases.
4. Update affected architecture docs and `docs/06-roadmap/ROADMAP.md` whenever boundaries change.
