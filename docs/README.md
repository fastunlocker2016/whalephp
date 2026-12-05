# WALLPHP Documentation

This is the canonical product, architecture, UX, security, privacy, billing, skill/plugin, implementation, and release specification index.

## Product & Core Architecture

- [Product charter](00-product/PRODUCT-CHARTER.md)
- [System architecture](01-architecture/SYSTEM-ARCHITECTURE.md)
- [Engine design](01-architecture/ENGINE-DESIGN.md)
- [Artifact and extension layout](01-architecture/ARTIFACT-AND-EXTENSION-LAYOUT.md)
- [Payment and billing system](01-architecture/PAYMENT-AND-BILLING-SYSTEM.md)
- [Skill and plugin system](01-architecture/SKILL-AND-PLUGIN-SYSTEM.md)
- [Infrastructure architecture](02-INFRASTRUCTURE/INFRASTRUCTURE.md)
- [Database design (SQLite + MySQL)](02-INFRASTRUCTURE/DATABASE.md)

## Desktop UX & Design System

- [Desktop UI/UX specification](01-DESIGN/UI-UX.md)
- [Desktop design system](01-DESIGN/DESIGN-SYSTEM.md)

## Pipelines, Platforms & Testing

- [Code generation](02-code-generation/CODE-GENERATION.md)
- [Protection pipeline](03-protection/PROTECTION-PIPELINE.md)
- [Platform compatibility](04-platforms/COMPATIBILITY-MATRIX.md)
- [Testing strategy](06-testing/TEST-STRATEGY.md)

## Security, Privacy & AI Policy

- [Threat model](05-security/THREAT-MODEL.md)
- [AI protection and anti-nulling specification](05-security/AI-PROTECTION-AND-ANTI-NULLING.md)
- [Formal privacy policy (GDPR & 2026 CCPA/CPRA)](05-security/PRIVACY-POLICY.md)
- [Public privacy summary](../PRIVACY.md)
- [Repository AI ignore policy](../.aiignore)
- [AI directive template: `robots.txt`](../policies/ai-directives/robots.txt)
- [AI directive template: `/.well-known/ai.txt`](../policies/ai-directives/well-known/ai.txt)
- [AI directive template: `/.well-known/ai.json`](../policies/ai-directives/well-known/ai.json)
- [AI directive template: `/.well-known/tdmrep.json`](../policies/ai-directives/well-known/tdmrep.json)
- [AI directive template: IDE ignore pack](../policies/ai-directives/ide-ignore.template)

## Implementation Plans & Roadmap

- [Master engineering plan](07-implementation/ENGINEERING-PLAN.md)
- [Engineering mind map](07-implementation/ENGINEERING-MIND-MAP.md)
- [Phase 1 implementation blueprint](07-implementation/PHASE-1-IMPLEMENTATION-BLUEPRINT.md)
- [Roadmap](08-roadmap/ROADMAP.md)

## Research, Operations & Architecture Decisions

- [Vendor research](09-research/VENDOR-AND-MARKET-RESEARCH.md)
- [Reverse-engineering threat analysis](09-research/REVERSE-ENGINEERING-THREATS.md)
- [Deployment profiles](10-operations/DEPLOYMENT-PROFILES.md)
- [ADR-0001: Platform boundaries](11-decisions/ADR-0001-platform-boundaries.md)
- [ADR-0002: Payments, plugins, tooling, and AI policy](11-decisions/ADR-0002-payments-plugins-ai-policy.md)
- [ADR-0003: First-party native PHP encryption engine & Rust core](11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md)

## Antigravity Rules, Environment & Workspace Skills

Read the repository-root [AGENTS.md](../AGENTS.md) and workspace rules ([architecture](../.agents/rules/architecture.md), [security](../.agents/rules/security.md), [testing](../.agents/rules/testing.md)), plus the cloud setup manifest [`.agents/environment.json`](../.agents/environment.json).

Workspace Agent Skills (`agentskills.io` standard):
- [wallphp-architecture](../.agents/skills/wallphp-architecture/SKILL.md)
- [wallphp-security-audit](../.agents/skills/wallphp-security-audit/SKILL.md)
- [wallphp-php-compat](../.agents/skills/wallphp-php-compat/SKILL.md)
- [wallphp-billing-licensing](../.agents/skills/wallphp-billing-licensing/SKILL.md)
- [wallphp-release-gate](../.agents/skills/wallphp-release-gate/SKILL.md)

---

Older documents under `docs/00-PROJECT-OVERVIEW` through `docs/07-REFERENCES` (except superseded canonical specs such as `UI-UX.md`, `DATABASE.md`, and `INFRASTRUCTURE.md`) are retained as historical planning records. This WALLPHP blueprint supersedes conflicting architecture statements.

Compatibility rows remain `Planned`, `Unknown`, or `Vendor-stated` until exact-environment tests produce reproducible evidence. A green Ubuntu test does not imply Windows support. Static AI directives govern compliant AI systems and IDEs; technical controls raise attack cost without stopping a privileged host administrator inspecting local execution.
