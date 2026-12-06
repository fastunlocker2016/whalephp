# WALLPHP Documentation (`v0.9.0`)

This is the canonical product, architecture, UX, security, privacy, billing, skill/plugin, native PHP bytecode engine, 4-language code generation, version control, implementation, and release specification index for **WALLPHP**.

## Release Governance, Version Control & Security Policy

- [Security & anti-leak policy](../SECURITY.md)
- [Changelog (SemVer)](../CHANGELOG.md)
- [Contributing & release tagging guide](../CONTRIBUTING.md)
- [Authoritative `VERSION` file](../VERSION)
- [Local anti-leak pre-commit hook](../.githooks/pre-commit) & [installer script](../scripts/install-git-hooks.sh)
- [CI workflow](../.github/workflows/ci.yml) | [Security & leak scan workflow](../.github/workflows/security-scan.yml) | [SemVer release workflow](../.github/workflows/release.yml)

## Product & Core Architecture

- [Product charter](00-product/PRODUCT-CHARTER.md)
- [Project overview](00-PROJECT-OVERVIEW/README.md)
- [System architecture](01-architecture/SYSTEM-ARCHITECTURE.md)
- [Design architecture overview](01-DESIGN/ARCHITECTURE.md)
- [Engine design](01-architecture/ENGINE-DESIGN.md)
- [Artifact and extension layout](01-architecture/ARTIFACT-AND-EXTENSION-LAYOUT.md)
- [Payment and billing system](01-architecture/PAYMENT-AND-BILLING-SYSTEM.md)
- [Skill and plugin system](01-architecture/SKILL-AND-PLUGIN-SYSTEM.md)
- [Technology stack](02-INFRASTRUCTURE/TECHNOLOGY-STACK.md)
- [Infrastructure architecture](02-INFRASTRUCTURE/INFRASTRUCTURE.md)
- [Database design (SQLite + MySQL)](02-INFRASTRUCTURE/DATABASE.md)

## Desktop UX & Design System

- [Desktop UI/UX specification](01-DESIGN/UI-UX.md)
- [Desktop design system](01-DESIGN/DESIGN-SYSTEM.md)

## Pipelines, Platforms & Testing

- [Code generation (Laravel 13, Pure Modern PHP, Go, Rust)](02-code-generation/CODE-GENERATION.md)
- [Protection pipeline (`WPHP02` Binary Bytecode, `WPHP01`, `WALLPHP-ENV-V1`)](03-protection/PROTECTION-PIPELINE.md)
- [Live Before & After Encryption Demo (`WPHPBC02` / `WPHP02` / Phase 10 `WPHP03`)](03-protection/ENCRYPTION-DEMO-BEFORE-AFTER.md)
- [Platform compatibility matrix](04-platforms/COMPATIBILITY-MATRIX.md)
- [Engine compatibility evidence registry](07-REFERENCES/ENGINE-COMPATIBILITY.md)
- [Testing strategy](06-testing/TEST-STRATEGY.md)

## Security, Privacy & AI Policy

- [Threat model](05-security/THREAT-MODEL.md)
- [Anti-AI Decoding, Anti-Reverse-Engineering & Catastrophe-Prevention Regulations (`REG-01`–`REG-12`)](05-security/ANTI-AI-AND-ANTI-RE-REGULATIONS.md)
- [Security engineering requirements](06-SECURITY/SECURITY.md)
- [AI protection and anti-nulling specification (`AN-001`–`AN-007`)](05-security/AI-PROTECTION-AND-ANTI-NULLING.md)
- [Formal privacy policy (GDPR & 2026 CCPA/CPRA)](05-security/PRIVACY-POLICY.md)
- [Public privacy summary](../PRIVACY.md)
- [Repository AI ignore policy](../.aiignore)
- [AI directive template: `robots.txt`](../policies/ai-directives/robots.txt)
- [AI directive template: `/.well-known/ai.txt`](../policies/ai-directives/well-known/ai.txt)
- [AI directive template: `/.well-known/ai.json`](../policies/ai-directives/well-known/ai.json)
- [AI directive template: `/.well-known/tdmrep.json`](../policies/ai-directives/well-known/tdmrep.json)
- [AI directive template: IDE ignore pack](../policies/ai-directives/ide-ignore.template)

## Implementation Plans, Phases & Roadmap

- [Master engineering plan](07-implementation/ENGINEERING-PLAN.md)
- [Engineering mind map](07-implementation/ENGINEERING-MIND-MAP.md)
- [Phase 1 implementation blueprint](07-implementation/PHASE-1-IMPLEMENTATION-BLUEPRINT.md)
- [Canonical Roadmap](08-roadmap/ROADMAP.md) & [Roadmap summary](ROADMAP.md)
- [Phase M01 — Foundation (Completed)](01-PHASE-M01-FOUNDATION/README.md)
- [Phase M02 — First-Party & Adapter Engine Contracts](02-PHASE-M02-ENGINE-ADAPTERS/README.md)
- [Phase M03 — Isolated Protected Builds](03-PHASE-M03-PROTECTED-BUILDS/README.md)
- [Phase M04 — PHP Compatibility Matrix](04-PHASE-M04-PHP-COMPATIBILITY/README.md) & [PHP 8.x Compatibility Plan](04-PHASE-M04-PHP-COMPATIBILITY/MVP-PLAN.md)
- [Phase M05 — Owner Licensing & Signed Releases](05-PHASE-M05-LICENSING-RELEASE/README.md)

## Research, Operations & Architecture Decisions

- [Vendor research](09-research/VENDOR-AND-MARKET-RESEARCH.md)
- [Reverse-engineering threat analysis](09-research/REVERSE-ENGINEERING-THREATS.md)
- [Deployment profiles & production hardening](10-operations/DEPLOYMENT-PROFILES.md)
- [ADR-0001: Platform boundaries](11-decisions/ADR-0001-platform-boundaries.md)
- [ADR-0002: Payments, plugins, tooling, and AI policy](11-decisions/ADR-0002-payments-plugins-ai-policy.md)
- [ADR-0003: First-party native PHP encryption engine & Rust core](11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md)
- [ADR-0004: Native binary PHP bytecode (`WPHP02`) & multi-language Code Studio](11-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md)
- [ADR-0005: Phase 10 Anti-AI bytecode hardening (`WPHP03`), key revocation & Tier-0 split execution](11-decisions/ADR-0005-anti-ai-bytecode-hardening-and-catastrophe-isolation.md)

## Antigravity Rules, Environment & Workspace Skills

Read the repository-root [AGENTS.md](../AGENTS.md) and workspace rules ([architecture](../.agents/rules/architecture.md), [security](../.agents/rules/security.md), [testing](../.agents/rules/testing.md)), plus the cloud setup manifest [`.agents/environment.json`](../.agents/environment.json).

Workspace Agent Skills (`agentskills.io` standard):
- [wallphp-architecture](../.agents/skills/wallphp-architecture/SKILL.md)
- [wallphp-security-audit](../.agents/skills/wallphp-security-audit/SKILL.md)
- [wallphp-php-compat](../.agents/skills/wallphp-php-compat/SKILL.md)
- [wallphp-billing-licensing](../.agents/skills/wallphp-billing-licensing/SKILL.md)
- [wallphp-release-gate](../.agents/skills/wallphp-release-gate/SKILL.md)

---

Compatibility rows remain `Planned`, `Unknown`, or `Vendor-stated` until exact-environment tests produce reproducible evidence. A green Ubuntu test does not imply Windows support. Static AI directives govern compliant AI systems and IDEs; technical controls raise attack cost without stopping a privileged host administrator inspecting local execution.
