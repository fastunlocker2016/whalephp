# WhalePHP Documentation (`v2.0.0`)

Welcome to the canonical documentation hub for **WhalePHP** (`fastunlocker2016/whalephp`), a **100% first-party, fully licensed PHP encryption, native bytecode protection, multi-language code generation, and security governance platform**.

The documentation is organized into **7 clean directories** with zero legacy duplicates:

---

## 1. Architecture & Desktop UX (`docs/01-architecture/`)

- [System Architecture](01-architecture/SYSTEM-ARCHITECTURE.md) — Go 1.26+ modular monolith, Rust `libwallphp_crypto.a`, hardened runtime-only & builder C PHP Zend extensions `whalephp.so`, Wails v2 + Svelte 5 desktop shell, SQLite + MySQL 8.x split
- [Engine Design](01-architecture/ENGINE-DESIGN.md) — First-party native PHP bytecode engine (`WPHP04` / `WPHPBC04` String Vault) & zero-extension portable envelope architecture
- [Artifact & Extension Layout](01-architecture/ARTIFACT-AND-EXTENSION-LAYOUT.md) — Isolated build workspaces, ABI-matched extension directories, and `0600` keyrings outside webroot
- [Database Design (SQLite + MySQL)](01-architecture/DATABASE.md) — Local pure-Go SQLite desktop state (including `license_state` watermark) vs. MySQL 8.x Owner API schema
- [Infrastructure Architecture](01-architecture/INFRASTRUCTURE.md) — Self-contained local workstation operation + MySQL 8.x Owner API deployment topology
- [Payment & Billing System](01-architecture/PAYMENT-AND-BILLING-SYSTEM.md) — Provider-agnostic Merchant-of-Record billing (Paddle Billing, Polar.sh, Stripe; PCI-DSS SAQ-A; Lemon Squeezy 410 Gone)
- [Skill & Plugin System](01-architecture/SKILL-AND-PLUGIN-SYSTEM.md) — Workspace Agent Skills, Tier-1 Ed25519-signed declarative skill packs, and Tier-2 `wazero` Wasm boundary
- [Desktop UI/UX Specification](01-architecture/UI-UX.md) — 10-view presentational Wails + Svelte 5 workspace, keyboard shortcuts, and WCAG 2.1 AA flows
- [Desktop Design System](01-architecture/DESIGN-SYSTEM.md) — Dark Neutral & Crisp Daylight color tokens, typography, and component anatomy

## 2. Encryption Engine & Code Generation (`docs/02-encryption/`)

- [WhalePHP `WPHP04` & `WPHPBC04` Format Specification](02-encryption/WHALEPHP-FORMAT-SPEC.md) — **Canonical `v2.0.0` wire spec**: ASCII-armored `/* WHALEPHP:B64:... WHALEPHP:END */`, `WPHPBC04` String-Literal Vault + opt-in Private-Symbol Stripping, hybrid `.whalelic` runtime licensing, Ed25519 signed CRL (`revocations.sig.json`), HMAC anti-rollback watermark, opaque `sha256:<hex>` path binding, and `whalephp.*` INI directives
- [Live Before & After Encryption Demo (`WPHP03` / `WPHPBC03`)](02-encryption/ENCRYPTION-DEMO-BEFORE-AFTER.md) — Byte-accurate PHP 8.3 capture showing source -> armored bytecode -> authorized execution + fail-closed attack & revocation proof
- [Protection Pipeline](02-encryption/PROTECTION-PIPELINE.md) — Safe archive ingestion, Laravel-safe exclusion policies, isolated output builds, and automatic key vault management
- [4-Language Code Generation (`CODE-GENERATION.md`)](02-encryption/CODE-GENERATION.md) — Proprietary project generation & native compiler gates for Laravel 13, Pure Modern PHP 8.3–8.5, Go, and Rust

## 3. Security, Privacy & Anti-AI Regulations (`docs/03-security/`)

- [Threat Model](03-security/THREAT-MODEL.md) — End-to-end adversary model, trust boundaries, and cryptographic mitigations
- [Anti-AI Decoding, Anti-RE & Catastrophe-Prevention Regulations (`REG-01`–`REG-12`)](03-security/ANTI-AI-AND-ANTI-RE-REGULATIONS.md) — Enforced automatically via `wallphp-cli audit-regulations`
- [AI Protection & Anti-Nulling Specification (`AN-001`–`AN-007`)](03-security/AI-PROTECTION-AND-ANTI-NULLING.md) — Static AI opt-out directives, Ed25519 `manifest.sig`, and secret/tamper scanning
- [Reverse-Engineering Threats Analysis](03-security/REVERSE-ENGINEERING-THREATS.md) — 1-symbol ELF lockdown, pre-decrypt anti-debugger guard, immutable `RINIT` host capture, `WPHPBC04` String Vault, and honest client-side limits
- [Formal Privacy Policy (GDPR & 2026 CCPA/CPRA)](03-security/PRIVACY-POLICY.md) & [Public Privacy Summary](../PRIVACY.md)

## 4. Target Platforms & Operations (`docs/04-platforms/`)

- [Platform & PHP Compatibility Matrix](04-platforms/COMPATIBILITY-MATRIX.md) — Exact PHP 8.1–8.5 `ZEND_MODULE_API_NO` matrix, Ubuntu vs. Windows evidence separation, and hosting compatibility
- [Deployment Profiles & Production Hardening](04-platforms/DEPLOYMENT-PROFILES.md) — PHP-FPM, CLI, OPcache `zend_system_id`, `0600` keyring rotation, `.whalelic` + signed CRL revocation, and PIE `composer.json` installation

## 5. Verification & Testing (`docs/05-testing/`)

- [Testing Strategy](05-testing/TEST-STRATEGY.md) — Go race/fuzz gates, zero-crate Rust clippy/tests, C Zend extension matrix (PHP 8.1–8.5 + 1-symbol ELF gate), 12-vector red-team suite, Go↔Rust cross-language Ed25519 interop, Vitest/a11y, and live browser QA

## 6. Engineering Plans & Roadmap (`docs/06-roadmap/`)

- [Canonical Roadmap (`v2.0.0`)](06-roadmap/ROADMAP.md) — Completed milestones through `v2.0.0` and upcoming multi-platform / PQC work
- [Master Engineering Plan](06-roadmap/ENGINEERING-PLAN.md) — Unified architecture & delivery reference
- [Engineering Mind Map](06-roadmap/ENGINEERING-MIND-MAP.md) — Visual system breakdown

## 7. Architecture Decision Records (`docs/07-decisions/`)

- [ADR-0001: Platform Boundaries](07-decisions/ADR-0001-platform-boundaries.md)
- [ADR-0002: Payments, Plugins, Tooling & AI Policy](07-decisions/ADR-0002-payments-plugins-ai-policy.md)
- [ADR-0003: First-Party Native PHP Encryption Engine & Rust Core](07-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md)
- [ADR-0004: Automated Native Binary PHP Bytecode (`WPHP02`) & 4-Language Code Studio](07-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md)
- [ADR-0005: Anti-AI Bytecode Hardening, Key Revocation & Tier-0 Split Execution](07-decisions/ADR-0005-anti-ai-bytecode-hardening-and-catastrophe-isolation.md)
- [ADR-0006: WhalePHP `v1.0.0` Armored `WPHP03`, `whalephp` Module & Codebase Cleanup](07-decisions/ADR-0006-whalephp-v1-armored-wphp03-and-repo-reorg.md)
- [ADR-0007: WhalePHP `v2.0.0` Full Licensing Authority, `WPHP04`/`WPHPBC04` Hardening & MySQL Owner API](07-decisions/ADR-0007-v2-full-licensing-and-re-hardening.md)

---

## Repository Governance, CI & Agent Skills

- [Security & Anti-Leak Policy](../SECURITY.md) | [Changelog](../CHANGELOG.md) | [Contributing Guide](../CONTRIBUTING.md) | [Authoritative `VERSION`](../VERSION)
- [Local Anti-Leak Git Hook](../.githooks/pre-commit) & [Installer](../scripts/install-git-hooks.sh) | [`.aiignore`](../.aiignore)
- [CI Workflow](../.github/workflows/ci.yml) | [Security Scan Workflow](../.github/workflows/security-scan.yml) | [Release Workflow](../.github/workflows/release.yml)
- [AI Directives Pack](../policies/ai-directives/robots.txt) (`robots.txt`, [`ai.txt`](../policies/ai-directives/well-known/ai.txt), [`ai.json`](../policies/ai-directives/well-known/ai.json), [`tdmrep.json`](../policies/ai-directives/well-known/tdmrep.json), [`ide-ignore.template`](../policies/ai-directives/ide-ignore.template))
- [AGENTS.md](../AGENTS.md) | [Architecture Rules](../.agents/rules/architecture.md) | [Security Rules](../.agents/rules/security.md) | [Testing Rules](../.agents/rules/testing.md)
- Workspace Skills: [wallphp-architecture](../.agents/skills/wallphp-architecture/SKILL.md) · [wallphp-security-audit](../.agents/skills/wallphp-security-audit/SKILL.md) · [wallphp-php-compat](../.agents/skills/wallphp-php-compat/SKILL.md) · [wallphp-billing-licensing](../.agents/skills/wallphp-billing-licensing/SKILL.md) · [wallphp-release-gate](../.agents/skills/wallphp-release-gate/SKILL.md)

---

> **Honesty & Compatibility Invariant (`REG-12`):** Compatibility rows remain `Planned` or `Unknown` until exact-environment tests produce reproducible evidence. A green Ubuntu test does not imply Windows support. WhalePHP's native `WPHP04`/`WPHPBC04` engine dramatically raises static, dynamic, and AI-assisted reverse-engineering cost, but no client-side PHP loader can mathematically stop a privileged `root` host administrator inspecting live CPU/RAM execution.
