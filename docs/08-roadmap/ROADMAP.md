# WALLPHP Roadmap

All phases are planned. Dates and compatibility claims follow vendor access and reproducible test evidence. Phase status must be updated only from merged code and independent Ubuntu/Windows CI and test evidence.

Detailed execution references: [Master Engineering Plan](../07-implementation/ENGINEERING-PLAN.md) | [Engineering Mind Map](../07-implementation/ENGINEERING-MIND-MAP.md) | [ADR-0001](../11-decisions/ADR-0001-platform-boundaries.md) | [ADR-0002](../11-decisions/ADR-0002-payments-plugins-ai-policy.md).

## Phase 0 — Product, architecture, security & design approval *(Completed — PR #3 merged `35e29a3`)*
Confirm name/trademark, desktop UX and WCAG 2.1 AA design system ([UI-UX.md](../01-DESIGN/UI-UX.md), [DESIGN-SYSTEM.md](../01-DESIGN/DESIGN-SYSTEM.md)), Go / Wails v2 / pure-Go SQLite architecture, SQLite + MySQL schemas ([DATABASE.md](../02-INFRASTRUCTURE/DATABASE.md)), local-first GDPR/CCPA privacy policy ([PRIVACY-POLICY.md](../05-security/PRIVACY-POLICY.md)), AI-policy & anti-nulling spec ([AI-PROTECTION-AND-ANTI-NULLING.md](../05-security/AI-PROTECTION-AND-ANTI-NULLING.md)), provider-agnostic MoR billing architecture ([PAYMENT-AND-BILLING-SYSTEM.md](../01-architecture/PAYMENT-AND-BILLING-SYSTEM.md)), dual-layer Skill & Plugin design ([SKILL-AND-PLUGIN-SYSTEM.md](../01-architecture/SKILL-AND-PLUGIN-SYSTEM.md)), `.agents/environment.json`, workspace Agent Skills, vendor rights, and initial Ubuntu/Windows/PHP matrix.
**Exit:** approved ADRs, UI/design specs, validated JSON policies and `SKILL.md` frontmatter, vendor capability records, and test plan.

## Phase 1 — Desktop foundation (local-first inspection & dry-run MVP) *(Completed — PR #4 merged `8499600`)*
Wails v2 shell (Ubuntu 24.04 `-tags webkit2_41`, Windows `WebView2`), Svelte 5 / TypeScript UI (Dark Neutral & Crisp Daylight themes), project registry, bounded read-only safe scanner, pure-Go `modernc.org/sqlite`, cancellable job state machine, SHA-256 verified reports, PHP CLI runtime fingerprint (with `Unknown / not inspected` Web/FPM separation), static AI opt-out generator & fail-closed anti-nulling verifier (`AN-001`–`AN-006`), Tier-1 Ed25519-signed declarative Skill Pack loader, and vendor preflight adapters.
Detailed implementation specifications: [Phase 1 Implementation Blueprint](../07-implementation/PHASE-1-IMPLEMENTATION-BLUEPRINT.md) and [Master Engineering Plan](../07-implementation/ENGINEERING-PLAN.md).
**Exit:** import/inspect project and dry-run without modifying source; separate Ubuntu and Windows CI evidence; scanner, persistence, AI-policy/anti-nulling, skill verification, job, and keyboard/accessibility UI acceptance tests pass.

## Phase 2 / 4 — Code Studio (Laravel 13 Generator, Laravel Security Guard & Live Protected Laravel Validation) *(In Delivery)*
Official Composer Laravel 13 (`^13.0`, PHP 8.3–8.5) scaffolding and air-gapped offline blueprint generation (`internal/codegen`), 14 logical layer profiles with rationale (zero empty abstractions), read-only **Laravel Security Guard** (`LSG-001`–`LSG-012` + `AN-001`–`AN-006`) with fuzzing (`FuzzAuditLaravelSecurity`), native Laravel gates (`composer validate --strict`, `php -l`, `artisan migrate` up/down, `config:cache`/`route:cache`/`view:cache`, `php artisan test`, `composer audit`), live WALLPHP Laravel-safe protection + CLI/HTTP/4-vector anti-tamper validation, and Svelte 5 **Code Studio** view (`Alt+4`). Go/Rust service templates follow in subsequent Code Studio milestones.
**Exit:** generated sample Laravel 13 projects pass native Composer, syntax, boot, migration, cache, test, security guard, and live protected execution gates on reproducible host evidence without claiming automatic 100% production readiness.

## Phase 3 — Protection Studio & hardened archives *(Completed — PR #5 merged `f6d5e87`)*
Hardened ZIP archive validator/extractor with fuzzing (`FuzzSafeArchiveExtract`), official licensed PHPcube V2 and ionCube Encoder 15 CLI adapters (argument arrays, secret redaction), standard AES-256-GCM + Ed25519 `WALLPHP-ENV-V1` runtime envelope & live PHP CLI/HTTP/4-vector fail-closed anti-tamper validator, Laravel-safe `DefaultLaravelPolicy()`, isolated workspaces, Ed25519-signed `manifest.sig` + static AI opt-out bundles, Svelte 5 **Protection Studio**, and loopback-only local RPC preview server. Tier-2 pure-Go `wazero` Wasm plugins remain gated behind a future dedicated security ADR.
**Exit:** source SHA-256 unchanged post-build; live PHP 8.3.6 (local) & PHP 8.5.4 (Ubuntu CI, incl. strict-mode `xdebug` rejection) + independent Windows CI builds pass; archive/process negative tests pass.

## Phase 4 — Runtime and Extension Manager
Full PHP ABI/SAPI inspection (`ZEND_MODULE_API_NO`, NTS/ZTS, debug/release, glibc/musl, Windows VC toolset, CLI vs. Web/FPM), loader detection, DLL/SO metadata, vendor package references, read-only cPanel/WHM and Hostinger preflight, and reproducible evidence registry.
**Exit:** unsupported/mismatched combinations and restricted shared-hosting environments fail `Blocked` with actionable diagnostics; zero unapproved `php.ini` changes.

## Phase 5 — Validation Lab
Independent Ubuntu (glibc/musl) and Windows x64 workers, exact PHP minor/SAPI matrix, protected Laravel boot/migration/feature tests, CLI/FPM parity, continuous Go fuzzing (`internal/archive`, `internal/scanner`, `internal/antinulling`), process failure chaos tests, SBOM, secret scanning, and dependency audits.
**Exit:** reproducible release-candidate evidence packet with commit SHA and zero unresolved critical/high vulnerabilities.

## Phase 6 — Owner API, MySQL & MoR billing / licensing
Single modular Go 1.24 Owner API (`cmd/wallphp-api`), MySQL 8.x (`users`, `products`, `plans`, `orders`, `subscriptions`, `payment_events`, `licenses`, `activations`, `audit_logs`, `signing_keys`), provider-agnostic `PaymentProvider` adapters for **Paddle Billing** (primary B2B MoR), **Polar.sh** (secondary Developer MoR), and **Stripe** (enterprise option) — excluding retiring Lemon Squeezy (Nov 2026 / Mar 2027 sunset) — hosted checkout/portals only (PCI-DSS SAQ-A), idempotent webhook ingestion, KMS/HSM Ed25519 entitlement signing, key rotation (`kid`), offline grace policy, and AI opt-out HTTP edge headers (`Content-Usage`, `X-Robots-Tag`).
**Exit:** webhook signature/replay/idempotency, refund/chargeback revocation, activation concurrency, key rotation, and offline grace tests pass against MySQL.

## Phase 7 — Packaging, signed updates & operations
Signed Windows installer, optional Linux `.deb`/AppImage package, Ed25519-signed update manifests, deployment bundles (without unauthorized vendor loaders), cPanel/Hostinger guides, encrypted MySQL backup/restore drill verification, rollback, and support runbooks.
**Exit:** install, upgrade, deploy, backup/restore, and recovery tests pass independently on target platforms.

## Phase 8 — Hardening & ecosystem
Independent third-party security review and penetration test, extended fuzzing, optional Tier-2 `wazero` Wasm third-party plugins (after dedicated security ADR), further vendor adapters after legal/CLI review, ARM64 Linux targets by demand, Wails v3 / Go 1.26 upgrade evaluation via ADR, and optional team/CI workflows.

## Priority
Do not build a proprietary PHP Zend loader in early phases. First prove value through official vendor adapters, code generation, compatibility checks, AI-policy/anti-nulling integrity, secure packaging, and calm desktop UX. A custom PHP Zend extension requires a separate feasibility study, ADR, and security review.
