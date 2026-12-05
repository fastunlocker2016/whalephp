# WALLPHP Roadmap

All phases are planned. Dates and compatibility claims follow vendor access and test evidence. Phase status must be updated only from merged code and reproducible CI/test evidence.

## Phase 0 — Product/design approval
Confirm name/trademark, UX prototype, Go/Wails architecture, data model, threat model, vendor rights and initial Ubuntu/Windows/PHP matrix.
**Exit:** approved ADRs, UI prototype, vendor capability records and test plan.

## Phase 1 — Desktop foundation
Wails shell, modern UI, project registry, safe scanner, SQLite, job state machine, reports, PHP runtime fingerprint and fake adapters.
Detailed implementation specification: [Phase 1 Implementation Blueprint](07-implementation/PHASE-1-IMPLEMENTATION-BLUEPRINT.md).
**Exit:** import/inspect project and dry-run without modifying source; separate Ubuntu and Windows CI evidence; scanner, persistence, job and UI acceptance tests pass.

## Phase 2 — Code Studio
Official Laravel scaffolding, Go/Rust templates, 10–20 logical layer profiles, diff preview, tests, CI and deployment generation.
**Exit:** generated sample projects pass language-native build/test gates.

## Phase 3 — Protection Studio
PHPcube and ionCube adapters, single/multiple/folder/ZIP processing, exclusions, dry-run, isolated workspace, manifests and vendor license checks.
**Exit:** licensed builds pass exact supported runtime tests.

## Phase 4 — Runtime and Extension Manager
PHP ABI/SAPI inspection, loader detection, DLL/SO metadata, vendor package references, cPanel/Hostinger preflight and evidence registry.
**Exit:** unsupported/mismatched combinations blocked with actionable diagnostics.

## Phase 5 — Validation Lab
Ubuntu/Windows workers, PHP matrix, Laravel protected-output tests, CLI/FPM parity, archive fuzzing, process failure tests, SBOM and dependency audits.
**Exit:** reproducible release-candidate evidence.

## Phase 6 — Owner licensing
Go API, MySQL, roles, products, license lifecycle, signed entitlements, activations, audit, key rotation and recovery.
**Exit:** lifecycle and offline/revocation trade-offs tested.

## Phase 7 — Packaging/deployment
Windows installer, optional Linux package, signed updates, deployment bundles, cPanel/Hostinger guides, rollback and support runbooks.
**Exit:** install/upgrade/deploy/recovery tests pass.

## Phase 8 — Hardening/ecosystem
Independent security review, fuzzing, penetration test, further vendor adapters, ARM/Linux targets by demand and optional team/CI workflows.

## Priority
Do not build a proprietary PHP Zend loader in early phases. First prove value through vendor adapters, code generation, compatibility checks, secure packaging and UX. A custom extension requires a separate feasibility study and security review.
