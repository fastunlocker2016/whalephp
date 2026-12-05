# WHALE PHP PROTECT — Documentation Index

All project documentation lives here and follows a numbered, phase-based sequence.

## Reading order

| Order | Directory | Purpose | Gate |
|---|---|---|---|
| 00 | [Project Overview](00-PROJECT-OVERVIEW/README.md) | Product scope, goals and terminology | Product baseline |
| 01 | [M01 Foundation](01-PHASE-M01-FOUNDATION/README.md) | Desktop shell, Rust core, scanner, SQLite | M01 acceptance |
| 02 | [M02 Engine Adapters](02-PHASE-M02-ENGINE-ADAPTERS/README.md) | PHPcube and ionCube integration contracts | M02 acceptance |
| 03 | [M03 Protected Builds](03-PHASE-M03-PROTECTED-BUILDS/README.md) | First vendor-encoded output and runtime tests | M03 acceptance |
| 04 | [M04 PHP Compatibility](04-PHASE-M04-PHP-COMPATIBILITY/README.md) | PHP 8.0–8.6+ target matrix and evidence | M04 acceptance |
| 05 | [M05 Licensing and Release](05-PHASE-M05-LICENSING-RELEASE/README.md) | Owner API, licenses, packaging and release | M05 acceptance |
| 06 | [Security](06-SECURITY/SECURITY.md) | Threat model and secure engineering rules | Security review |
| 07 | [References](07-REFERENCES/ENGINE-COMPATIBILITY.md) | Vendor compatibility evidence and links | Evidence review |

## Phase rules

1. Work phases in ascending order. A later phase may be designed early, but it cannot be marked complete until its dependencies pass.
2. Every phase has scope, dependencies, deliverables, acceptance criteria and exit gate.
3. Record implementation decisions and test evidence in the relevant phase directory.
4. Vendor encoder and loader capabilities must be confirmed from current official documentation and tests.
5. Never mark a PHP/engine/loader combination Supported without reproducible runtime evidence.

## Source of truth

- [MVP plan](04-PHASE-M04-PHP-COMPATIBILITY/MVP-PLAN.md)
- [Project roadmap](ROADMAP.md)
- [Security requirements](06-SECURITY/SECURITY.md)
- [Engine compatibility registry](07-REFERENCES/ENGINE-COMPATIBILITY.md)

The root README is a short repository entry point. Detailed specifications belong under `docs/`.
