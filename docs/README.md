# WHALE PHP PROTECT — Documentation Index

Read the product, architecture, UI/UX, and database specifications first; then follow the implementation phases.

| Order | Document | Purpose |
|---|---|---|
| 1 | [Project overview](00-PROJECT-OVERVIEW/README.md) | Scope and user workflow |
| 2 | [Architecture](01-DESIGN/ARCHITECTURE.md) | Go-first system design |
| 3 | [UI/UX](01-DESIGN/UI-UX.md) | Modern desktop experience |
| 4 | [Database](02-INFRASTRUCTURE/DATABASE.md) | SQLite and MySQL data model |
| 5 | [Technology stack](02-INFRASTRUCTURE/TECHNOLOGY-STACK.md) | Frameworks and dependencies |
| 6 | [Roadmap](ROADMAP.md) | Milestones and gates |
| 7 | [M01 Foundation](01-PHASE-M01-FOUNDATION/README.md) | Desktop and project inspection |
| 8 | [M02 Engine adapters](02-PHASE-M02-ENGINE-ADAPTERS/README.md) | Official vendor integrations |
| 9 | [M03 Protected builds](03-PHASE-M03-PROTECTED-BUILDS/README.md) | Build and runtime validation |
| 10 | [M04 PHP compatibility](04-PHASE-M04-PHP-COMPATIBILITY/README.md) | Evidence-based version matrix |
| 11 | [MVP plan](04-PHASE-M04-PHP-COMPATIBILITY/MVP-PLAN.md) | MVP scope and acceptance criteria |
| 12 | [M05 Licensing](05-PHASE-M05-LICENSING-RELEASE/README.md) | Owner API and release |
| 13 | [Security](06-SECURITY/SECURITY.md) | Threat model and secure engineering |
| 14 | [Compatibility registry](07-REFERENCES/ENGINE-COMPATIBILITY.md) | Vendor evidence |

## Architecture decisions

- Go is primary for desktop logic, engine adapters, and owner API.
- Wails hosts the desktop app; Svelte and TypeScript provide the UI.
- SQLite stores desktop-local data; MySQL stores owner-service data.
- Rust is optional for a demonstrated low-level requirement.
- C or C# is limited to specific interoperability needs.
- PHPcube and ionCube remain independent, official, licensed vendor engines.

## Planning rules

1. Finalize architecture, UI/UX, database, and security boundaries before implementation.
2. Keep modules cohesive and avoid unnecessary layers, services, and dependencies.
3. Every phase needs tests and an explicit exit gate.
4. Never mark a PHP/encoder/loader combination Supported without vendor evidence and reproducible runtime tests.
5. Record architecture changes in the relevant design document.