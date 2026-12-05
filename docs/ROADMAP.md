# WHALE PHP PROTECT — Development Roadmap

The project follows a design-first approach. Architecture, UX, data ownership, and security boundaries are agreed before implementation.

| Sequence | Phase | Main output | Exit condition |
|---|---|---|---|
| 00 | Product and design baseline | Approved scope, architecture, UI/UX, database | Design review accepted |
| 01 | M01 Foundation | Go/Wails shell, scanner, SQLite | Desktop workflow and tests pass |
| 02 | M02 Engine adapters | PHPcube and ionCube adapters | Adapter contract tests pass |
| 03 | M03 Protected builds | Isolated builds and Linux validation | Exact combination passes |
| 04 | M04 PHP compatibility | PHP 8.0–8.6 matrix and future detection | Evidence-backed matrix |
| 05 | M05 Owner licensing | Go API, MySQL, signed licenses | Authorization tests pass |
| 06 | Security verification | Threat review, dependency audit, fuzzing | Security gate passes |
| 07 | Release | Installer, updates, documentation | Release checklist passes |

## Design baseline

- Go is the primary language for desktop application services, engine adapters, and owner API.
- Use Wails with Svelte/TypeScript for a polished Windows desktop experience.
- Use SQLite locally and MySQL centrally; do not add extra databases without a requirement.
- Finalize screen layouts, navigation, user journeys, schema, and diagrams before implementation.

## Delivery rules

- Keep the MVP focused on project import, inspection, engine selection, safe builds, and clear reports.
- Keep PHPcube and ionCube as independent adapters around official licensed tools.
- Make no compatibility claims without exact vendor and runtime test evidence.
- Do not add Rust, C, or C# unless a concrete technical need is documented.
- Avoid microservices, plugin systems, or generic frameworks unless the product needs them.