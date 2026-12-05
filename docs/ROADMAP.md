# WHALE PHP PROTECT — Development Roadmap

Work phases in order. A phase may be started only after its dependencies are satisfied.

| Sequence | Phase | Main output | Dependency | Exit condition |
|---|---|---|---|---|
| 00 | Project baseline | Product scope and architecture | None | Baseline approved |
| 01 | M01 Foundation | WPF shell, Rust core, scanner, SQLite, dry-run | 00 | M01 tests pass |
| 02 | M02 Engine adapters | PHPcube and ionCube adapter contracts | 01 | Adapter contract tests pass |
| 03 | M03 Protected builds | First official encoder output and Linux test | 01, 02 | One verified build passes |
| 04 | M04 PHP compatibility | PHP 8.0–8.6 matrix and future detection | 01–03 | Evidence-backed matrix |
| 05 | M05 Licensing and release | Owner API, signed licenses, installer | 01–04 | Release candidate passes |

## Rules

- Keep phase directories numbered and stable.
- Do not mark a phase complete without tests and evidence.
- Do not claim PHP 8.6+ compatibility before vendor support and runtime verification.
- Keep all detailed specifications under `docs/`.
- Update the documentation index when adding a new phase or reference.
