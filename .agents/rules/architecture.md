---
trigger: always_on
description: WALLPHP architecture invariants for implementation tasks.
---

# Architecture Invariants

- Go is primary for application services, adapters, orchestration and owner API.
- Wails hosts the desktop app; Svelte and TypeScript implement the UI.
- Keep a modular monolith until evidence justifies service separation.
- SQLite is local metadata; MySQL is owner-service data.
- Separate code generation, protection, runtime validation, packaging and licensing.
- Generated code is a template output, not proof of correctness.
- PHP extensions use the Zend native module ABI; Go executables and plugins are not PHP DLL/SO modules.
- Require an ADR for new language, database, runtime or service boundaries.