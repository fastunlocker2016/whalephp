# WHALE PHP PROTECT

Owner-controlled PHP protection orchestration platform.

**Primary language:** Go  
**Desktop:** Wails + Svelte/TypeScript  
**Owner API:** Go  
**Local database:** SQLite  
**Owner database:** MySQL

## Overview

WHALE PHP PROTECT is a Windows desktop application for managing PHP projects, integrating officially licensed PHP protection engines, validating Linux runtime compatibility, and managing WHALE customer licenses.

WHALE provides project management, safe scanning, build orchestration, compatibility checks, integrity manifests, reports, and owner licensing. It does not reimplement or bypass PHPcube or ionCube technology.

## Architecture decisions

| Area | Choice | Responsibility |
|---|---|---|
| Primary language | Go | Desktop logic, engine adapters, owner API |
| Desktop shell | Wails | Native Windows application |
| UI | Svelte + TypeScript | Modern, reusable interface |
| Local storage | SQLite | Projects, preferences, build history |
| Owner service | Go HTTP API | Authentication and license workflows |
| Owner storage | MySQL | Customers, licenses, activations, audit |
| Vendor engines | Official PHPcube and ionCube | Licensed protection operations |
| Runtime target | Linux x86_64 initially | Protected-build validation |

Rust is optional only for a proven low-level requirement. C or C# may be used only for a specific vendor/platform interoperability need. They are not default application languages.

## Architecture diagram

~~~mermaid
flowchart LR
  UI["Wails Desktop<br/>Svelte UI"] --> APP["Go Application Core"]
  APP --> SCAN["Project Scanner"]
  APP --> BUILD["Build Coordinator"]
  BUILD --> PHP["PHPcube Adapter"]
  BUILD --> ION["ionCube Adapter"]
  APP --> DB[("SQLite")]
  APP <-->|HTTPS / JSON| API["Go Owner API"]
  API --> MYSQL[("MySQL")]
~~~

## Engine integration

- Use official, licensed PHPcube and ionCube encoders.
- Call vendor tools through isolated Go process adapters.
- Use argument arrays, timeouts, cancellation, bounded output, and structured results.
- Build each engine independently from the original source project.
- Do not bundle vendor binaries or loaders without redistribution permission.
- Never bypass vendor licensing or loader checks.

## Compatibility policy

PHP 8.0–8.6 are explicit evaluation targets. Future versions are detected but remain unverified until vendor support and WHALE runtime tests pass. Track source syntax, encoder output, and matching runtime loader compatibility separately. Mark a combination Supported only after reproducible tests on the exact PHP, loader, Linux, and architecture combination.

## Security principles

- Safe path handling and bounded project scanning.
- Separate build workspaces; source remains unchanged.
- External processes invoked without shell-string interpolation.
- SHA-256 manifests for inputs and outputs.
- Vetted cryptographic libraries; no custom cryptography.
- Private license-signing keys stay server-side or in protected offline storage.
- No secrets in logs or source control.
- Never promise that runtime behavior is impossible to inspect on a customer-controlled server.

## Documentation

Start with the [documentation index](docs/README.md). Finalize architecture, UI/UX, database, and threat model before implementation.

## Planned implementation layout

~~~text
cmd/
  whale-desktop/
  whale-api/
internal/
  app/
  project/
  scanner/
  build/
  engines/phpcube/
  engines/ioncube/
  compatibility/
  licensing/
  storage/sqlite/
  storage/mysql/
frontend/
  src/
    routes/
    components/
    features/
    styles/
docs/
tests/
~~~

The exact package boundaries will be finalized in the design documents.