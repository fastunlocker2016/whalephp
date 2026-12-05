# WHALE PHP PROTECT — System Architecture

## Goals

- Go is the primary language for desktop application logic, engine adapters, and owner API.
- Keep modules cohesive and avoid microservices.
- Keep vendor encoders external and replaceable through adapters.
- Keep local and server data models small.
- Organize the product around a clear user workflow.

## Technology decisions

| Concern | Decision |
|---|---|
| Primary language | Go |
| Desktop shell | Wails |
| UI | Svelte + TypeScript |
| Desktop core | Go |
| Owner API | Go HTTP service |
| Local storage | SQLite |
| Central storage | MySQL |
| Optional native component | Rust only for a proven requirement |
| Specific interop | C or C# only when required |

Wails provides a native desktop window and bridges the Svelte UI to Go methods. The frontend is TypeScript; business rules, scanning, builds, persistence, and API logic stay in Go.

## System context

~~~mermaid
flowchart TB
  USER["WHALE Operator"] --> DESKTOP["WHALE Windows Desktop"]
  DESKTOP --> LOCAL[("Local SQLite")]
  DESKTOP <-->|HTTPS / JSON| OWNER["WHALE Owner API (Go)"]
  OWNER --> CENTRAL[("MySQL")]
  DESKTOP --> PHPENGINE["Official PHPcube Encoder"]
  DESKTOP --> IONENGINE["Official ionCube Encoder"]
  PHPENGINE --> LINUX["Isolated Linux Runtime Tests"]
  IONENGINE --> LINUX
~~~

## Desktop component model

~~~mermaid
flowchart LR
  subgraph UI["Wails + Svelte UI"]
    NAV["Navigation"]
    PAGES["Overview / Projects / Engines"]
    BUILDS["Build Queue / Reports"]
    SETTINGS["Settings"]
  end
  subgraph CORE["Go Application Core"]
    APP["Application Services"]
    PROJECT["Project Inspection"]
    SCAN["Safe Scanner & Manifest"]
    COORD["Build Coordinator"]
    COMPAT["Compatibility Registry"]
    LIC["License Client"]
  end
  STORAGE[("SQLite")]
  PHP["PHPcube Adapter"]
  ION["ionCube Adapter"]
  NAV --> APP
  PAGES --> APP
  BUILDS --> APP
  SETTINGS --> APP
  APP --> PROJECT
  PROJECT --> SCAN
  APP --> COORD
  APP --> COMPAT
  APP --> LIC
  APP --> STORAGE
  COORD --> PHP
  COORD --> ION
~~~

### Responsibilities

- UI: display state and collect user intent; do not duplicate business rules.
- Application services: validate requests and coordinate use cases.
- Project inspection: read Composer metadata and identify PHP requirements.
- Scanner and manifest: safe filesystem traversal and hashing.
- Build coordinator: queue, cancellation, isolated workspaces, and reports.
- Engine adapters: vendor-specific detection and documented command invocation.
- Compatibility registry: evidence-based engine/PHP/loader state.
- License client: communicates with owner API and verifies signed entitlements.
- SQLite repositories: local persistence only.

## Owner API

The owner API is one Go service with versioned JSON endpoints. Suggested route groups:

- /api/v1/auth
- /api/v1/customers
- /api/v1/products
- /api/v1/licenses
- /api/v1/activations
- /api/v1/desktop/check

Keep business logic in internal Go packages and HTTP handlers thin. Access MySQL through a small repository layer with explicit SQL and migrations. Do not create a separate service per resource.

## Engine adapter boundary

Each adapter should detect installation/version, check documented prerequisites without exposing secrets, return capabilities with evidence, construct validated CLI arguments, run with cancellation and bounded output, and validate expected output.

PHPcube and ionCube must always build independently from the original project. Never chain encoded outputs unless both vendors explicitly document and support it.

## Build and validation flow

~~~mermaid
sequenceDiagram
  actor User
  participant UI as Svelte UI
  participant App as Go App Core
  participant DB as SQLite
  participant Engine as Vendor Adapter
  participant Test as Linux Test Runner
  User->>UI: Select project, engine, PHP target
  UI->>App: Request preflight
  App->>DB: Load project and profile
  App-->>UI: Compatibility and prerequisite summary
  User->>UI: Confirm build
  UI->>App: Start build
  App->>Engine: Run official encoder in isolated workspace
  Engine-->>App: Exit status and diagnostics
  App->>Test: Validate output on exact runtime
  Test-->>App: Runtime test evidence
  App->>DB: Save build, hashes, report
  App-->>UI: Final status and report
~~~

## Repository layout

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
  transport/
frontend/
  src/
    components/
    features/
    routes/
    styles/
migrations/
tests/
docs/
~~~

Use lowercase Go package names. Avoid circular dependencies and keep packages small.

## Language exceptions

Rust may be introduced only where profiling, memory-safety constraints, or a required native API provides a measurable advantage. C or C# may be introduced only for a documented vendor/platform interoperability requirement. Any exception needs a narrow interface, tests, and maintenance rationale.

## Architecture approval gate

Approve Wails packaging, WebView2 behavior, Svelte component strategy, Go package boundaries, SQL migration strategy, vendor CLI requirements, and Linux runtime-test strategy before implementation.