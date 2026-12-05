# WALLPHP System Architecture

## Style
Use a modular monolith for the desktop and one separate Go owner API. Desktop owns scanning, code-generation orchestration, vendor invocation, packaging and local validation. API owns customer and license authority. No microservices are needed for MVP.

## Context diagram
~~~mermaid
flowchart TB
  OP["Developer / Release Engineer"] --> UI["WALLPHP Desktop<br/>Wails + Svelte"]
  UI --> CORE["Go Application Core"]
  CORE --> LOCAL[("SQLite")]
  CORE --> GEN["Code Generation Engine"]
  CORE --> PROTECT["Protection Orchestrator"]
  PROTECT --> CUBE["Official PHPcube Adapter"]
  PROTECT --> ION["Official ionCube Adapter"]
  CORE --> VALIDATE["Validation Lab"]
  VALIDATE --> UBUNTU["Ubuntu Test Targets"]
  VALIDATE --> WINDOWS["Windows Test Targets"]
  CORE <-->|HTTPS / JSON| API["Go Owner API"]
  API --> DB[("MySQL")]
  VALIDATE --> REPORT["Evidence & Build Report"]
~~~

## Desktop modules
1. Desktop Shell — navigation, projects, theme and accessibility.
2. Project Registry — source root, framework and dependency metadata.
3. Code Generation Orchestrator — requirements, templates, file plan and tests.
4. Safe Scanner — inventory, exclusions, path checks and source hashes.
5. Build Pipeline — job state, cancellation, isolated workspace and event stream.
6. Vendor Adapter Host — executable discovery, version/license checks and process supervision.
7. Runtime Inspector — PHP SAPI/ABI, modules, loader and environment fingerprint.
8. Package Builder — package layout, manifests, signatures and deployment notes.
9. Validation Coordinator — environment selection, smoke tests and evidence.
10. License Client — owner API and signed entitlement verification.
11. Report Service — readable and JSON reports.

~~~mermaid
flowchart LR
  UI["Svelte UI"] --> APP["Go Application Services"]
  APP --> PROJECT["Project Registry / Scanner"]
  APP --> GEN["Code Generator"]
  APP --> PIPE["Build Pipeline"]
  PIPE --> ADAPT["Vendor Adapters"]
  APP --> RUNTIME["Runtime Inspector"]
  APP --> PACK["Package Builder"]
  APP --> TEST["Validation Coordinator"]
  APP --> LIC["License Client"]
  APP --> REPORT["Report Service"]
  APP --> DB[("SQLite")]
  LIC <-->|HTTPS| API["Go Owner API"]
  API --> MYSQL[("MySQL")]
~~~

## Build state machine
~~~mermaid
stateDiagram-v2
  [*] --> Draft
  Draft --> Preflight
  Preflight --> Blocked: prerequisite failure
  Preflight --> Ready: checks pass
  Ready --> Running
  Running --> Validating
  Running --> Failed
  Running --> Cancelled
  Validating --> Passed
  Validating --> Failed
  Passed --> Packaged
  Blocked --> Draft
  Failed --> Draft
  Cancelled --> Draft
  Packaged --> [*]
~~~

Persist transitions with timestamps and diagnostics. A process exit code alone does not prove a valid deployment.

## Data ownership
SQLite: local project references, profiles, jobs, report metadata and preferences. MySQL: users, roles, products, licenses, activations and server audit records. Filesystem: source, workspaces, generated/protected output and bounded logs. Vendor installations: licensed encoders/loaders. Private signing keys remain server-side/offline.

## Privacy and hosting boundaries
Local-first by default. If AI is used, disclose what prompt/context is sent and require consent before proprietary source transmission. Windows desktop is a control plane, not a PHP runtime loader. Hosting providers are targets, not machines WALLPHP can assume it controls.