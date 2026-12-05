# WHALE PHP PROTECT

Owner-controlled PHP protection orchestration platform.

> **Status:** Architecture and implementation plan  
> **Current milestone:** M01 — Desktop and native-core foundation  
> **Repository:** https://github.com/fastunlocker2016/whalephp

## Project overview

WHALE PHP PROTECT is planned as a Windows desktop application for managing PHP projects, integrating officially licensed PHP encoding engines, validating Linux runtime compatibility, and managing WHALE customer licenses.

WHALE will provide its own project workflow, build orchestration, integrity manifests, reporting, and owner licensing. It will not reimplement, extract, bypass, or claim ownership of proprietary PHPcube or ionCube encoder technology.

## Final architecture

| Layer | Technology | Responsibility |
|---|---|---|
| Desktop application | C# WPF, .NET 10 LTS | Dashboard, projects, settings, engine selection, build history |
| Native security core | Rust | Safe project scanning, build orchestration, hashing, validation, process control |
| Native interoperability | Minimal C17 FFI, only when required | Narrow platform/vendor interoperability |
| Local storage | SQLite | Projects, preferences, build metadata |
| Owner backend | PHP 8.x + MySQL 8 | Owner/customer accounts, licenses, activations, audit events |
| API | HTTPS + JSON | Desktop-to-owner-server communication |
| Signature scheme | Ed25519 using a vetted library | WHALE license and release-manifest signatures |
| Target customer runtime | Linux x86_64 | Runtime environment for protected PHP distributions |

The desktop application and Linux runtime are separate concerns. The Windows application orchestrates official encoders; it does not replace the vendor's Linux runtime loaders.

## Engine integration

### PHPcube adapter

- Integrate only the official, licensed PHPcube encoder and documented interfaces.
- Detect required Linux build environment and vendor prerequisites.
- Initially use an isolated Ubuntu x86_64 environment, such as WSL2, subject to vendor-supported installation requirements.
- Validate encoder availability, license status, selected PHP target, and output.
- Record exact encoder version and runtime requirements in each build report.
- Verify actual runtime compatibility before marking an output as supported.

### ionCube adapter

- Integrate the official, licensed ionCube Encoder using its documented command-line interface.
- Detect the installed encoder and validate its license.
- Configure only options supported by the installed encoder edition/version.
- Record target PHP version, encoder version, and matching Linux loader requirement.
- Verify output in a clean Linux test environment.

### Independent build profiles

Each engine produces an independent build from the original source tree:

- Original PHP project → PHPcube build.
- Original PHP project → ionCube build.

WHALE will not chain one vendor's encoded output into the other vendor's encoder unless both vendors explicitly document and support that workflow.

## Runtime compatibility policy

Initial compatibility targets for evaluation:

| Linux target | PHPcube | ionCube |
|---|---|---|
| x86_64 + PHP 8.3 | Verify against current vendor docs and loader | Verify against current encoder/loader matrix |
| x86_64 + PHP 8.4 | Verify against current vendor docs and loader | Verify against current encoder/loader matrix |
| x86_64 + PHP 8.5 | Verify against current vendor docs and loader | Verify against current encoder/loader matrix |
| ARM64 | Not assumed; vendor confirmation required | Not assumed; vendor confirmation required |

A target is marked **supported** only after a protected sample application passes an automated test on the exact Linux/PHP/loader combination. No compatibility claim is inferred from an encoder version alone.

## Security and memory-safety requirements

### Native core

- Prefer safe Rust; keep unsafe blocks small, documented, and reviewed.
- Use bounded reads and explicit size limits for files, archives, and manifests.
- Avoid unnecessary raw-pointer handling and manual allocation.
- Validate all paths and reject traversal outside the selected project/build workspace.
- Run external encoders as child processes with argument arrays, not shell-concatenated command strings.
- Apply timeouts, cancellation, exit-code checks, and bounded log capture.
- Use isolated temporary build directories and restrictive filesystem permissions.
- Clean temporary files on normal completion and recover safely after interruption.
- Use fuzzing and sanitizers where applicable; test error paths and malformed inputs.

### Cryptography and secrets

- Use established cryptographic libraries; do not write custom cryptographic algorithms.
- Use Ed25519 signatures for WHALE-issued licenses and release manifests.
- Keep license-signing private keys on the owner-controlled signing service or protected offline key storage; never embed them in the desktop client.
- Ship only the public verification key in the client.
- Use TLS for network communication and Windows DPAPI for appropriate local secrets.
- Do not log passwords, private keys, access tokens, license secrets, or source-code contents.

### Integrity and application hardening

- Generate SHA-256 manifests for source inputs and build outputs.
- Record build ID, timestamp, selected engine, encoder version, target PHP version, and runtime requirements.
- Sign release manifests where appropriate.
- Sign Windows releases with Authenticode when a code-signing certificate is available.
- Verify updates before installation.
- Maintain dependency inventories and vulnerability checks.
- Provide audit events for owner actions and license changes.

### Security limitations

No software can guarantee that protected PHP is impossible to inspect once it executes on a server controlled by a customer. Runtime data and behavior may be observable to a sufficiently privileged server administrator. WHALE must not promise "100% unbreakable" protection.

## WHALE owner licensing

The WHALE licensing service controls WHALE product entitlements independently from PHPcube and ionCube vendor licensing.

Planned license fields:

- License ID and product ID.
- Customer/account ID.
- Issued-at and expiry timestamps.
- Entitlements and activation policy.
- Optional domain or deployment binding.
- License status and revocation metadata.
- Signature/key identifier.

Planned owner backend tables:

| Table | Purpose |
|---|---|
| users | Owner and customer accounts |
| products | WHALE product definitions |
| licenses | License records and entitlements |
| activations | Domain/deployment activations |
| builds | Build metadata and history |
| audit_logs | Owner and administrative events |
| signing_key_metadata | Public-key IDs and rotation metadata; no private key material |

Online verification can support timely revocation. Offline signed licenses must have an expiry or refresh policy; immediate revocation cannot be guaranteed while a customer system remains disconnected. WHALE licensing does not replace or bypass vendor encoder licenses.

## Documentation

All specifications and phase plans are maintained under [`docs/`](docs/README.md). Start with the [documentation index](docs/README.md) and follow the numbered phases in order. The PHP 8.0–8.6+ compatibility MVP plan is in [`docs/04-PHASE-M04-PHP-COMPATIBILITY/MVP-PLAN.md`](docs/04-PHASE-M04-PHP-COMPATIBILITY/MVP-PLAN.md).

## Planned repository structure

    whalephp/
    ├── README.md
    ├── docs/
    │   ├── TECHNICAL-SPECIFICATION.md
    │   ├── SECURITY.md
    │   ├── ROADMAP.md
    │   └── ENGINE-COMPATIBILITY.md
    ├── src/
    │   ├── Whale.Desktop/
    │   │   ├── Views/
    │   │   ├── ViewModels/
    │   │   ├── Services/
    │   │   └── Resources/
    │   ├── Whale.Core/
    │   │   ├── Project/
    │   │   ├── Manifest/
    │   │   ├── Security/
    │   │   └── Build/
    │   ├── Whale.Native/
    │   │   └── src/
    │   └── Whale.Engines/
    │       ├── PHPcube/
    │       └── IonCube/
    ├── owner-server/
    ├── tests/
    │   ├── Whale.Tests/
    │   ├── Integration/
    │   └── Security/
    ├── installer/
    └── .gitignore

## Milestones

### M01 — Desktop and native-core foundation

Deliverables:
- Windows x64 WPF application shell with modern dark theme.
- Project selection and safe project scanning.
- Rust core library and C# interop boundary.
- SHA-256 file manifest generation.
- SQLite project and build-history storage.
- Engine prerequisite detection (no encoding yet).
- Dry-run build report with structured diagnostics.

Acceptance criteria:
- Application launches on Windows x64.
- User can select a PHP project directory.
- Scanner rejects path traversal and handles unreadable/large files safely.
- Manifest is deterministic for an unchanged input tree, excluding explicitly volatile metadata.
- C# can invoke the Rust core and receive structured results.
- Missing encoder/WSL prerequisites are reported without crashing.
- Dry-run does not modify source files.
- Automated unit tests cover path validation, manifest generation, and failure cases.

### M02 — PHPcube adapter

- Install and validate official PHPcube tooling in the supported build environment.
- Implement documented CLI invocation and license/prerequisite checks.
- Capture bounded logs and structured exit status.
- Produce an independent PHPcube build profile.
- Test output with the matching official Linux loader.

### M03 — ionCube adapter

- Detect licensed ionCube Encoder.
- Integrate documented CLI options.
- Produce an independent ionCube build profile.
- Test output with the matching official Linux loader.

### M04 — Build validation and reports

- Clean-room Linux runtime test harness.
- PHP version and loader compatibility checks.
- Build manifests, hashes, and reports.
- Failure handling and cancellation.

### M05 — WHALE owner licensing

- PHP/MySQL owner API.
- Owner authentication and role checks.
- License issue, renew, suspend, revoke, and activation workflows.
- Signed licenses and public-key verification in desktop client.
- Audit logging and key-rotation procedure.

### M06 — Security verification

- Threat model review.
- Rust dependency and vulnerability audit.
- Fuzzing of parsers and manifest handling.
- Windows and Linux integration tests.
- Secret-handling and permission review.
- Backup and recovery tests.

### M07 — Release

- Windows installer and signed binaries.
- Versioning and update verification.
- User and administrator documentation.
- Supported runtime compatibility matrix.
- Release checklist and support process.

## First implementation milestone: detailed task breakdown

1. Create solution and project skeleton.
2. Create WPF shell with Dashboard, Projects, Engines, Build History, and Settings navigation.
3. Create Rust library with a narrow, versioned C ABI or a maintained interop binding.
4. Implement project path validation and safe recursive scanning.
5. Implement SHA-256 manifest generation with stable relative paths.
6. Add SQLite schema and repository layer for projects and dry-run builds.
7. Implement engine detection interfaces; report installed/missing status without invoking an encoder.
8. Implement dry-run orchestration and structured JSON build report.
9. Add unit tests, integration tests, and CI checks.
10. Document Windows setup, Rust toolchain, .NET SDK, and WSL2 prerequisites.

### M01 is complete only when

- The Windows app builds and launches.
- Rust interop works.
- A sample PHP project can be scanned.
- A manifest and dry-run report are generated.
- SQLite persists project/build records.
- Engine detection reports accurate prerequisite status.
- Tests pass and no real source encoding is attempted.

## Development principles

- Vendor documentation and licenses are authoritative for engine behavior.
- Never bundle vendor binaries or loaders without redistribution permission.
- Never bypass encoder licensing or loader checks.
- Do not store vendor credentials or private signing keys in source control.
- Keep sample projects synthetic and free of customer secrets.
- Make security claims only when backed by repeatable tests.

## Official references

- PHPcube: https://phpcube.dev/
- PHPcube installation: https://phpcube.dev/installation
- ionCube: https://www.ioncube.com/
- ionCube Encoder: https://www.ioncube.com/encoder.php
- .NET: https://dotnet.microsoft.com/
- Rust: https://www.rust-lang.org/
