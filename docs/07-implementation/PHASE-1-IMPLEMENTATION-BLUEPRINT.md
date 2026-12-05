# Phase 1 Implementation Blueprint

**Status:** Proposed implementation specification; no Phase 1 application code is included in this document.
**Target:** A local-first Go/Wails desktop foundation that can safely inspect a project and produce a reproducible dry-run report without changing source files.

## 1. Phase 1 outcome

Deliver a desktop application shell with a modern Svelte interface, a modular Go core, SQLite metadata, project registration, read-only project inventory, PHP runtime fingerprinting, a cancellable job model and deterministic reports.

The first release is deliberately an inspection and planning tool. It must not invoke a commercial encoder, rewrite source files, install a PHP extension, modify php.ini, deploy to hosting, or send project source to a remote service.

### Exit criteria

- A user can add, reopen, rename and remove a project reference without deleting its source directory.
- The scanner inventories files within configured limits and records source hashes.
- Unsafe paths and archive-like inputs are rejected or reported; symbolic-link traversal is not followed.
- PHP CLI and web/FPM runtime details are represented separately when available.
- A dry-run produces a stable report and proposed action plan without modifying the source tree.
- Jobs expose queued, preflight, running, succeeded, failed and cancelled states with timestamps.
- SQLite schema migrations are versioned and tested.
- Go unit/integration tests and frontend type/lint/build checks run in CI.
- Windows and Ubuntu builds are tracked independently; a successful build on one is not evidence for the other.

## 2. Proposed repository layout

```text
cmd/
  wallphp/                 # Desktop application entry point
  wallphp-api/             # Reserved for a later owner API phase
internal/
  app/                     # Application services and dependency wiring
  config/                  # Typed configuration and defaults
  project/                 # Project registry and domain model
  scanner/                 # Read-only inventory and source hashing
  runtimephp/              # PHP CLI/SAPI fingerprint abstractions
  jobs/                    # Job state machine and cancellation
  report/                  # JSON and human-readable report models
  storage/sqlite/          # SQLite repositories and migrations
  platform/                # OS-specific process/path helpers
frontend/                  # Wails Svelte + TypeScript application
docs/
  ...                      # Product and engineering specifications
```

Keep packages small and dependency direction inward: UI bindings call application services; application services depend on interfaces; storage and OS details implement those interfaces. Avoid global mutable state and avoid a generic plugin framework before a real adapter requires one.

## 3. Desktop and UI baseline

- Wails desktop shell with Go as the application core.
- Svelte + TypeScript for the interface; use a small component system and accessible semantic controls.
- Navigation: Dashboard, Projects, Inspect, Jobs, Reports, Settings.
- Project detail: source path, detected stack, scan summary, last inspection and warnings.
- Inspection flow: select project, choose bounded scan profile, review preflight, run scan, inspect report.
- Job view: progress stage, elapsed time, cancel action and expandable redacted diagnostics.
- Support dark and light themes, keyboard navigation, visible focus, responsive window resizing, empty/loading/error/offline states.
- Do not put secrets, source contents or full command lines in telemetry or routine logs.

UI acceptance is behavioral as well as visual: keyboard-only completion of the main inspection flow, readable contrast, clear destructive-action confirmation and no silent source modification.

## 4. Go application boundaries

Suggested interfaces (names are illustrative and may evolve):

- `ProjectRepository`: persist project metadata, never own or delete source files.
- `Scanner`: return inventory, limits reached, warnings and hashes.
- `PHPInspector`: inspect a configured PHP executable and report detected facts plus unknowns.
- `JobRepository`: persist job state transitions and timestamps.
- `ReportWriter`: write report artifacts to an explicit output directory.
- `Clock` and `IDGenerator`: injectable for deterministic tests.

Application services orchestrate these interfaces. Keep filesystem operations behind a narrow boundary so tests can inject temporary directories and failure conditions.

## 5. SQLite data model

Initial tables:

| Table | Purpose | Important constraints |
|---|---|---|
| `schema_migrations` | Applied migration versions | Unique version |
| `projects` | Project references and detected metadata | Stable ID; source path not unique by assumption |
| `scan_profiles` | Bounded scan settings | Validated limits |
| `jobs` | Job state and lifecycle timestamps | Valid state transitions |
| `job_events` | Ordered progress and warning events | Foreign key to job |
| `reports` | Report path, format and digest | No source contents |
| `preferences` | Local UI and behavior settings | Typed/validated values |

Use parameterized SQL, foreign keys, explicit transactions and schema migrations. Store timestamps in UTC in a consistent representation. Do not store passwords, encoder credentials, license private keys or source code in SQLite. Consider SQLCipher only if a documented threat assessment demonstrates a need; encryption at rest does not replace OS account security.

## 6. Safe scanner requirements

- Resolve the selected root once and enforce containment for every visited path.
- Do not follow symlinks or Windows reparse points by default.
- Apply configurable maximum file count, per-file size, aggregate bytes, path length, depth and wall-clock duration.
- Skip known generated/vendor/cache directories by profile, but report what was excluded.
- Record file type, relative path, size and SHA-256; do not persist file contents.
- Treat unreadable files, permission errors and changing files as explicit warnings.
- Avoid executing PHP, Composer scripts, shell commands or project hooks during inspection.
- Do not extract ZIP archives in Phase 1. Archive processing requires its own traversal, bomb and resource-limit tests in the protection phase.
- Never write into the source tree. Reports go to an explicit WALLPHP-managed output location.

## 7. PHP runtime fingerprint

For a user-selected PHP executable, collect only bounded, non-mutating facts: executable path, version, version ID, SAPI, architecture, thread-safety/debug indicators where available, loaded configuration path, scanned INI directories, extension directory and loaded module names.

CLI facts must not be presented as FPM/Apache facts. Web SAPI may be unavailable from the desktop; in that case record it as **Unknown / not inspected**, not as matching CLI. Do not modify configuration or attempt to load a vendor extension.

## 8. Job lifecycle and process safety

The Phase 1 scanner should run in-process with context cancellation. Future external tools must use argument arrays (never shell-concatenated commands), fixed working directories, bounded stdout/stderr, timeouts, process-tree cancellation and redacted diagnostics.

Allowed transitions:

```text
queued -> preflight -> running -> succeeded
                         |------> failed
                         |------> cancelled
preflight ----------------------> failed
```

Persist every transition. Cancellation must be cooperative and must not leave partial reports marked as successful. A report is successful only after it is fully written and its digest is verified.

## 9. Testing and CI gates

### Go
- `gofmt` and `go vet ./...`
- `go test ./...` with race detection on supported CI runners
- Repository and migration tests against temporary SQLite databases
- Scanner tests for symlink escape, path traversal, permission failures, huge files, deep trees, file mutation and configured limits
- Job transition, cancellation and failure-injection tests
- Windows and Ubuntu build/smoke jobs kept separate

### Frontend
- Dependency lockfile committed
- Type checking, lint and production build
- Component tests for project states, progress, errors and cancellation
- Accessibility checks and keyboard-flow review

### Release evidence
- CI artifact includes version, commit SHA, OS and architecture.
- Dependency and license inventory is generated.
- Secret scanning is enabled.
- No proprietary encoder/loader binaries are committed.
- Build success is not described as production readiness; release status is based on the documented gates.

## 10. Security and privacy decisions

- Local-first: project source remains on the user's machine.
- No automatic cloud upload, AI source submission, crash-dump upload or telemetry containing paths/content.
- Explicitly disclose and obtain consent before any later remote processing.
- Use least privilege and user-selected project roots.
- Keep signing private keys server-side or offline; desktop clients only verify public-key signatures.
- Treat project names, file names, PHP output and vendor diagnostics as untrusted input.
- Do not claim protection is impossible to decode. A host administrator controlling the runtime can inspect process memory and behavior; later protection work must use licensed, maintained vendor tooling and realistic threat statements.

## 11. Deferred decisions

The following are not Phase 1 commitments:

- Commercial encoder automation and distribution rights.
- Custom Zend extension or proprietary loader.
- Windows/Linux PHP loader parity.
- ARM64 support.
- Owner licensing API and MySQL schema.
- ZIP extraction/protection pipeline.
- cPanel/Hostinger automatic deployment.
- Generated Laravel/Go/Rust application templates.
- Automatic production deployment or remote source analysis.

Each requires a separate design, vendor/host verification and acceptance tests before implementation.

## 12. Phase 1 delivery checklist

- [ ] Confirm the product name and visual identity; repository slug remains `whalephp` until explicitly approved for rename.
- [ ] Approve desktop navigation and inspection workflow.
- [ ] Create Go/Wails and Svelte project skeleton.
- [ ] Add SQLite migrations and project repository.
- [ ] Implement bounded read-only scanner and hashing.
- [ ] Implement PHP CLI fingerprint with unknown-state reporting.
- [ ] Implement persistent job state and cancellation.
- [ ] Add report export and integrity digest.
- [ ] Add Ubuntu and Windows CI jobs.
- [ ] Pass security, test, accessibility and release-evidence gates.
