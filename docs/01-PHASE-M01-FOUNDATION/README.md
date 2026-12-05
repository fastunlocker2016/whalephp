# 01 — Phase M01: Foundation

**Status:** Planned  
**Depends on:** Approved product and design baseline  
**Goal:** Deliver a polished Windows desktop shell, safe project inspection, and straightforward local persistence. No real encoding in this phase.

## Scope

- Go application core with clear internal package boundaries.
- Wails desktop shell.
- Svelte + TypeScript UI and reusable design components.
- Main navigation: Overview, Projects, Engines, Build Queue, Reports, Settings.
- Project import and safe recursive scanning.
- Explicit path traversal, symlink, file-size, and recursion-depth handling.
- Composer metadata inspection and PHP constraint extraction.
- SHA-256 source manifest with stable relative paths.
- SQLite persistence for projects, preferences, and dry-run build records.
- Engine discovery interfaces with mock implementations.
- Structured dry-run report in JSON and readable UI.

## UI quality gate

- Responsive desktop layout with stable sidebar and clear page header.
- Consistent spacing, typography, iconography, and button hierarchy.
- Dark and light themes, with dark as the initial default.
- Clear loading, empty, success, warning, and failure states.
- Accessible contrast, keyboard navigation, and visible focus states.
- No decorative charts or cards without useful information.
- Common actions must be discoverable and require minimal clicks.

## Initial screens

1. Overview — recent projects, latest build status, quick actions.
2. Projects — searchable project list and add/import flow.
3. Project detail — source path, detected PHP constraints, scan summary.
4. Engines — installed status, version, vendor license/prerequisite status.
5. Build Queue — queued/running/completed jobs with progress and cancellation.
6. Reports — compatibility details, artifacts, export actions.
7. Settings — workspace, appearance, diagnostics, API connection.

## Deliverables

1. Go module and Wails project skeleton.
2. Wails shell and reusable Svelte component library.
3. Dashboard and navigation with useful empty states.
4. Project import, safe scanner, and Composer reader.
5. SHA-256 manifest generation.
6. SQLite schema and repository layer.
7. Engine discovery interface with fake adapters.
8. Dry-run workflow and report view.
9. Unit, UI, and integration tests.

## Acceptance criteria

- App launches and packages on supported Windows x64 systems.
- UI navigation, theme, and core layout pass design review.
- User can add a PHP project and inspect its metadata.
- Scanner rejects traversal and handles symlinks and oversized files safely.
- Manifest is deterministic for unchanged input.
- Source files remain unchanged.
- SQLite persists project and dry-run history.
- Missing vendor tools are reported clearly without crashing.
- Dry-run does not invoke an encoder or modify source.
- Automated tests cover scanner, manifest, storage, and failure paths.

## Exit gate

A user can import a sample PHP project, understand detected requirements, see engine readiness, run a dry-run, and review a polished report.