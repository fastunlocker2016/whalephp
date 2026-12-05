# 01 — Phase M01: Foundation

**Status:** Planned  
**Depends on:** Project overview  
**Goal:** Establish a working Windows application shell and safe native project-inspection core. No real encoding in this phase.

## Scope

- C# WPF desktop shell with modern dark theme.
- Navigation: Dashboard, Projects, PHP Targets, Engines, Build History and Settings.
- Rust library with a narrow, versioned C ABI or maintained interop binding.
- Project import and safe recursive scan.
- Path traversal and unsafe symlink handling.
- SHA-256 source manifest with stable relative paths.
- Composer metadata inspection and PHP constraint extraction.
- PHP executable/container discovery abstraction.
- SQLite persistence for projects and dry-run builds.
- Structured dry-run report in JSON and Markdown.

## Dependencies

- Windows x64 development environment.
- Supported .NET SDK and Rust stable toolchain.
- SQLite library/package.
- PHP runtimes or isolated test containers for syntax checks.

## Deliverables

1. Solution and project skeleton.
2. WPF navigation shell.
3. Rust native library and C# interop.
4. Safe scanner and deterministic manifest.
5. Composer PHP constraint reader.
6. PHP version discovery interface.
7. SQLite schema/repository.
8. Dry-run orchestration and reports.
9. Unit and integration tests.
10. Windows developer setup instructions.

## Acceptance criteria

- App builds and launches on Windows x64.
- C# invokes Rust and receives structured success/error results.
- Scanner rejects traversal outside the selected root.
- Scanner handles symlinks, unreadable files and size limits safely.
- Unchanged project input yields a deterministic manifest.
- Composer constraints are parsed without modifying source files.
- Missing PHP runtimes are reported clearly.
- Dry-run creates no encoded output and does not change source files.
- Automated tests cover normal and malformed inputs.

## Exit gate

M01 is complete only after all acceptance tests pass and a sample project produces a manifest plus dry-run report. Do not start real encoder invocation before this gate.
