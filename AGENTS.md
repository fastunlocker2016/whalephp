# WALLPHP Repository Instructions

Read docs/README.md and relevant design documents before changing architecture or implementing features.

## Product boundaries
- Separate code generation, PHP protection, runtime loading, packaging and licensing.
- Go is not a PHP Zend extension. PHP modules use the PHP/Zend native ABI.
- Integrate official PHPcube and ionCube products only through licensed documented interfaces.
- Never bypass vendor license checks or commit vendor binaries, loaders, private keys, customer source or real tokens.
- Never promise 100% compatibility, 100% security or guaranteed production readiness.

## Architecture
- Go is primary for desktop core, build orchestration, adapters and owner API.
- Wails + Svelte/TypeScript is the desktop stack.
- SQLite is local; MySQL is owner-service storage.
- Prefer a modular monolith; add services only for demonstrated need.
- Any C/C++/Rust/C# component needs an ADR explaining why Go is insufficient.
- UI components are presentational; security decisions belong in Go services.

## Security
- Treat source files, ZIP entries, Composer metadata and process output as untrusted.
- Reject archive traversal, absolute paths, symlink escapes, ZIP bombs, duplicate normalized paths and unsupported special files.
- Never interpolate user-controlled strings into shell commands. Use argument arrays, allowlisted executables, bounded output, timeouts and cancellation.
- Preserve originals and build in isolated workspaces.
- Never log secrets or plaintext protected content.
- Use reviewed cryptography; no custom cipher.
- Keep private signing keys server-side or offline.

## Quality gates
- Test normal behavior, malformed input, resource limits and error paths.
- Run formatting, static analysis, unit/integration tests and security checks.
- UI changes need visual, keyboard and accessibility review.
- PHP extensions must match exact PHP API, minor version, architecture, NTS/ZTS, debug mode, compiler runtime and libc.
- A compatibility claim requires a reproducible test record.
- Update docs and roadmap when architecture changes.

## Delivery
1. Inspect current code and docs.
2. Write a plan and identify affected interfaces.
3. Make the smallest cohesive change.
4. Add tests.
5. Run tests and report exact commands/results.
6. Review diffs for secrets, unsafe paths and unsupported claims.
7. Never claim unrun tests passed.