# WHALE PHP PROTECT — Technology Stack

| Layer | Choice | Notes |
|---|---|---|
| Application language | Go | Desktop logic, adapters, owner API |
| Desktop host | Wails | Native Windows desktop shell |
| Frontend | Svelte + TypeScript | Modern component-driven UI |
| Styling | CSS design tokens and reusable components | Keep dependencies lean |
| Local DB | SQLite | Embedded single-file storage |
| Server DB | MySQL | Owner licensing records |
| API | Go HTTP + JSON | Versioned HTTPS endpoints |
| License signatures | Ed25519 using vetted Go crypto | Private key stays server-side/offline |
| Vendor integration | Official PHPcube and ionCube CLIs | Isolated child processes |
| Runtime validation | Linux x86_64 environments | Exact PHP/loader combinations |

## Why Go

Go gives the project one primary language for desktop services, engine adapters, and owner API. It offers a straightforward toolchain, strong process management, concurrency, and a small operational footprint.

## Why Wails + Svelte

A pure Go widget toolkit may limit the visual flexibility needed for a premium desktop experience. Wails provides a native desktop shell while Svelte/TypeScript gives precise control over layout, typography, interaction, and reusable components.

The frontend is a presentation layer. Validation, build orchestration, licensing decisions, and persistence belong in Go.

## Dependency policy

- Prefer the Go standard library where practical.
- Select a stable Wails release after validating packaging and WebView2 requirements.
- Keep frontend dependencies small and pinned.
- Use explicit SQL migrations rather than a heavy ORM.
- Use vetted, maintained cryptographic libraries.
- Review dependency licenses and security advisories before adoption.

## Optional language policy

- Rust: only for a measured low-level, performance, or memory-safety requirement.
- C: only for a required native ABI or vendor SDK.
- C#: only if a vendor or Windows integration has no practical Go binding.
- Any exception must be isolated behind a narrow, tested interface.

## Build and release environments

- Windows x64 is the initial desktop target.
- Build and test owner API on a supported Linux server environment.
- Run protected-output tests in clean Linux x86_64 images.
- Keep encoder installations and vendor licenses outside source control.
- Pin toolchain and dependency versions for reproducible releases.