# 01 — Phase M01: Foundation

**Status:** Completed (PR #4 merged `8499600`; expanded through Phases 2–9 / `v0.9.0`)  
**Canonical current specifications:** [System Architecture](../01-architecture/SYSTEM-ARCHITECTURE.md) | [Master Engineering Plan](../07-implementation/ENGINEERING-PLAN.md) | [Roadmap](../08-roadmap/ROADMAP.md)  
**Historical M01 Goal:** Deliver the cross-platform Wails v2 desktop shell (Ubuntu 24.04 + Windows x64), safe read-only project inspection, pure-Go SQLite persistence, static AI policy/anti-nulling checks, and deterministic reporting.

## Delivered Scope (Verified in PR #4 & Extended in PRs #5–#6)

- Modular Go core (`cmd/wallphp`, `cmd/wallphp-cli`, `cmd/wallphp-api`, `internal/*`) with strict inward dependency boundaries.
- Wails v2 desktop shell (`-tags desktop,production,webkit2_41` on Ubuntu 24.04; `-tags desktop,production` + NSIS Auto-Installer on Windows x64 WebView2).
- Svelte 5 + TypeScript + Vite 8 UI with 10 desktop views (`Alt+1`–`Alt+0`), Dark Neutral & Crisp Daylight themes, and WCAG 2.1 AA keyboard accessibility.
- Read-only project import, stack detection, and root-confined recursive scanner rejecting traversal, symlinks/reparse points, and oversized files (`internal/scanner`).
- Deterministic SHA-256 source manifests and JSON/Markdown dry-run reports (`internal/report`).
- Pure-Go SQLite (`modernc.org/sqlite`) persistence with versioned embedded migrations (`internal/storage/sqlite`).
- Strict CLI vs. Web/FPM PHP ABI fingerprinting (`internal/runtimephp`).
- Static AI opt-out policy pack + fail-closed Ed25519 manifest & static anti-nulling scanner (`internal/aipolicy`, `AN-001`–`AN-007`).
- Superseded in Phases 3–9 by first-party `WPHP02` binary PHP bytecode protection (`native/wallphp-crypto-rs` + `native/wallphp-zend-ext`), automated multi-file import/encryption, and the 4-language Code Studio (`Laravel 13`, `Pure Modern PHP`, `Go`, `Rust`).

## Exit Gate Evidence
All acceptance criteria passed across Ubuntu 24.04 and Windows x64 GitHub Actions runners (`gofmt`, `go vet`, `go test -race`, frontend typecheck/Vitest/build, live browser QA, and security scanning).