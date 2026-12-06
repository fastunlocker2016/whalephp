# ADR-0001: Go-first modular platform with vendor PHP adapters

- **Status:** Proposed
- **Date:** 2026-12-05

## Context
Product scope includes PHP/Laravel, Go and Rust source generation; PHP protection; cross-platform runtime inspection; extension packaging; owner licensing; deployment validation. These cannot safely be collapsed into one opaque engine.

## Decision
- Go is primary for desktop core, orchestration, adapters and owner API.
- Wails + Svelte/TypeScript is desktop UI.
- SQLite is local; MySQL is owner service.
- PHPcube and ionCube are official licensed adapters.
- PHP runtime extensions are native platform/ABI-specific modules.
- C/C++ or Rust may be used for future Zend extension only after feasibility/security review.
- C# only for documented Windows/vendor interop.
- Modular monolith for MVP; no unnecessary microservices.

## Rationale
One primary application language, reusable adapters, explicit native ABI boundaries, and no duplication of proprietary encoder/loader technology.

## Consequences
Positive: cohesive application, clear ownership, cross-platform Go core, rich UI, separate generation/protection workflows.
Trade-offs: Wails requires WebView2 on supported Windows systems; frontend TypeScript is a presentation boundary; native extension work needs ABI expertise; vendor support constrains runtime matrix.

## Revisit when
A vendor requires another language, a measured native-extension need is approved, scale justifies service separation, or Wails limitations are demonstrated by prototype.