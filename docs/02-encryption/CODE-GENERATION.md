# WALLPHP Multi-Language Code Generation Architecture (`v0.9.0`)

## Objective
Generate complete, modular, verifiable application source projects across **four first-class languages** — **Laravel 13**, **Pure Modern PHP (8.3–8.5)**, **Go (1.24–1.26)**, and **Rust (2021)** — not isolated snippets. Every generated project includes modular domain/service layers, configuration examples (`.env.example`, zero real secrets), automated tests, CI workflows, deployment files, and native compiler/security verification gates, plus **1-click automated WALLPHP `WPHP02` binary bytecode protection** for PHP and Laravel projects (see [ADR-0004](../07-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md)).

## Four First-Class Template Families (`internal/codegen`)

### 1. Laravel 13 (`laravel` — Laravel `^13.0`, PHP `8.3–8.5`)
Uses official Laravel Composer scaffolding (`official_composer` via allowlisted `composer create-project laravel/laravel` with explicit argument arrays, zero shell interpolation) or WALLPHP's zero-network deterministic offline blueprint (`blueprint` for air-gapped workstations and fast CI); never reimplements Laravel's core framework. Includes 14 configurable logical layers (`minimal`, `standard`, `enterprise`), migrations, policies, FormRequests, repositories, events, jobs, Nginx security headers, static AI opt-out directives, CI workflow, and read-only **Laravel Security Guard (`LSG-001`–`LSG-012` + `AN-001`–`AN-007`)**.

```mermaid
flowchart TD
  SPEC["Validated Spec (Laravel / PHP / Go / Rust · LayerProfile)"] --> PRE["Read-Only Toolchain Preflight (PHP 13 Exts · Composer · Go · Cargo/Clippy)"]
  PRE --> GEN["Isolated Multi-Language Generator (internal/codegen · Non-Empty Dir Refused)"]
  GEN --> AUDIT["Static Security & Secret Audit (LSG-001..LSG-012 · AN-001..AN-007)"]
  AUDIT --> GATES["Language-Native Compiler & Test Gates<br/>PHP: php -l + smoke/artisan test<br/>Go: gofmt + go vet + go test -race + go build<br/>Rust: cargo fmt + clippy -D warnings + cargo test + cargo build"]
  GATES -->|"PHP / Laravel 1-Click Handoff"| PROT["WALLPHP Native Bytecode Engine (WPHP02/WPHPBC02 · Live CLI/HTTP + 6-Vector Verify)"]
  GATES --> REPORT["Deterministic SHA-256 Evidence Report & Honest Quality Label"]
  PROT --> REPORT
```

#### Laravel Security Guard Rules (`LSG-001`–`LSG-012` + `AN-001`–`AN-007`)

| Rule ID | Check Scope |
|---|---|
| `LSG-001` | Hardcoded `debug => true` / `env('APP_DEBUG', true)` or production `APP_DEBUG=true` |
| `LSG-002` | Committed real `.env`, hardcoded `APP_KEY=base64:...`, PEM private keys, or high-confidence secret tokens |
| `LSG-003` | Mass-assignment exposure (`$guarded = []` or `Model::unguard()`) |
| `LSG-004` | Unsafe raw SQL sinks (`DB::raw`, `whereRaw`, `orderByRaw`, `selectRaw`, `havingRaw`) |
| `LSG-005` | Unescaped Blade XSS sinks (`{!! ... !!}` with variables or `request()`) |
| `LSG-006` | Dangerous PHP execution and deserialization sinks (`unserialize`, `shell_exec`, `passthru`, `proc_open`, `popen`, `exec`, `system`) |
| `LSG-007` | Direct `env()` calls outside `config/` (breaks `config:cache`) |
| `LSG-008` | Wildcard CORS origin with credentials enabled or wildcard CSRF exemptions (`$except = ['*']` / `validateCsrfTokens`) |
| `LSG-009` | Missing HTTP security response headers middleware or missing static AI opt-out directives |
| `LSG-010` | Stray PHP entrypoints or disallowed hidden dotfiles/directories inside `public/` |
| `LSG-011` | `minimum-stability: dev` without `prefer-stable: true`, or missing `composer.lock` |
| `LSG-012` | Symlink escape refusal and integrated `AN-001`–`AN-007` anti-nulling / secret-leak checks |

> Static checks detect known anti-patterns and misconfigurations; passing `LSG-001`–`LSG-012` and `AN-001`–`AN-007` does **not** guarantee 100% security or prove the absence of runtime/logic vulnerabilities.

### 2. Pure Modern PHP (`php` — PHP `8.3–8.5`, `declare(strict_types=1)`)
Generates a zero-framework, zero-network-required PSR-4 modular PHP application designed from the ground up for clean separation between public entrypoints and **`WPHP02` binary bytecode-protected** proprietary business logic:
- **Layout:** `composer.json` (`php: ^8.3`, PSR-4 `src/`), `src/Config/AppConfig.php`, `src/Domain/<Entity>Policy.php` (bytecode target), `src/Service/<Entity>Engine.php` (bytecode target), `src/Http/Router.php`, `public/index.php`, `tests/smoke_test.php`, `.env.example`, optional static AI opt-out bundle (`public/robots.txt`, `public/.well-known/{ai.txt,ai.json,tdmrep.json}`, `.aiignore`), `Dockerfile`, `.github/workflows/ci.yml`.
- **Native Verification Gates:** `php -l` on every `.php` file, live execution of `tests/smoke_test.php`, `AN-001`–`AN-007` static scan, and optional **1-click WALLPHP `WPHP02` binary bytecode compilation + live execution verification**.

### 3. Go (`go` — Go `1.24–1.26`, Standard Library `net/http` + `log/slog`)
Generates an idiomatic, zero-external-dependency modular Go HTTP/service project that compiles and passes race-detector tests immediately even in air-gapped environments:
- **Layout:** `go.mod`, `cmd/<slug>/main.go` (graceful `SIGINT`/`SIGTERM` shutdown, structured JSON `log/slog`), `internal/config/config.go`, `internal/domain/<entity>.go`, `internal/service/service.go`, `internal/httpapi/handler.go` (`/healthz`, `/api/v1/quote`), `internal/service/service_test.go`, `internal/httpapi/handler_test.go`, `Makefile` (`-trimpath -buildvcs=false -ldflags="-s -w"`), `Dockerfile`, `.github/workflows/ci.yml`, `.env.example`.
- **Native Verification Gates:** `gofmt -l .` (0 unformatted files), `go vet ./...`, `go test -race -count=1 ./...`, `go build ./...`, and `AN-001`–`AN-007` secret-leak scan.

### 4. Rust (`rust` — Rust `2021`, `#![forbid(unsafe_code)]`, Zero External Crates Default)
Generates an idiomatic, memory-safe, zero-external-crate Rust library + CLI/service binary that compiles cleanly and passes strict `clippy -D warnings` with zero network access:
- **Layout:** `Cargo.toml`, `src/main.rs`, `src/lib.rs` (`#![forbid(unsafe_code)]`), `src/config.rs`, `src/domain.rs`, `src/service.rs`, comprehensive unit tests, `Dockerfile`, `.github/workflows/ci.yml`, `.env.example`.
- **Native Verification Gates:** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build`, and `AN-001`–`AN-007` secret-leak scan.

## 10–20 Layer Architecture (Laravel Enterprise Profile)
Default Laravel Enterprise profile organizes responsibilities across 14 logical layers without empty abstractions: Presentation, Routing/API, Middleware, Validation/DTO, Application Use Cases, Domain Entities/Policies, Domain Authorization Policies, Repository Interfaces, Persistence Adapters, External Integrations (omitted until configured), Events/Listeners, Jobs/Queues, Cache/Files/Search, and Cross-Cutting Config/Security/Observability/Tests.

## Honest Quality Label Progression

```mermaid
stateDiagram-v2
  state "Security-reviewed" as SecurityReviewed
  state "Deployment-validated" as DeploymentValidated

  [*] --> Planned
  Planned --> Scaffolded: dry-run approved and isolated files generated
  Scaffolded --> Buildable: native syntax / format / compile / boot gates pass
  Buildable --> Tested: unit / race / feature / smoke tests pass
  Tested --> SecurityReviewed: LSG-001..LSG-012, AN-001..AN-007, vet/clippy pass
  SecurityReviewed --> DeploymentValidated: live CLI/HTTP + WPHP02 bytecode tamper tests pass on target
  DeploymentValidated --> ReleaseCandidate: all gates green and explicit human sign-off
  ReleaseCandidate --> [*]
```

Never label output "100% production-ready" automatically. Generated code is a template output, not proof of correctness, and every quality advancement requires reproducible native gate evidence on the exact target environment.

## Secrets and Reproducibility
Generate `.env.example`, never real production `.env`. Never place API keys, passwords, or signing keys in generated source. Refuse non-empty or traversal output directories, never overwrite existing source trees, and enforce `AN-007` secret-leak checks on every generated workspace.