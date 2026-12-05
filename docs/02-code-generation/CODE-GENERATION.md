# WALLPHP Code Generation Architecture

## Objective
Generate complete, maintainable application source projects, not isolated snippets. Output includes source, configuration examples, migrations, tests, CI, deployment files, docs and dependency inventory.

## Template families

### PHP / Laravel (Laravel 13 `^13.0`, PHP 8.3–8.5)
Use official Laravel installer/Composer skeleton (`official_composer` via allowlisted `composer create-project laravel/laravel` with explicit argument arrays, zero shell interpolation) or WALLPHP's zero-network deterministic offline blueprint (`blueprint` for air-gapped workstations and fast tests); never reimplement Laravel's core framework. Generate routes, controllers, middleware, requests, resources, models, migrations, factories, seeders, policies, services, jobs, events, notifications, tests, Composer scripts, static-analysis/formatting config, Nginx security headers, static AI opt-out directives, CI, and deployment notes as required.

#### Laravel 13 Dual-Mode Scaffold & Security Guard Architecture

```mermaid
flowchart TD
  SPEC["Validated LaravelSpec (Laravel ^13.0 · PHP ^8.3 · LayerProfile)"] --> PRE["13-Extension Official Laravel 13 Preflight (ctype, curl, dom, fileinfo, filter, hash, mbstring, openssl, pcre, pdo, session, tokenizer, xml + pdo_sqlite, sodium)"]
  PRE --> MODE{"Select Scaffold Mode"}

  MODE -->|"official_composer"| COMP["Allowlisted composer create-project laravel/laravel (Argument Array · Bounded Output · Timeout)"]
  COMP --> OVERLAY["Overlay WALLPHP Modular Domain Layers, Security Headers, AI Directives & Tests"]

  MODE -->|"blueprint (Air-Gapped)"| BP["Deterministic Offline Laravel 13 Blueprint Generator (Zero Network · Zero Real .env Secrets)"]

  OVERLAY --> ISO["Fresh Isolated Output Workspace (Read-Only Guarantee on Existing Repos)"]
  BP --> ISO

  ISO --> GUARD["Read-Only Laravel Security Guard (internal/codegen · Symlink-Safe · FuzzAuditLaravelSecurity)"]
  GUARD --> LSG["LSG-001..LSG-012 Static Rules (Debug, Secrets, Mass Assign, Raw SQL, Blade XSS, RCE, env(), CORS/CSRF, Headers/AI, Public Entry, Composer, Symlinks)"]
  GUARD --> AN["AN-001..AN-006 Anti-Nulling & RE Surface Indicators (internal/aipolicy)"]

  LSG --> GATES["Native Laravel Verification Gates (composer validate, php -l, Framework Boot, SQLite Migrations, artisan test / Smoke Tests, Dependency Audit)"]
  AN --> GATES

  GATES -->|"Optional Phase 3 Handoff"| PROT["Protection Pipeline (DefaultLaravelPolicy + WALLPHP-ENV-V1 · Live CLI/HTTP + 4-Vector Tamper Verify)"]
  GATES --> REPORT["Deterministic SHA-256 Evidence Report & Honest Quality Label"]
  PROT --> REPORT
```

#### Laravel Security Guard Rules (`LSG-001`–`LSG-012` + `AN-001`–`AN-006`)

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
| `LSG-012` | Symlink escape refusal and integrated `AN-001`–`AN-006` anti-nulling / reverse-engineering surface checks |

> Static checks detect known anti-patterns and misconfigurations; passing `LSG-001`–`LSG-012` and `AN-001`–`AN-006` does **not** guarantee 100% security or prove the absence of runtime/logic vulnerabilities.

### Go
Generate Go module with cmd entrypoints, internal packages, handlers, middleware, domain types, service interfaces, SQL migrations, repositories, config validation, structured logging, health endpoints, tests, formatting and vulnerability checks.

### Rust
Generate Cargo project/workspace with main/lib entrypoints, selected framework such as Axum, domain/application modules, DB adapters, migrations, typed config/errors, tests, fmt/clippy/test and dependency audit.

## Requirement pipeline
~~~mermaid
flowchart TD
  INPUT["User requirements"] --> NORMALIZE["Normalize scope and constraints"]
  NORMALIZE --> PLAN["Generation plan and layer profile"]
  PLAN --> REVIEW["Review file plan and dependencies"]
  REVIEW --> SCAFFOLD["Official framework scaffolding"]
  SCAFFOLD --> GENERATE["Generate modules and tests"]
  GENERATE --> FORMAT["Format and static analysis"]
  FORMAT --> TEST["Unit / integration / feature tests"]
  TEST --> SECURITY["Dependency and security checks"]
  SECURITY --> PACKAGE["Source project, report and deployment guide"]
~~~

## 10–20 layer architecture
Default profile has 14 logical layers:
1. Presentation
2. Routing/API
3. Middleware
4. Validation/DTO
5. Application use cases
6. Domain entities/value objects
7. Domain services/policies
8. Repository interfaces
9. Persistence adapters
10. External integrations
11. Events/listeners
12. Jobs/queues/scheduling
13. Cache/files/search
14. Cross-cutting configuration/security/observability/tests

Choose the smallest architecture that fits. Explain each included layer; do not create empty abstractions.

## Quality labels
Scaffolded = generated, not verified. Buildable = dependencies install and compile/framework boot passes. Tested = required tests pass. Security-reviewed = static/dependency/security checks pass and findings are triaged. Deployment-validated = smoke test passes on named target. Release candidate = all gates pass and human approves.

### Honest Quality Label Progression

```mermaid
stateDiagram-v2
  state "Security-reviewed" as SecurityReviewed
  state "Deployment-validated" as DeploymentValidated

  [*] --> Planned
  Planned --> Scaffolded: dry-run approved and isolated files generated
  Scaffolded --> Buildable: composer validate, php -l, and framework boot pass
  Buildable --> Tested: migrations and unit/feature tests pass
  Tested --> SecurityReviewed: LSG-001..LSG-012, AN-001..AN-006, and dependency audit triaged
  SecurityReviewed --> DeploymentValidated: live CLI/HTTP smoke and tamper tests pass on named target
  DeploymentValidated --> ReleaseCandidate: all gates green and explicit human sign-off
  ReleaseCandidate --> [*]

  Buildable --> Scaffolded: build or boot regression
  Tested --> Buildable: failing test gate
  SecurityReviewed --> Tested: unresolved security finding
  DeploymentValidated --> SecurityReviewed: target runtime smoke failure
```

Never label output 100% production-ready automatically. Generated code is a template output, not proof of correctness, and every quality advancement requires reproducible gate evidence on the exact target environment.

## Secrets and reproducibility
Generate .env.example, never real production .env. Use placeholders. Never place API keys/passwords/signing keys in source. Disclose AI provider and prompt/context transmission; require consent before sending proprietary source. Pin dependencies, record template/generator/framework versions, and show diffs before overwriting files.