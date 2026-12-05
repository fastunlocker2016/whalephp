# WALLPHP Code Generation Architecture

## Objective
Generate complete, maintainable application source projects, not isolated snippets. Output includes source, configuration examples, migrations, tests, CI, deployment files, docs and dependency inventory.

## Template families

### PHP / Laravel
Use official Laravel installer/Composer skeleton and supported starter kits; do not reimplement Laravel. Generate routes, controllers, middleware, requests, resources, models, migrations, factories, seeders, policies, services, jobs, events, notifications, tests, Composer scripts, static-analysis/formatting config, CI and deployment notes as required.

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

Never label output 100% production-ready automatically.

## Secrets and reproducibility
Generate .env.example, never real production .env. Use placeholders. Never place API keys/passwords/signing keys in source. Disclose AI provider and prompt/context transmission; require consent before sending proprietary source. Pin dependencies, record template/generator/framework versions, and show diffs before overwriting files.