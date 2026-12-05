# Laravel Architecture Declarative Skill Pack (`pack.laravel-architecture`)

## Overview
Provides deterministic, read-only Laravel detection markers, safe selective-encoding exclusions, and Composer/Artisan pre-release validation checklists for WALLPHP Desktop.

## Declared Capabilities
- `fs:read` — Confined read-only inspection of project structure (`artisan`, `composer.json`, `bootstrap/`, `config/`, `database/migrations/`).
- `php:inspect` — Read-only PHP CLI version/extension inspection rules.
- `report:export` — Deterministic dry-run plan and exclusion summary output.

## Security & Operational Boundaries
- Strictly declarative data and checklists; executes zero PHP, Composer scripts, or Artisan commands during inspection.
- Keeps entrypoints (`public/index.php`), `bootstrap/`, `config/`, `database/migrations/`, `resources/views/`, `storage/`, and `vendor/` excluded from protection by default unless explicitly verified against exact target PHP ABI tests.
- Never mutates source directories; all generated artifacts belong in isolated output directories.
