# WHALE PHP PROTECT — Database Design

## Principles

- SQLite for desktop-local data; MySQL for owner-service data.
- Keep databases separate and synchronize only required license data.
- Use a small relational schema, explicit foreign keys, and indexes.
- Use versioned SQL migrations and parameterized queries.
- Do not store source code, vendor credentials, or signing private keys in a database.
- Avoid a generic event store and unnecessary abstraction in MVP.

## Local SQLite

| Table | Important fields | Purpose |
|---|---|---|
| projects | id, name, root_path, created_at, updated_at | Imported project references |
| build_profiles | id, project_id, engine, php_target, output_path, options_json | Saved build configuration |
| builds | id, profile_id, status, started_at, finished_at, source_hash, output_hash, report_path | Build history |
| app_settings | key, value, updated_at | Non-secret preferences |

~~~mermaid
erDiagram
  projects ||--o{ build_profiles : has
  build_profiles ||--o{ builds : creates
~~~

The settings table is independent. Store secrets in OS-protected credential storage, not plain settings rows.

## Owner MySQL

| Table | Important fields | Purpose |
|---|---|---|
| users | id, email, password_hash, role, status, created_at | Owner/admin/customer identities |
| products | id, code, name, status | WHALE product definitions |
| licenses | id, user_id, product_id, license_key_hash, status, expires_at, entitlements_json, created_at | License and entitlement state |
| activations | id, license_id, device_id_hash, label, activated_at, last_seen_at, status | Device/deployment activations |
| audit_logs | id, actor_user_id, action, target_type, target_id, metadata_json, created_at | Sensitive owner/license actions |
| signing_keys | id, key_id, public_key, status, created_at, retired_at | Public key metadata only |

~~~mermaid
erDiagram
  users ||--o{ licenses : owns
  products ||--o{ licenses : defines
  licenses ||--o{ activations : permits
  users ||--o{ audit_logs : performs
~~~

Never store signing private keys in MySQL. Keep them in a protected server secret store or offline signing environment.

## Data ownership

- Project paths, build profiles, and local reports belong to the desktop installation.
- Customer identity, license status, activations, and audit events belong to the owner API.
- The desktop receives only the license/entitlement data it needs.
- Do not upload project source code or build artifacts to the owner API.
- Minimize device identifiers and store hashes where practical.

## Migrations and integrity

- Separate migration directories for SQLite and MySQL.
- Apply migrations in a controlled startup/release step.
- Use foreign keys and unique constraints for identities and activation limits.
- Index user email, license status/expiry, activation lookup, and audit time.
- Use transactions for issue, activation, suspension, and revocation workflows.
- Test MySQL backup/restore and SQLite backup behavior.

## MVP simplifications

- No Redis, Elasticsearch, or separate queue database.
- No microservice-per-table architecture.
- No local user-account database unless offline multi-user support is required.
- No PHP source files in either database.
- Keep build logs as bounded local files; store paths and summaries in SQLite.