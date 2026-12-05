# WALLPHP Database Design

**Status:** Proposed canonical specification (supersedes legacy WHALE PHP PROTECT database draft)  
**Last updated:** 2026-12-05  
**Scope:** Complete relational schemas, constraints, indexes, data-ownership boundaries, and migration discipline for **Local SQLite** (desktop) and **Owner MySQL** (Owner API).

---

## 1. Core Database Principles

1. **Strict local vs server separation:** **SQLite** stores desktop-local workspace metadata (`modernc.org/sqlite`, pure Go, zero CGO). **MySQL 8.x** stores owner-managed billing, identity, licensing, activation, and audit state (`cmd/wallphp-api`).
2. **Zero source code or secrets in either database:** Never store PHP/Laravel/Go/Rust source file contents, raw vendor encoder credentials, payment card numbers, webhook signing secrets, or Ed25519 **private** signing keys in SQLite or MySQL.
3. **Explicit relational integrity:** Enforce `FOREIGN KEY`, `UNIQUE`, and `CHECK` constraints, parameterized SQL queries (no string interpolation), and versioned SQL migrations in separate directories (`migrations/sqlite/` and `migrations/mysql/`).
4. **UTC everywhere:** Store all timestamps in UTC (RFC 3339 `TEXT` in SQLite; `DATETIME(6)` UTC in MySQL).
5. **Minimal MVP surface:** No Redis, Elasticsearch, generic event-sourcing framework, or heavy ORM in MVP.

---

## 2. Local SQLite Database (Desktop)

**Driver & engine settings:** Pure-Go `modernc.org/sqlite` (no CGO), configured on every connection open with:

- `PRAGMA journal_mode = WAL;`
- `PRAGMA foreign_keys = ON;`
- `PRAGMA busy_timeout = 5000;`
- `PRAGMA synchronous = NORMAL;` (or `FULL` during schema migrations)

### 2.1 Local SQLite ER Diagram

```mermaid
erDiagram
  schema_migrations {
    varchar version PK
    varchar name
    char_64 checksum_sha256
    text applied_at
  }

  projects {
    char_36 id PK
    text name
    text root_path
    text detected_stack
    text php_constraint
    text last_scanned_at
    text created_at
    text updated_at
  }

  scan_profiles {
    char_36 id PK
    char_36 project_id FK
    text name
    int max_files
    int max_file_bytes
    int max_total_bytes
    int max_depth
    int timeout_seconds
    text exclude_patterns_json
    text options_json
    text created_at
    text updated_at
  }

  jobs {
    char_36 id PK
    char_36 project_id FK
    char_36 profile_id FK
    text job_type
    text status
    text started_at
    text finished_at
    char_64 source_digest_sha256
    char_64 output_digest_sha256
    text error_code
    text error_summary
    text created_at
    text updated_at
  }

  job_events {
    int id PK
    char_36 job_id FK
    int seq
    text stage
    text level
    text message
    text metadata_json
    text created_at
  }

  reports {
    char_36 id PK
    char_36 job_id FK
    char_36 project_id FK
    text format
    text output_path
    char_64 digest_sha256
    int manifest_sig_present
    int size_bytes
    text created_at
  }

  installed_skills {
    char_36 id PK
    text skill_id
    text version
    text tier
    text source_path
    char_64 manifest_sha256
    text signing_key_id
    text capabilities_json
    int enabled
    text verified_at
    text installed_at
    text updated_at
  }

  ai_policy_profiles {
    char_36 id PK
    char_36 project_id FK
    text name
    int robots_aipref_enabled
    int http_content_usage_enabled
    int well_known_ai_enabled
    int tdmrep_enabled
    text ide_ignore_targets_json
    int anti_nulling_strict
    text policy_json
    text created_at
    text updated_at
  }

  preferences {
    text key PK
    text value_json
    text value_type
    text updated_at
  }

  projects ||--o{ scan_profiles : "configures"
  projects ||--o{ jobs : "executes"
  scan_profiles ||--o{ jobs : "governs"
  jobs ||--o{ job_events : "emits"
  jobs ||--o{ reports : "produces"
  projects ||--o{ reports : "owns"
  projects ||--o{ ai_policy_profiles : "defines"
```

### 2.2 Local SQLite Table Specifications

| Table | Primary Key & Key Columns | Constraints & Indexes | Ownership & Security Notes |
|---|---|---|---|
| `schema_migrations` | `version TEXT PK`, `name TEXT NOT NULL`, `checksum_sha256 TEXT NOT NULL`, `applied_at TEXT NOT NULL` | `UNIQUE(version)` | Verifies local migration chain integrity before opening desktop services. |
| `projects` | `id TEXT PK` (UUIDv7), `name TEXT NOT NULL`, `root_path TEXT NOT NULL`, `detected_stack TEXT`, `php_constraint TEXT`, `last_scanned_at TEXT`, `created_at TEXT NOT NULL`, `updated_at TEXT NOT NULL` | `INDEX idx_projects_updated_at (updated_at DESC)` | Reference only. Removing a row never deletes files on disk; `root_path` is not assumed globally unique across symlinks/volumes. |
| `scan_profiles` | `id TEXT PK`, `project_id TEXT NOT NULL FK -> projects(id) ON DELETE CASCADE`, `name TEXT NOT NULL`, `max_files INTEGER NOT NULL`, `max_file_bytes INTEGER NOT NULL`, `max_total_bytes INTEGER NOT NULL`, `max_depth INTEGER NOT NULL`, `timeout_seconds INTEGER NOT NULL`, `exclude_patterns_json TEXT NOT NULL`, `options_json TEXT NOT NULL`, `created_at TEXT`, `updated_at TEXT` | `CHECK(max_files > 0 AND max_file_bytes > 0 AND max_total_bytes > 0 AND max_depth > 0 AND timeout_seconds > 0)`, `UNIQUE(project_id, name)` | Enforces bounded scanner resource limits at persistence time. |
| `jobs` | `id TEXT PK`, `project_id TEXT NOT NULL FK -> projects(id) ON DELETE CASCADE`, `profile_id TEXT FK -> scan_profiles(id) ON DELETE SET NULL`, `job_type TEXT NOT NULL`, `status TEXT NOT NULL`, `started_at TEXT`, `finished_at TEXT`, `source_digest_sha256 TEXT`, `output_digest_sha256 TEXT`, `error_code TEXT`, `error_summary TEXT`, `created_at TEXT NOT NULL`, `updated_at TEXT NOT NULL` | `CHECK(status IN ('queued','preflight','running','validating','succeeded','failed','cancelled','blocked'))`, `INDEX idx_jobs_project_created (project_id, created_at DESC)`, `INDEX idx_jobs_status (status)` | Persists every job state transition; `error_summary` is redacted before insert. |
| `job_events` | `id INTEGER PK AUTOINCREMENT`, `job_id TEXT NOT NULL FK -> jobs(id) ON DELETE CASCADE`, `seq INTEGER NOT NULL`, `stage TEXT NOT NULL`, `level TEXT NOT NULL`, `message TEXT NOT NULL`, `metadata_json TEXT`, `created_at TEXT NOT NULL` | `UNIQUE(job_id, seq)`, `CHECK(level IN ('info','warn','error'))`, `INDEX idx_job_events_job_seq (job_id, seq)` | Ordered progress and redacted diagnostic trail; bounded event counts per job. |
| `reports` | `id TEXT PK`, `job_id TEXT NOT NULL FK -> jobs(id) ON DELETE CASCADE`, `project_id TEXT NOT NULL FK -> projects(id) ON DELETE CASCADE`, `format TEXT NOT NULL`, `output_path TEXT NOT NULL`, `digest_sha256 TEXT NOT NULL`, `manifest_sig_present INTEGER NOT NULL DEFAULT 0`, `size_bytes INTEGER NOT NULL`, `created_at TEXT NOT NULL` | `CHECK(format IN ('json','markdown','html'))`, `CHECK(manifest_sig_present IN (0,1))`, `CHECK(size_bytes >= 0)`, `INDEX idx_reports_project_created (project_id, created_at DESC)` | Stores artifact path and digest only; never stores source code or full report blobs in SQLite. |
| `installed_skills` | `id TEXT PK`, `skill_id TEXT NOT NULL`, `version TEXT NOT NULL`, `tier TEXT NOT NULL`, `source_path TEXT NOT NULL`, `manifest_sha256 TEXT NOT NULL`, `signing_key_id TEXT NOT NULL`, `capabilities_json TEXT NOT NULL`, `enabled INTEGER NOT NULL DEFAULT 1`, `verified_at TEXT NOT NULL`, `installed_at TEXT NOT NULL`, `updated_at TEXT NOT NULL` | `UNIQUE(skill_id, version)`, `CHECK(tier IN ('builtin-go','declarative-pack','wasm-tier2'))`, `CHECK(enabled IN (0,1))`, `INDEX idx_installed_skills_enabled (enabled, skill_id)` | Tracks Ed25519-verified declarative Skill Packs and future Phase 3+ `wazero` Wasm plugins. |
| `ai_policy_profiles` | `id TEXT PK`, `project_id TEXT NOT NULL FK -> projects(id) ON DELETE CASCADE`, `name TEXT NOT NULL`, `robots_aipref_enabled INTEGER NOT NULL DEFAULT 1`, `http_content_usage_enabled INTEGER NOT NULL DEFAULT 1`, `well_known_ai_enabled INTEGER NOT NULL DEFAULT 1`, `tdmrep_enabled INTEGER NOT NULL DEFAULT 1`, `ide_ignore_targets_json TEXT NOT NULL`, `anti_nulling_strict INTEGER NOT NULL DEFAULT 1`, `policy_json TEXT NOT NULL`, `created_at TEXT NOT NULL`, `updated_at TEXT NOT NULL` | `UNIQUE(project_id, name)`, `CHECK(robots_aipref_enabled IN (0,1) AND http_content_usage_enabled IN (0,1) AND well_known_ai_enabled IN (0,1) AND tdmrep_enabled IN (0,1) AND anti_nulling_strict IN (0,1))` | Stores non-secret AI opt-out (`__usage_ai-training`, `Content-Usage`, `ai.txt`, `tdmrep.json`, `.aiignore`) and anti-nulling rule selections per project. |
| `preferences` | `key TEXT PK`, `value_json TEXT NOT NULL`, `value_type TEXT NOT NULL`, `updated_at TEXT NOT NULL` | `CHECK(value_type IN ('string','bool','int','json'))` | Non-secret UI preferences (theme, reduced motion, default output dir). Secrets belong in the OS credential store, never here. |

---

## 3. Owner MySQL Database (Owner API)

**Engine & charset:** MySQL 8.x, `ENGINE=InnoDB`, `DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci`, UTC `DATETIME(6)`.  
**Identifier convention:** External domain tables use `CHAR(36)` UUIDv7 primary keys (sortable, non-enumerable); high-volume append-only tables (`payment_events`, `audit_logs`) use `BIGINT UNSIGNED AUTO_INCREMENT` for compact clustered B-tree inserts.

### 3.1 Owner MySQL ER Diagram

```mermaid
erDiagram
  users {
    char_36 id PK
    varchar email UK
    varchar password_hash
    varchar role
    varchar status
    boolean mfa_enabled
    datetime created_at
    datetime updated_at
  }

  products {
    char_36 id PK
    varchar code UK
    varchar name
    varchar status
    datetime created_at
    datetime updated_at
  }

  plans {
    char_36 id PK
    char_36 product_id FK
    varchar code UK
    varchar name
    varchar billing_interval
    int seat_limit
    int max_activations
    json entitlements_json
    json provider_price_map_json
    varchar status
  }

  orders {
    char_36 id PK
    char_36 user_id FK
    char_36 product_id FK
    char_36 plan_id FK
    varchar provider
    varchar provider_order_id
    varchar provider_customer_id
    varchar status
    char_3 currency
    bigint amount_minor
    bigint tax_minor
    datetime paid_at
    datetime refunded_at
  }

  subscriptions {
    char_36 id PK
    char_36 user_id FK
    char_36 product_id FK
    char_36 plan_id FK
    varchar provider
    varchar provider_subscription_id
    varchar provider_customer_id
    varchar status
    int quantity
    datetime current_period_start
    datetime current_period_end
    boolean cancel_at_period_end
    datetime grace_until
  }

  payment_events {
    bigint id PK
    varchar provider
    varchar provider_event_id
    varchar event_type
    boolean signature_verified
    char_64 payload_sha256
    json payload_redacted_json
    varchar processing_status
    varchar error_summary
    datetime received_at
    datetime processed_at
  }

  licenses {
    char_36 id PK
    char_36 user_id FK
    char_36 product_id FK
    char_36 plan_id FK
    char_36 order_id FK
    char_36 subscription_id FK
    char_64 license_key_hash UK
    varchar key_prefix
    varchar status
    int max_activations
    datetime issued_at
    datetime expires_at
    int offline_grace_hours
    json entitlements_json
    varchar signing_key_id FK
    datetime revoked_at
  }

  activations {
    char_36 id PK
    char_36 license_id FK
    char_64 device_id_hash
    varchar device_label
    varchar os_family
    varchar app_version
    varchar status
    datetime activated_at
    datetime last_seen_at
    datetime deactivated_at
  }

  audit_logs {
    bigint id PK
    varchar actor_type
    char_36 actor_user_id FK
    varchar action
    varchar target_type
    varchar target_id
    varchar request_id
    char_64 ip_hash
    json metadata_json
    datetime created_at
  }

  signing_keys {
    char_36 id PK
    varchar key_id UK
    varchar algorithm
    varchar purpose
    text public_key_pem
    char_64 public_key_sha256
    varchar status
    datetime created_at
    datetime activated_at
    datetime retired_at
    datetime revoked_at
  }

  products ||--o{ plans : "offers"
  users ||--o{ orders : "places"
  products ||--o{ orders : "billed_for"
  plans ||--o{ orders : "selected_in"
  users ||--o{ subscriptions : "holds"
  products ||--o{ subscriptions : "subscribes_to"
  plans ||--o{ subscriptions : "priced_by"
  users ||--o{ licenses : "owns"
  products ||--o{ licenses : "defines"
  plans ||--o{ licenses : "grants_tier"
  orders ||--o{ licenses : "funds"
  subscriptions ||--o{ licenses : "renews"
  signing_keys ||--o{ licenses : "verifies_with"
  licenses ||--o{ activations : "permits"
  users ||--o{ audit_logs : "triggers"
```

### 3.2 Owner MySQL Table Specifications

| Table | Primary Key & Important Columns | Constraints & Indexes | Purpose & Security Notes |
|---|---|---|---|
| `users` | `id CHAR(36) PK`, `email VARCHAR(255) NOT NULL`, `password_hash VARCHAR(255) NOT NULL`, `role ENUM('owner','admin','support','customer') NOT NULL`, `status ENUM('active','suspended','deleted') NOT NULL`, `mfa_enabled TINYINT(1) NOT NULL DEFAULT 0`, `created_at DATETIME(6) NOT NULL`, `updated_at DATETIME(6) NOT NULL`, `deleted_at DATETIME(6) NULL` | `UNIQUE uq_users_email (email)`, `INDEX idx_users_status_role (status, role)` | Owner/admin/customer identities. Password hashes use Argon2id; never store plaintext passwords. |
| `products` | `id CHAR(36) PK`, `code VARCHAR(64) NOT NULL`, `name VARCHAR(128) NOT NULL`, `description TEXT`, `status ENUM('active','archived') NOT NULL`, `created_at DATETIME(6) NOT NULL`, `updated_at DATETIME(6) NOT NULL` | `UNIQUE uq_products_code (code)` | WALLPHP product catalog (e.g., `wallphp-desktop`, `wallphp-team`). |
| `plans` | `id CHAR(36) PK`, `product_id CHAR(36) NOT NULL FK -> products(id)`, `code VARCHAR(64) NOT NULL`, `name VARCHAR(128) NOT NULL`, `billing_interval ENUM('one_time','monthly','annual') NOT NULL`, `seat_limit INT UNSIGNED NOT NULL DEFAULT 1`, `max_activations INT UNSIGNED NOT NULL DEFAULT 2`, `entitlements_json JSON NOT NULL`, `provider_price_map_json JSON NOT NULL`, `status ENUM('active','grandfathered','archived') NOT NULL`, `created_at DATETIME(6)`, `updated_at DATETIME(6)` | `UNIQUE uq_plans_code (code)`, `INDEX idx_plans_product_status (product_id, status)` | Maps WALLPHP plan codes to Paddle/Polar/Stripe price IDs and canonical feature flags. |
| `orders` | `id CHAR(36) PK`, `user_id CHAR(36) NOT NULL FK -> users(id)`, `product_id CHAR(36) NOT NULL FK -> products(id)`, `plan_id CHAR(36) NOT NULL FK -> plans(id)`, `provider ENUM('paddle','polar','stripe') NOT NULL`, `provider_order_id VARCHAR(128) NOT NULL`, `provider_customer_id VARCHAR(128) NOT NULL`, `status ENUM('pending','paid','refunded','partially_refunded','disputed','canceled') NOT NULL`, `currency CHAR(3) NOT NULL`, `amount_minor BIGINT NOT NULL`, `tax_minor BIGINT NOT NULL DEFAULT 0`, `paid_at DATETIME(6) NULL`, `refunded_at DATETIME(6) NULL`, `created_at DATETIME(6)`, `updated_at DATETIME(6)` | `UNIQUE uq_orders_provider_order (provider, provider_order_id)`, `INDEX idx_orders_user_created (user_id, created_at DESC)`, `INDEX idx_orders_status (status)` | Provider-agnostic order ledger; never stores raw card numbers or billing PANs (PCI-DSS SAQ-A). |
| `subscriptions` | `id CHAR(36) PK`, `user_id CHAR(36) NOT NULL FK -> users(id)`, `product_id CHAR(36) NOT NULL FK -> products(id)`, `plan_id CHAR(36) NOT NULL FK -> plans(id)`, `provider ENUM('paddle','polar','stripe') NOT NULL`, `provider_subscription_id VARCHAR(128) NOT NULL`, `provider_customer_id VARCHAR(128) NOT NULL`, `status ENUM('active','trialing','past_due','paused','canceled','expired') NOT NULL`, `quantity INT UNSIGNED NOT NULL DEFAULT 1`, `current_period_start DATETIME(6) NOT NULL`, `current_period_end DATETIME(6) NOT NULL`, `cancel_at_period_end TINYINT(1) NOT NULL DEFAULT 0`, `grace_until DATETIME(6) NULL`, `created_at DATETIME(6)`, `updated_at DATETIME(6)` | `UNIQUE uq_subs_provider_sub (provider, provider_subscription_id)`, `INDEX idx_subs_user_status (user_id, status)`, `INDEX idx_subs_period_end (status, current_period_end)` | Tracks recurring MoR/PSP subscription windows and reconciliation targets. |
| `payment_events` | `id BIGINT UNSIGNED PK AUTO_INCREMENT`, `provider ENUM('paddle','polar','stripe') NOT NULL`, `provider_event_id VARCHAR(128) NOT NULL`, `event_type VARCHAR(128) NOT NULL`, `signature_verified TINYINT(1) NOT NULL`, `payload_sha256 CHAR(64) NOT NULL`, `payload_redacted_json JSON NOT NULL`, `processing_status ENUM('received','processed','ignored','failed') NOT NULL`, `error_summary VARCHAR(512) NULL`, `received_at DATETIME(6) NOT NULL`, `processed_at DATETIME(6) NULL` | `UNIQUE uq_payment_events_dedup (provider, provider_event_id)`, `INDEX idx_payment_events_status_received (processing_status, received_at)` | Strict webhook idempotency ledger. Stores only redacted payloads after HMAC signature verification; never stores webhook secrets. |
| `licenses` | `id CHAR(36) PK`, `user_id CHAR(36) NOT NULL FK -> users(id)`, `product_id CHAR(36) NOT NULL FK -> products(id)`, `plan_id CHAR(36) NOT NULL FK -> plans(id)`, `order_id CHAR(36) NULL FK -> orders(id)`, `subscription_id CHAR(36) NULL FK -> subscriptions(id)`, `license_key_hash CHAR(64) NOT NULL`, `key_prefix VARCHAR(16) NOT NULL`, `status ENUM('active','past_due','suspended','revoked','expired') NOT NULL`, `max_activations INT UNSIGNED NOT NULL`, `issued_at DATETIME(6) NOT NULL`, `expires_at DATETIME(6) NOT NULL`, `offline_grace_hours INT UNSIGNED NOT NULL DEFAULT 336`, `entitlements_json JSON NOT NULL`, `signing_key_id VARCHAR(64) NOT NULL FK -> signing_keys(key_id)`, `revoked_at DATETIME(6) NULL`, `revocation_reason VARCHAR(255) NULL`, `created_at DATETIME(6)`, `updated_at DATETIME(6)` | `UNIQUE uq_licenses_key_hash (license_key_hash)`, `INDEX idx_licenses_user_status (user_id, status)`, `INDEX idx_licenses_status_expires (status, expires_at)`, `INDEX idx_licenses_subscription (subscription_id)` | Canonical entitlement authority. Stores SHA-256 hash of license claim key + short non-sensitive prefix only. |
| `activations` | `id CHAR(36) PK`, `license_id CHAR(36) NOT NULL FK -> licenses(id) ON DELETE CASCADE`, `device_id_hash CHAR(64) NOT NULL`, `device_label VARCHAR(128) NOT NULL`, `os_family ENUM('windows','linux','macos','other') NOT NULL`, `app_version VARCHAR(32) NOT NULL`, `status ENUM('active','deactivated','revoked') NOT NULL`, `activated_at DATETIME(6) NOT NULL`, `last_seen_at DATETIME(6) NOT NULL`, `deactivated_at DATETIME(6) NULL` | `UNIQUE uq_activations_license_device (license_id, device_id_hash)`, `INDEX idx_activations_license_status (license_id, status)` | Minimized salted `device_id_hash` only; no raw hardware serials or hostnames unless user supplies a label. |
| `audit_logs` | `id BIGINT UNSIGNED PK AUTO_INCREMENT`, `actor_type ENUM('user','webhook','system') NOT NULL`, `actor_user_id CHAR(36) NULL FK -> users(id) ON DELETE SET NULL`, `action VARCHAR(96) NOT NULL`, `target_type VARCHAR(64) NOT NULL`, `target_id VARCHAR(64) NOT NULL`, `request_id VARCHAR(64) NULL`, `ip_hash CHAR(64) NULL`, `metadata_json JSON NOT NULL`, `created_at DATETIME(6) NOT NULL` | `INDEX idx_audit_target (target_type, target_id, created_at DESC)`, `INDEX idx_audit_created (created_at DESC)`, `INDEX idx_audit_actor (actor_user_id, created_at DESC)` | Append-only record of owner actions, webhook grants/revocations, and key lifecycle events. |
| `signing_keys` | `id CHAR(36) PK`, `key_id VARCHAR(64) NOT NULL`, `algorithm ENUM('Ed25519') NOT NULL DEFAULT 'Ed25519'`, `purpose ENUM('license','skill_pack','release_manifest') NOT NULL`, `public_key_pem TEXT NOT NULL`, `public_key_sha256 CHAR(64) NOT NULL`, `status ENUM('staged','active','retiring','revoked') NOT NULL`, `created_at DATETIME(6) NOT NULL`, `activated_at DATETIME(6) NULL`, `retired_at DATETIME(6) NULL`, `revoked_at DATETIME(6) NULL` | `UNIQUE uq_signing_keys_key_id (key_id)`, `UNIQUE uq_signing_keys_pub_sha256 (public_key_sha256)`, `INDEX idx_signing_keys_purpose_status (purpose, status)` | **PUBLIC KEY METADATA ONLY.** Private signing keys MUST NEVER be stored in MySQL. |

> **Schema note:** MySQL also maintains a `schema_migrations` table (`version VARCHAR(64) PK`, `name VARCHAR(255)`, `checksum_sha256 CHAR(64)`, `applied_at DATETIME(6)`) managed by the migration runner.

---

## 4. Data Ownership and Privacy Boundaries

| Data Category | SQLite (Local) | MySQL (Owner API) | MoR Provider | Local Filesystem / OS Vault |
|---|---|---|---|---|
| Customer source code & archives | Never | Never | Never | Yes (read-only input + isolated workspace) |
| Build/scan reports & bounded logs | Metadata/path/digest only | Never | Never | Yes (explicit output dir) |
| Local projects, scan/AI profiles, installed skills | Yes | Never | Never | N/A |
| Non-secret UI preferences | Yes (`preferences`) | Never | Never | N/A |
| Local API tokens / cached signed entitlements | Never (plaintext) | N/A | Never | Yes (OS Credential Store) |
| Customer email, role, orders, subscriptions, licenses | Never | Yes | Customer/tax data | N/A |
| Raw card PAN / CVV / bank details | Never | Never | Yes (PCI-DSS MoR) | Never |
| Ed25519 **public** verification keys | Compiled keyring | Yes (`signing_keys`) | Never | N/A |
| Ed25519 **private** signing keys | **NEVER** | **NEVER** | **NEVER** | Cloud KMS / HSM / offline custody ONLY |
| Vendor encoder licenses (PHPcube / ionCube) | Never | Never | Never | User-managed vendor install outside Git |

---

## 5. Transaction, Locking, and Migration Discipline

### 5.1 Critical Transactional Workflows

1. **Webhook ingestion and entitlement update (MySQL):**
   - Execute `INSERT INTO payment_events ...`, row lock via `SELECT ... FROM subscriptions/orders/licenses ... FOR UPDATE`, state transition updates, `INSERT INTO audit_logs`, and `UPDATE payment_events SET processing_status = 'processed'` in **one ACID transaction**.
   - Duplicate `(provider, provider_event_id)` returns `200 OK` with zero mutations.
2. **Device activation quota enforcement (MySQL):**
   - Lock the parent `licenses` row (`SELECT id, status, max_activations, expires_at FROM licenses WHERE id = ? FOR UPDATE`).
   - Count active rows in `activations` (`WHERE license_id = ? AND status = 'active'`).
   - Reject with `409 Conflict` if active count >= `max_activations` (unless re-activating the exact same `device_id_hash`).
   - Insert/update `activations`, record `audit_logs`, commit, then sign the entitlement via KMS/HSM.
3. **Local job state transitions (SQLite):**
   - Wrap `UPDATE jobs` + `INSERT INTO job_events` in a single `BEGIN IMMEDIATE` transaction so UI progress and persisted state never diverge on crash or cancellation.

### 5.2 Migration Discipline

- Maintain separate versioned SQL directories:
  - `migrations/sqlite/0001_initial.sql`, `0002_...sql`
  - `migrations/mysql/0001_initial.sql`, `0002_...sql`
- Migrations are **forward-only** in production; each applied migration's SHA-256 checksum is verified on startup to detect accidental edits to already-released migration files.
- Account for MySQL implicit DDL commits: keep each MySQL migration file atomic and minimal, take a verified pre-migration snapshot before production release, and test every migration on a fresh MySQL 8.x instance AND an upgraded previous-version snapshot in CI.
- Test SQLite migrations against temporary databases on both Ubuntu and Windows CI runners, plus verify SQLite backup/integrity checks (`PRAGMA integrity_check`).

---

## 6. MVP Simplifications and Non-Goals

- No Redis, Memcached, Elasticsearch, Kafka, or separate analytics database in MVP.
- No microservice-per-table split.
- No local multi-user password database in SQLite.
- No PHP source code blobs or ZIP archives stored inside SQLite or MySQL.
- Consider SQLCipher for local SQLite only if a future documented threat assessment proves it adds defense beyond OS account and disk encryption.

---

## 7. Related Documents

- [Infrastructure Architecture](INFRASTRUCTURE.md)
- [Payment and Billing System](../01-architecture/PAYMENT-AND-BILLING-SYSTEM.md)
- [Skill and Plugin System](../01-architecture/SKILL-AND-PLUGIN-SYSTEM.md)
- [Phase 1 Implementation Blueprint](../07-implementation/PHASE-1-IMPLEMENTATION-BLUEPRINT.md)
- [Phase M05: Owner Licensing and Release](../05-PHASE-M05-LICENSING-RELEASE/README.md)
- [Privacy Policy](../05-security/PRIVACY-POLICY.md)