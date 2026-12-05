# WALLPHP Infrastructure Architecture

**Status:** Proposed canonical specification  
**Last updated:** 2026-12-05  
**Scope:** Local desktop runtime and build infrastructure (Ubuntu 24.04 and Windows x64), Go Owner API server infrastructure, signing key custody, AI opt-out HTTP edge policy, backup/restore verification, and independent cross-platform CI/CD pipelines.

---

## 1. Infrastructure Topology

WALLPHP follows a **local-first desktop plus single modular Owner API** deployment topology. Customer project source code never leaves the developer workstation unless explicitly exported or consented to in a future phase.

```mermaid
flowchart TB
  subgraph WORKSTATION["Developer Workstation (Local-First)"]
    DESKTOP["WALLPHP Desktop (Go 1.24 + Wails v2 + Svelte 5)"]
    SQLITE[("Local SQLite (modernc.org/sqlite, pure Go)")]
    VAULT["OS Credential Store (Windows CredMan / Linux Secret Service)"]
    FS_SRC["Project Source Tree (Read-Only Input)"]
    FS_WORK["Isolated Workspaces and Report Output"]
    VENDORS["User-Licensed PHP / PHPcube / ionCube CLIs (Optional)"]

    DESKTOP --> SQLITE
    DESKTOP --> VAULT
    DESKTOP --> FS_SRC
    DESKTOP --> FS_WORK
    DESKTOP --> VENDORS
  end

  subgraph EDGE["Owner API Infrastructure (Single Modular Go Service)"]
    PROXY["TLS Termination Proxy (TLS 1.3 + Rate Limits + Content-Usage Headers)"]
    API["Go Owner API (cmd/wallphp-api)"]
    MYSQL[("Owner MySQL 8.x (InnoDB, TLS)")]
    KMS["Ed25519 Signing Key Custody (Cloud KMS / HSM / Offline Root)"]
    BACKUP["Encrypted Off-Host Backups + Restore Drills"]
    LOGS["Structured Redacted Logs (log/slog)"]

    PROXY --> API
    API --> MYSQL
    API --> KMS
    API --> LOGS
    MYSQL --> BACKUP
  end

  subgraph EXTERNAL["Merchant of Record / PSP Billing (PCI-DSS SAQ-A)"]
    PADDLE["Paddle Billing (Primary B2B MoR)"]
    POLAR["Polar.sh (Secondary Developer MoR)"]
    STRIPE["Stripe Billing / Managed Payments (Enterprise)"]
  end

  subgraph CI["GitHub Actions CI (Independent OS Runners)"]
    CI_UBUNTU["Ubuntu 24.04 Runner (-tags webkit2_41)"]
    CI_WIN["Windows x64 Runner (WebView2, zero CGO SQLite)"]
    CI_API["Owner API + MySQL 8.x Integration Runner"]
    CI_LAB["PHP ABI Validation Lab (Isolated Linux/Windows Targets)"]
  end

  DESKTOP <-->|"HTTPS / JSON (License & Checkout URLs Only)"| PROXY
  PADDLE -->|"Signed Webhooks (Paddle-Signature)"| PROXY
  POLAR -->|"Signed Webhooks (Standard Webhooks)"| PROXY
  STRIPE -->|"Signed Webhooks (Stripe-Signature)"| PROXY
```

---

## 2. Local Desktop Infrastructure

### 2.1 Desktop Runtime Baseline

| Component | Baseline Selection | Rationale & Platform Notes |
|---|---|---|
| **Primary language** | **Go 1.24** | Single toolchain across desktop core, adapters, and Owner API; strong process supervision, concurrency, and standard cryptography (`crypto/ed25519`, `crypto/sha256`, `crypto/hmac`). |
| **Desktop shell** | **Wails v2 (`v2.17.0` line)** | Mature production bindings between Go services and Svelte/TypeScript UI; stable WebView integration on both Ubuntu 24.04 and Windows x64. |
| **Frontend stack** | **Svelte 5 + TypeScript + Vite** | Presentational UI layer only; strict TypeScript checking; zero security/authorization decisions in frontend code. |
| **Local database** | **`modernc.org/sqlite` (pure Go)** | **Zero CGO** required for SQLite; eliminates C compiler/MinGW cross-compilation fragility on Windows and Linux while preserving full SQLite WAL and relational integrity. |
| **OS secret storage** | Native OS credential store | Local API session tokens and cached entitlement metadata that need OS protection are stored via OS-native vaults, never in plaintext SQLite `preferences` rows. |

### 2.2 Platform-Specific Desktop Build Requirements

1. **Ubuntu 24.04 (Linux x86_64):**
   - Required system development packages: `libgtk-3-dev`, `libwebkit2gtk-4.1-dev`, and `pkg-config`.
   - Build tag requirement: Go/Wails builds on Ubuntu 24.04 MUST pass **`-tags webkit2_41`** so Wails links against Ubuntu 24.04's WebKitGTK 4.1 runtime (`libwebkit2gtk-4.1`) rather than the deprecated 4.0 package.
   - SQLite remains pure Go (`modernc.org/sqlite`), keeping CGO surface strictly limited to the Wails GTK/WebKit host binding.
2. **Windows x64:**
   - Uses native **Microsoft Edge WebView2** runtime (Evergreen bootstrapper or system-installed WebView2; installer verifies presence before launch).
   - Pure-Go `modernc.org/sqlite` requires **zero CGO / zero MinGW/GCC toolchain** for database persistence, simplifying Windows CI builds and reproducible releases.
   - Windows desktop acts as a control plane and inspection/packaging host, **not** a Linux PHP runtime loader.

### 2.3 Why Wails v2 Now and Wails v3 Later

- **Wails v3** requires **Go 1.26** and transitions Linux desktop builds to **GTK4 / WebKitGTK 6.0**.
- As of December 2026, WALLPHP standardizes on **Go 1.24 + Wails v2 (`v2.17.0` line)** to preserve stable Ubuntu 24.04 packaging (`libgtk-3-dev` + `libwebkit2gtk-4.1-dev` + `-tags webkit2_41`), predictable Windows WebView2 behavior, and low toolchain churn during Phases 1–2.
- Wails v3 is tracked as a planned future upgrade governed by a dedicated ADR once Go 1.26, GTK4/WebKitGTK 6.0 distro packaging, and accessibility parity pass full independent Ubuntu and Windows test gates.

### 2.4 Local Filesystem Isolation

- **Source directory:** Opened read-only during inspection; WALLPHP never mutates user source trees.
- **Workspaces:** Every protection or packaging job executes inside a freshly created isolated directory under the user's WALLPHP app data directory (`<app_data>/workspaces/<job_id>/`) with canonical root confinement.
- **Report output:** Deterministic JSON/Markdown/HTML reports write only to an explicit WALLPHP-managed output path recorded in SQLite `reports`.
- **Logs:** Bounded size-rotated diagnostic files with mandatory secret/path-redaction filters.

---

## 3. Owner API Server Infrastructure

The Owner API (`cmd/wallphp-api`) is deployed as a **single modular Go HTTPS service** backed by **MySQL 8.x**. No microservices, Redis, Elasticsearch, or distributed message brokers are introduced for MVP.

### 3.1 Compute, Network, and TLS Termination

- **Runtime:** Statically linked Linux x86_64 Go 1.24 binary running as an unprivileged system user inside a hardened container or systemd unit (`NoNewPrivileges=true`, read-only root filesystem except bounded temp/log paths).
- **TLS termination:** Reverse proxy (e.g., Caddy, Nginx, or managed HTTPS load balancer) enforcing **TLS 1.2+ / TLS 1.3**, strict HSTS (`Strict-Transport-Security`), and forwarding verified client IP headers only from trusted proxy CIDRs.
- **Request limits:** Strict server read/write/idle timeouts and `http.MaxBytesReader` caps (default 1 MiB on webhook routes, 256 KiB on JSON API routes).
- **Rate limiting:**
  - Authentication and license activation endpoints: strict per-IP and per-account token-bucket limits to mitigate brute-force and credential stuffing.
  - Webhook endpoints (`/v1/webhooks/{provider}`): higher burst allowance with mandatory constant-time HMAC signature validation before JSON parsing or DB writes.

### 3.2 AI Opt-Out and Crawler HTTP Edge Headers

All public Owner API endpoints, documentation sites, and hosted download endpoints emit standardized AI opt-out directives:

- **HTTP Response Headers:**
  - `Content-Usage: train-ai=n, ai-use=n` (per IETF `draft-ietf-aipref-vocab-08` and `draft-ietf-aipref-attach-05`).
  - `X-Robots-Tag: noai, noimageai, noindex` (on API, private portal, and binary download routes).
- **Root / Well-Known Static Policies (on web & API hosts):**
  - `/robots.txt` including the October 30, 2026 unified IETF AIPREF policy token (`User-agent: __usage_ai-training`) plus explicit bot `Disallow` rules.
  - `/.well-known/ai.txt` and `/.well-known/ai.json` per `draft-car-ai-txt-wellknown-00`.
  - `/.well-known/tdmrep.json` per W3C TDM Reservation Protocol (EU Directive 2019/790 Art. 4(3)).

> **Honesty invariant:** HTTP headers and static policy files communicate machine-readable legal and operational opt-out preferences obeyed by compliant crawlers and AI systems. They are not cryptographic access controls and never replace authentication, authorization, or TLS. See [AI Protection and Anti-Nulling](../05-security/AI-PROTECTION-AND-ANTI-NULLING.md).

### 3.3 MySQL 8.x Database Hosting

- **Engine and charset:** MySQL 8.x, **InnoDB**, `utf8mb4` / `utf8mb4_0900_ai_ci`, UTC session timezone (`time_zone = '+00:00'`), strict SQL mode (`STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION`).
- **Transport security:** Mandatory TLS (`require_secure_transport = ON`) between `cmd/wallphp-api` and MySQL; private network binding only (never publicly routable).
- **Least privilege:** Runtime DB account receives only `SELECT, INSERT, UPDATE, DELETE` on WALLPHP tables. Schema DDL (`CREATE`, `ALTER`, `DROP`) runs exclusively through a dedicated migration credential during controlled release windows.

### 3.4 Ed25519 Signing Key Custody

WALLPHP uses **Ed25519** for signing license entitlements, Skill Pack manifests, and release update manifests (`manifest.sig`):

- **Strict prohibition:** Private signing keys MUST NEVER be stored in MySQL, Git repositories, CI build logs, plaintext `.env` files, or desktop binaries.
- **Key custody hierarchy:**
  1. **Offline Root / Release Signing Key:** Stored in hardware-backed offline custody (hardware security key / air-gapped HSM) for signing desktop releases and official Skill Pack manifests.
  2. **Online Entitlement Signing Key:** Held in a managed **Cloud KMS / HSM** (or dedicated hardware signing service) callable only by the authenticated `cmd/wallphp-api` runtime identity via IAM/mTLS.
- **Public metadata registry:** MySQL `signing_keys` stores **public key PEM, SHA-256 fingerprint, `key_id`, algorithm, status (`active`, `retiring`, `revoked`), and rotation timestamps only**.
- **Zero-downtime key rotation:**
  1. Generate new Ed25519 key pair in KMS/HSM (`key_id_next`) and register its public key in `signing_keys` and the next desktop release keyring.
  2. Begin signing new entitlements with `key_id_next` while keeping `key_id_prev` in `retiring` status for the overlap window.
  3. Retire `key_id_prev` once overlap completes; immediately mark `revoked` in an incident and ship an urgent keyring update.

### 3.5 Encrypted Backups and Restore Verification

- **Automated snapshots:** Encrypted daily full MySQL snapshots plus continuous encrypted binary-log archiving (point-in-time recovery target RPO <= 15 minutes) stored in an isolated backup account/bucket with object immutability/retention locks.
- **Encryption:** AES-256 server-side or client-side backup encryption using backup keys separated from the database host and signing keys.
- **Mandatory restore drills:** Scheduled quarterly (and pre-major-release) automated restore into an isolated staging MySQL instance, verifying row counts, migration checksums, foreign-key integrity, and sample license verification. An untested backup is never treated as verified recovery evidence.

### 3.6 Structured Redacted Logging and Health Probes

- **Structured JSON logging (`log/slog`):** Every request carries a correlation `request_id`, HTTP method, normalized route pattern, status code, and latency.
- **Mandatory redaction layer:** Automatically strips or masks `Authorization`, `Cookie`, `Paddle-Signature`, `webhook-signature`, `Stripe-Signature`, raw license keys, password hashes, email addresses (or salted hash), and any raw request/response bodies.
- **Health endpoints:**
  - `GET /healthz`: liveness probe (process alive, no external dependencies).
  - `GET /readyz`: readiness probe (verifies MySQL connectivity with short timeout and KMS signing key reachability without exposing secrets).

---

## 4. CI/CD and Independent Cross-Platform Validation

### 4.1 Independent OS Runner Rule

Per WALLPHP quality invariants: **Ubuntu and Windows test runs are independent evidence.** A passing Ubuntu CI job NEVER proves Windows compatibility, and a passing Windows CI job NEVER proves Ubuntu compatibility.

| CI Workflow Job | Runner OS | Mandatory Checks |
|---|---|---|
| `go-core-ubuntu` | `ubuntu-24.04` | `gofmt` diff check, `go vet ./...`, `go test -race ./...`, `govulncheck ./...`, SQLite migration & negative tests (`modernc.org/sqlite`). |
| `go-core-windows` | `windows-latest` | `go vet ./...`, `go test ./...`, pure-Go SQLite path/reparse-point/traversal tests (independent of Ubuntu). |
| `frontend-checks` | `ubuntu-24.04` | `npm ci`, TypeScript typecheck, ESLint/Svelte check, component unit & accessibility tests, `npm run build`. |
| `desktop-build-ubuntu` | `ubuntu-24.04` | Install `libgtk-3-dev`, `libwebkit2gtk-4.1-dev`, `pkg-config`; compile Wails v2 binary with `-tags webkit2_41`; run headless/smoke startup check. |
| `desktop-build-windows` | `windows-latest` | Compile Wails v2 Windows x64 binary (WebView2, zero CGO SQLite); run independent Windows smoke test. |
| `owner-api-mysql` | `ubuntu-24.04` + MySQL 8.x service | Run MySQL migrations, signed webhook tests (Paddle 5s replay, Polar Standard Webhooks, Stripe), idempotency, concurrency, and Ed25519 signing/rotation tests. |
| `security-and-skills` | `ubuntu-24.04` | Secret scanning, SBOM generation (CycloneDX/SPDX), JSON validation (`policies/ai-directives/well-known/*.json`, `.agents/environment.json`), YAML frontmatter validation for `.agents/skills/*/SKILL.md`. |
| `php-compat-lab` | Dedicated isolated Linux x86_64 & Windows x64 matrices | Exact PHP minor version, Zend Module API, SAPI (CLI vs FPM/web), NTS/ZTS, debug mode, compiler/libc validation. **Zero vendor proprietary binaries committed to Git**; licensed encoders/loaders provisioned via private runner volumes only. |

### 4.2 Release Packaging and Integrity Gates

- Every release candidate generates:
  - Reproducible SHA-256 checksums (`SHA256SUMS`).
  - Detached Ed25519 release manifest signature (`manifest.sig`) signed by offline/HSM release custody.
  - Windows Authenticode signature when a code-signing certificate is configured.
  - Versioned compatibility evidence record noting exact OS, architecture, commit SHA, and pass/fail/unknown status per matrix cell.
- No release may be promoted if any critical/high vulnerability, secret leak, unsigned artifact, or unverified migration failure remains open.

---

## 5. Related Documents

- [Database Design](DATABASE.md)
- [Technology Stack](TECHNOLOGY-STACK.md)
- [System Architecture](../01-architecture/SYSTEM-ARCHITECTURE.md)
- [Payment and Billing System](../01-architecture/PAYMENT-AND-BILLING-SYSTEM.md)
- [Skill and Plugin System](../01-architecture/SKILL-AND-PLUGIN-SYSTEM.md)
- [Deployment Profiles](../10-operations/DEPLOYMENT-PROFILES.md)
- [ADR-0002: Payments, Plugins, Tooling, and AI-Policy Decisions](../11-decisions/ADR-0002-payments-plugins-ai-policy.md)
