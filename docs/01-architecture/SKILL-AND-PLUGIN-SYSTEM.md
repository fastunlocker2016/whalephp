# WALLPHP Skill-Based System and Secure Plugin Architecture

**Status:** Proposed canonical specification  
**Last updated:** 2026-12-05  
**Scope:** Dual-layer architecture separating workspace agent skills (`.agents/skills/`) from WALLPHP's runtime skill and plugin system (`internal/plugins`, `internal/skills`), including capability-based security, Ed25519-signed declarative Skill Packs, and future `wazero` WebAssembly sandboxing.

---

## 1. Dual-Layer Architecture Overview

WALLPHP intentionally separates **development-time agent skills** from **runtime application plugins and capability packs**. Conflating the two creates security risks (treating LLM instructions as executable trust boundaries) and operational fragility.

```mermaid
flowchart TB
  subgraph LAYER_A["Layer A: Workspace Agent Skills (.agents/skills/)"]
    SPEC["agentskills.io Standard (SKILL.md YAML Frontmatter)"]
    S1["Stage 1: Discovery (name + description)"]
    S2["Stage 2: Activation (SKILL.md body)"]
    S3["Stage 3: Deep Resources (scripts/, references/, assets/)"]
    SPEC --> S1 --> S2 --> S3
  end

  subgraph LAYER_B["Layer B: WALLPHP Runtime Skill and Plugin System"]
    CORE["Go Application Core (internal/app)"]
    REG["Capability Broker and Policy Engine (deny-by-default)"]
    VER["Ed25519 + SHA-256 Manifest Verifier"]

    subgraph TIER1["Tier 1 (Phase 1+ Immediate)"]
      GOPLUG["Compiled Go Plugins (internal/plugins)"]
      PACKS["Signed Declarative Skill Packs (internal/skills)"]
    end

    subgraph TIER2["Tier 2 (Phase 3+ ADR-Backed)"]
      WASM["Pure-Go wazero Wasm Sandbox (zero CGO)"]
    end

    CORE --> REG
    REG --> VER
    VER --> GOPLUG
    VER --> PACKS
    VER -.->|"Phase 3+ ADR Gate"| WASM
  end

  HOST_FS["Confined Project FS (Read-Only)"]
  HOST_OUT["Managed Report Output Dir"]
  HOST_PHP["Allowlisted PHP / Vendor CLI (Arg Array)"]
  HOST_API["Owner API Webhook Host (Server-Only)"]

  REG --> HOST_FS
  REG --> HOST_OUT
  REG --> HOST_PHP
  REG --> HOST_API
```

---

## 2. Layer A: Workspace Agent Skills (`.agents/skills/`)

Workspace Agent Skills govern how AI coding agents and engineering automation collaborate on the WALLPHP repository itself. They never execute inside the compiled WALLPHP desktop or Owner API binaries.

### 2.1 Conformance to `agentskills.io`

Every workspace skill lives in `.agents/skills/<skill-name>/` and conforms strictly to the **`agentskills.io`** open specification:

- **Directory and `SKILL.md`:** Required `SKILL.md` file with YAML frontmatter.
- **Required frontmatter fields:**
  - `name`: lowercase alphanumeric plus hyphens (`^[a-z0-9-]+$`), **matching the parent directory name exactly**.
  - `description`: concise, trigger-oriented summary of when the skill applies and what it enforces.
- **Optional frontmatter fields:** `license`, `compatibility`, `metadata`.
- **Optional companion directories:**
  - `scripts/`: deterministic helper scripts invoked only when needed.
  - `references/`: deeper checklists, matrices, or schemas.
  - `assets/`: static templates or fixtures.

### 2.2 Progressive 3-Stage Loading

To keep agent context lean and auditable, skills load progressively:

1. **Stage 1 — Discovery:** Only YAML frontmatter (`name`, `description`) is indexed at session startup.
2. **Stage 2 — Activation:** The full `SKILL.md` instructions load only when the active task matches the skill's scope.
3. **Stage 3 — On-Demand Resources:** Files under `scripts/`, `references/`, and `assets/` are read only when explicitly referenced by the active workflow.

### 2.3 Canonical WALLPHP Workspace Skills

| Skill Directory | Responsibility |
|---|---|
| `.agents/skills/wallphp-architecture/SKILL.md` | Enforces Go-first modular monolith, Wails/Svelte presentation boundary, SQLite/MySQL split, and ADR discipline. |
| `.agents/skills/wallphp-security-audit/SKILL.md` | Enforces archive/path safety, arg-array process invocation, secret redaction, AI-policy honesty, and zero vendor-bypass rules. |
| `.agents/skills/wallphp-php-compat/SKILL.md` | Enforces exact PHP API/minor/arch/NTS-ZTS/compiler/libc matching, separate CLI vs FPM evidence, and Ubuntu vs Windows independence. |
| `.agents/skills/wallphp-billing-licensing/SKILL.md` | Enforces provider-agnostic MoR adapters (Paddle/Polar/Stripe, no Lemon Squeezy), PCI SAQ-A, idempotent webhooks, and Ed25519 signing custody. |
| `.agents/skills/wallphp-release-gate/SKILL.md` | Enforces formatting, static analysis, negative tests, independent OS CI runners, SBOM/audit checks, and signed release manifests. |

---

## 3. Layer B: WALLPHP Runtime Skill and Plugin System (`internal/plugins`, `internal/skills`)

### 3.1 Why Go Native `plugin` (`.so`) Is Explicitly Rejected

WALLPHP **rejects** Go's standard library `plugin` package (`.so` dynamic shared libraries) for runtime extensibility:

1. **No Windows support:** Go's `plugin` package supports only Linux, FreeBSD, and macOS. Windows x64 is a primary WALLPHP desktop platform.
2. **Brittle ABI lock-in:** Loaded `.so` plugins must be compiled with the exact same Go compiler version, identical dependency graph versions, and matching build flags as the host binary.
3. **Zero sandboxing:** A native `.so` executes directly inside the host process address space with unrestricted memory, filesystem, and network privileges — violating WALLPHP's untrusted-input threat model.
4. **CGO coupling:** Go `plugin` requires CGO, conflicting with WALLPHP's zero-CGO pure-Go portability strategy (`modernc.org/sqlite`).

### 3.2 Tier 1 (Phase 1+ Immediate): Compiled Typed Go Interfaces + Signed Declarative Skill Packs

Tier 1 delivers immediate extensibility with zero dynamic-code-execution risk:

#### A. Compiled Typed Go Plugins (`internal/plugins`)

Core engines and adapters implement narrow, statically compiled Go interfaces wired through `internal/app`:

```go
package plugins

import "context"

// Capability identifies an explicit, deny-by-default permission scope.
type Capability string

const (
	CapFSRead          Capability = "fs:read"
	CapPHPInspect      Capability = "php:inspect"
	CapPolicyAI        Capability = "policy:ai"
	CapCryptoVerify    Capability = "crypto:verify"
	CapPaymentWebhook  Capability = "payment:webhook"
	CapVendorPreflight Capability = "vendor:preflight"
	CapReportExport    Capability = "report:export"
)

// Descriptor identifies a registered plugin and its declared scopes.
type Descriptor struct {
	ID           string
	Version      string
	Tier         string // "builtin-go", "declarative-pack", "wasm-tier2"
	RuntimeHost  string // "desktop", "owner-api", "both"
	Capabilities []Capability
}

// Plugin is the common lifecycle contract for compiled Go plugins.
type Plugin interface {
	Descriptor() Descriptor
	HealthCheck(ctx context.Context) error
}
```

#### B. Ed25519-Signed Declarative Skill Packs (`internal/skills`)

Declarative Skill Packs extend WALLPHP with framework scan rules, exclusion templates, hosting preflight heuristics, AI-policy static directive templates, and compliance checklists **without executing arbitrary code**.

Every Skill Pack is distributed as a deterministic bundle containing:

- `skill.manifest.json` — canonical metadata, semantic version, minimum WALLPHP version, explicit capability scopes, and **SHA-256 digests pinning every bundled file**.
- `skill.manifest.sig` — detached **Ed25519 signature** over the canonical `skill.manifest.json` bytes, indexed by `signing_key_id`.
- Declarative content files (`rules/*.json`, `templates/*`, `checklists/*.json`) — strictly data/templates, never executable binaries or shell scripts.

Example `skill.manifest.json` (synthetic placeholder hashes only):

```json
{
  "schema_version": 1,
  "skill_id": "pack.laravel",
  "version": "1.0.0",
  "tier": "declarative-pack",
  "runtime_host": "desktop",
  "min_wallphp_version": "0.1.0",
  "signing_key_id": "wallphp_skill_ed25519_2026q4",
  "capabilities": [
    "fs:read",
    "php:inspect",
    "report:export"
  ],
  "files": [
    {
      "path": "rules/exclusions.json",
      "sha256": "0000000000000000000000000000000000000000000000000000000000000000"
    },
    {
      "path": "rules/laravel-markers.json",
      "sha256": "1111111111111111111111111111111111111111111111111111111111111111"
    }
  ]
}
```

**Fail-closed activation checks (enforced in Go before loading any Skill Pack):**
1. Reject path traversal (`..`), absolute paths, symlinks, duplicate normalized paths, or undeclared files inside the pack archive.
2. Verify `skill.manifest.sig` against WALLPHP's pinned Ed25519 public keyring (reject unknown or revoked `signing_key_id`).
3. Recompute SHA-256 of every declared file and confirm exact match against `skill.manifest.json`.
4. Verify every requested capability in `capabilities` is allowlisted for `declarative-pack` and for the current `runtime_host` (e.g., `payment:webhook` is unconditionally denied on Desktop).
5. Record verified metadata in local SQLite `installed_skills`.

### 3.3 Six Core Built-in Plugins / Skills

| # | Plugin ID | Layer / Host | Responsibility |
|---|---|---|---|
| 1 | `builtin.safe-scanner` | Desktop (`internal/scanner`) | Bounded read-only project inventory, symlink/reparse-point refusal, path-confinement checks, exclusion reporting, and SHA-256 hashing without executing project code. |
| 2 | `builtin.php-runtime-inspector` | Desktop (`internal/runtimephp`) | Read-only inspection of allowlisted PHP binaries for version, Zend Module API, SAPI (CLI vs FPM/web reported separately, never assumed equal), architecture, NTS/ZTS, debug mode, compiler/libc, INI scan paths, and loaded modules. |
| 3 | `builtin.ai-policy-guard` | Desktop (`internal/aipolicy`) | Generates static AI opt-out directives (`robots.txt` with `__usage_ai-training`, `ai.txt`/`ai.json`, `tdmrep.json`, `.aiignore` templates), verifies Ed25519 build manifests (`manifest.sig`), and runs static Anti-Nulling checks for null-byte payloads, license-bypass patterns, and suspicious `eval`/`base64_decode`/`gzinflate` stubs. |
| 4 | `builtin.payment-mor-registry` | Owner API (`internal/billing`) | Server-side adapter registry hosting Paddle Billing, Polar.sh, and Stripe Billing/Managed Payments with HMAC webhook verification, replay protection, and idempotent MySQL persistence. Never shipped in Desktop. |
| 5 | `builtin.vendor-preflight` | Desktop (`internal/vendors`) | Read-only preflight contracts for official PHPcube and ionCube installations: binary discovery, version query, capability matrix (`Verified`, `Vendor-stated`, `Planned`, `Blocked`, `Unsupported`, `Unknown`), and runtime loader matching. Never emulates, patches, redistributes, or bypasses vendor tools. |
| 6 | `builtin.privacy-compliance` | Desktop & Owner API (`internal/privacy`) | Enforces local-first zero-egress defaults, explicit consent gates before any remote call, structured log redaction, and GDPR/CCPA data-minimization report checks. |

### 3.4 Declarative Skill-Based Capability Packs

| Pack ID | Domain | Declarative Rules and Templates Provided |
|---|---|---|
| `pack.laravel` | PHP / Laravel | Laravel directory markers (`artisan`, `composer.json`), safe protection exclusions (`public/index.php`, `bootstrap/`, `config/`, `database/migrations/`, `vendor/`, `storage/`), Artisan/Composer validation checklists, and deployment permission checks. |
| `pack.go` | Go Services / Tools | `go.mod` detection, modular layout templates, `gofmt` / `go vet` / `go test -race` / `govulncheck` quality-gate definitions. |
| `pack.rust` | Rust Components | `Cargo.toml` workspace markers, `cargo fmt` / `clippy` / `test` / `audit` gate definitions, ADR gate check before native ABI usage. |
| `pack.hosting-cpanel` | Hosting / cPanel / Hostinger | MultiPHP version detection rules, per-domain INI inspection guidance, shared-hosting Zend-extension blocker rules, document-root and writable-storage verification checklists. |
| `pack.security-compliance` | Security, Privacy & AI Policy | Static AI opt-out policy templates (`draft-kelley-aipref-training-preference-signal`, `draft-ietf-aipref-vocab-08`/`attach-05`, `draft-car-ai-txt-wellknown-00`, W3C `tdmrep.json`, IDE ignore files), anti-nulling rule sets, SBOM/secret-scan checklists, and honest threat-boundary disclosures. |

### 3.5 Tier 2 (Phase 3+ ADR-Backed): Pure-Go `wazero` WebAssembly Plugin Sandbox

When Phase 3+ workflows demonstrate a verified need for third-party or custom procedural analyzers/formatters, WALLPHP will host procedural plugins inside **`wazero`** (`github.com/tetratelabs/wazero`):

- **Pure Go, zero CGO:** Keeps single-toolchain cross-platform builds clean on Ubuntu 24.04 and Windows x64 without embedding C++ V8/Wasmtime runtimes.
- **Memory safety & isolation:** Linear sandboxed memory prevents host memory corruption or credential scraping.
- **Zero default capabilities:** Wasm modules receive **zero** filesystem access, **zero** network sockets, **zero** environment variables, and **zero** subprocess execution by default.
- **Capability-mediated host functions:** Every permitted operation (e.g., reading a single validated file under the selected project root for `fs:read`, or emitting a structured finding for `report:export`) crosses a typed Go host-function boundary that checks the signed `skill.manifest.json` capabilities, enforces byte/time quotas, and supports `context.Context` cancellation.
- **Activation gate:** Tier 2 remains disabled in Phases 1–2 and requires a dedicated Phase 3 security design review, fuzzing suite, CPU/memory exhaustion tests, and signed `.wasm` verification before enablement.

---

## 4. Capability Scope and Permission Matrix

All capabilities are **deny-by-default**. A plugin or Skill Pack cannot escalate privileges at runtime, and capabilities bound to `owner-api` cannot be granted on `desktop`.

| Component | Tier | Host | `fs:read` | `php:inspect` | `policy:ai` | `crypto:verify` | `payment:webhook` | `vendor:preflight` | `report:export` | Network / Write Boundary |
|---|---|---|---|---|---|---|---|---|---|---|
| `builtin.safe-scanner` | Built-in Go | Desktop | Allow (confined root) | Deny | Deny | Allow (SHA-256) | Deny | Deny | Allow (output dir) | No network; read-only source |
| `builtin.php-runtime-inspector` | Built-in Go | Desktop | Deny | Allow (arg-array) | Deny | Deny | Deny | Deny | Allow (output dir) | No network; never edits `php.ini` |
| `builtin.ai-policy-guard` | Built-in Go | Desktop | Allow (confined root) | Deny | Allow | Allow (Ed25519) | Deny | Deny | Allow (output dir) | Zero AI egress; writes only to explicit target/output |
| `builtin.payment-mor-registry` | Built-in Go | Owner API | Deny | Deny | Deny | Allow (HMAC) | Allow | Deny | Deny | HTTPS to allowlisted MoR endpoints only |
| `builtin.vendor-preflight` | Built-in Go | Desktop | Allow (confined root) | Allow (arg-array) | Deny | Allow (SHA-256) | Deny | Allow (read-only) | Allow (output dir) | No network; never bypasses vendor license |
| `builtin.privacy-compliance` | Built-in Go | Both | Allow (metadata only) | Deny | Allow | Deny | Deny | Deny | Allow (output dir) | Enforces zero silent upload & log redaction |
| `pack.laravel` | Declarative | Desktop | Allow (rules) | Allow (rules) | Deny | Deny | Deny | Deny | Allow (report data) | Pure data/templates; zero code execution |
| `pack.go` | Declarative | Desktop | Allow (rules) | Deny | Deny | Deny | Deny | Deny | Allow (report data) | Pure data/templates; zero code execution |
| `pack.rust` | Declarative | Desktop | Allow (rules) | Deny | Deny | Deny | Deny | Deny | Allow (report data) | Pure data/templates; zero code execution |
| `pack.hosting-cpanel` | Declarative | Desktop | Allow (rules) | Allow (rules) | Deny | Deny | Deny | Allow (rules) | Allow (report data) | Pure data/templates; never mutates remote host |
| `pack.security-compliance` | Declarative | Desktop | Allow (rules) | Deny | Allow (templates) | Allow (verify rules) | Deny | Deny | Allow (report data) | Pure data/templates; zero code execution |
| Future Tier-2 Wasm Plugin | `wazero` Wasm | Desktop (Phase 3+) | Opt-in host fn | Deny by default | Opt-in host fn | Host-verified only | **Always Deny** | Deny by default | Opt-in host fn | Zero default FS/net; strict memory & timeout caps |

---

## 5. Security, Revocation, and Testing Requirements

### 5.1 Trust Lifecycle and Revocation

- **Public keyring pinning:** WALLPHP desktop ships pinned Ed25519 public verification keys for official Skill Packs. Private signing keys stay offline or in server HSM/KMS custody.
- **Revocation checks:** Signed revocation metadata (list of revoked `skill_id@version` or compromised `signing_key_id`) is distributed with WALLPHP updates and optional online license check-ins. Revoked packs refuse to load.
- **No silent auto-execution:** Installing or enabling a third-party Skill Pack requires explicit user inspection of its declared capability scopes in the Desktop UI.

### 5.2 Mandatory Negative and Security Tests

1. **Manifest tampering:** Modifying 1 byte of any file inside a Skill Pack must fail SHA-256 pinning and abort activation.
2. **Signature failure:** Missing `skill.manifest.sig`, wrong `signing_key_id`, or corrupted Ed25519 signature must fail closed.
3. **Archive safety:** Skill Pack archives containing `../` traversal, absolute paths, symlinks, duplicate normalized paths, or excessive compression ratios must be rejected before extraction.
4. **Scope escalation:** A desktop Skill Pack requesting `payment:webhook` or an unknown scope string must be rejected by the Capability Broker.
5. **Workspace skill CI lint:** CI validates all `.agents/skills/*/SKILL.md` frontmatter (`name` matches folder name, non-empty `description`, valid YAML).
6. **Phase 3+ `wazero` sandbox tests:** Infinite loop cancellation via `context.WithTimeout`, linear memory cap enforcement, and attempted undeclared host-function or filesystem access must terminate cleanly without crashing the desktop host.

---

## 6. Related Documents

- [System Architecture](SYSTEM-ARCHITECTURE.md)
- [Engine Design](ENGINE-DESIGN.md)
- [AI Protection and Anti-Nulling Specification](../05-security/AI-PROTECTION-AND-ANTI-NULLING.md)
- [Privacy Policy](../05-security/PRIVACY-POLICY.md)
- [Database Design](../02-INFRASTRUCTURE/DATABASE.md)
- [ADR-0002: Payments, Plugins, Tooling, and AI-Policy Decisions](../11-decisions/ADR-0002-payments-plugins-ai-policy.md)
