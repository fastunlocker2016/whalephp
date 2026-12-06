# WALLPHP — Desktop UI/UX Specification

**Status:** Canonical UX specification (supersedes legacy `WHALE PHP PROTECT` draft).  
**Identity:** `WALLPHP — Secure Code Generation & Protection Platform` (`Generate. Protect. Validate. Deploy.`). Working title; repository slug remains `whalephp` until an approved rename.  
**Stack:** Wails v2 desktop shell (`Go 1.24` core) + `Svelte 5` + `TypeScript` + `Vite` presentation layer.  
**Companion document:** [Design System](DESIGN-SYSTEM.md) for exact visual tokens, WCAG 2.1 AA contrast ratios, typography, spacing, and component anatomy.

---

## 1. Product Feel & Aesthetic Direction

WALLPHP is a precision desktop engineering instrument for PHP, Go, and Rust developers and release engineers. It must feel calm, fast, legible, and trustworthy under high-stakes release workflows.

### Core UX Principles
1. **Local-first transparency:** Users always see what stays on disk versus what (if anything) leaves the machine. No silent uploads, no background AI transmission, and no hidden source mutation.
2. **One clear primary action per screen:** Page title, concise operational summary, primary action, and structured working surface.
3. **Presentational UI, Go-owned security:** Svelte components render typed Go view models and dispatch intent. Path validation, archive checks, Ed25519 signature verification, license entitlement checks, and process execution live strictly in Go services (`AGENTS.md`).
4. **Honest capability reporting:** Never present vendor claims as WALLPHP-tested support, and never treat a binary's presence on `$PATH` as compatibility proof. Use the six canonical status badges (`Verified`, `Vendor-stated`, `Planned`, `Blocked`, `Unsupported`, `Unknown`) consistently across every screen.
5. **Progressive disclosure:** Keep safe defaults visible and collapse advanced encoder/scanner options until requested.
6. **Accessible by construction:** Complete keyboard-only operation, visible `2px` focus rings, WCAG 2.1 AA text and non-text contrast, `prefers-reduced-motion` compliance, and explicit destructive confirmations.

### Explicit Anti-Cliché Rules
WALLPHP's UI must **never** include:
- Purple-on-dark hero gradients or glowing neon borders.
- Pulsing status badges, animated dot rings, or decorative radar/spinner effects.
- Gradient headline text or marketing hero banners inside the desktop workspace.
- Grid, dot-matrix, or mesh canvas backgrounds.
- Over-nested cards inside cards; prefer hairline-separated panels and structured tables.
- Vanity metrics, fake percentage progress bars, or ungrounded "100% secure / undetectable" claims.

---

## 2. Main Application Shell & Navigation Architecture

### Desktop Window Baseline
- **Minimum supported viewport:** `1024 × 680` (standard Windows 10/11 and Ubuntu 24.04 laptops at 100–150% DPI scaling).
- **Optimal viewport:** `1280 × 800` and above.
- **Responsive behavior:** Left navigation rail (`228px`) collapses to an icon-plus-tooltip rail (`56px`) below `1120px` width or via user toggle (`Ctrl+B` / `Cmd+B`). Detail inspection uses a single slide-over drawer (`420px`) rather than multi-nested card grids.

### Shell Wireframe

```text
┌───────────────────────────────────────────────────────────────────────────────────┐
│ WALLPHP   Workspace: default   [Local-Only]   PHP CLI: 8.4.x   Jobs: 0 running    │
├────────────────────┬──────────────────────────────────────────────────────────────┤
│ Core               │ Page Title                                 [Primary Action]  │
│  Overview          │ Concise operational subtitle & scope note                    │
│  Projects          ├──────────────────────────────────────────────────────────────┤
│  Inspection        │                                                              │
│  Code Studio       │                                                              │
│  Protection Studio │                   Primary Working Surface                    │
│                    │         (Generators, security audits, engine selector,       │
│ Governance         │          Laravel-safe planners, or deterministic reports)    │
│  AI Policy         │                                                              │
│  Skills & Plugins  │                                                              │
│                    │                                                              │
│ Platform           │                                                              │
│  Runtime & Engines │                                                              │
│  Billing & License │                                                              │
│ ────────────────── │                                                              │
│  Privacy & Settings│                                                              │
│                    │                                                              │
│ v0.1.0-dev · Local │ Status strip: last SQLite sync · offline/online badge        │
└────────────────────┴──────────────────────────────────────────────────────────────┘
```

### Primary Navigation (10 Views)

| # | Shortcut | Nav Label | Route | Group | Primary Action |
|---|---|---|---|---|---|
| 1 | `Alt+1` | **Overview** | `/overview` | Core | `Add Project` |
| 2 | `Alt+2` | **Projects** | `/projects` | Core | `Add Project` |
| 3 | `Alt+3` | **Inspection & Dry-Run** | `/inspect` | Core | `Run Inspection` |
| 4 | `Alt+4` | **Code Studio** | `/code-studio` | Core | `Plan / Generate Laravel 13` |
| 5 | `Alt+5` | **Protection Studio** | `/protection` | Core | `Plan / Protect Workspace` |
| 6 | `Alt+6` | **AI Policy & Anti-Nulling** | `/ai-policy` | Governance | `Generate Policy Pack` |
| 7 | `Alt+7` | **Skills & Plugins** | `/skills` | Governance | `Verify All Skills` |
| 8 | `Alt+8` | **Runtime & Engines** | `/runtime` | Platform | `Inspect PHP Runtime` |
| 9 | `Alt+9` | **Billing & Licensing** | `/billing` | Platform | `Manage Subscription` (external MoR portal) |
| 10 | `Alt+0` | **Privacy & Settings** | `/settings` | System | `Save Settings` |

Navigation labels stay short, stable, and text-visible by default (icons support labels; icons are never the sole cue when expanded, and collapsed icons expose `aria-label` + tooltip).

### 10-View Navigation & Keyboard Shortcut Architecture

```mermaid
flowchart LR
  SHELL["WALLPHP Desktop Shell (Ctrl+B Rail · / Search · Esc Close)"] --> CORE["Core Group"]
  SHELL --> GOV["Governance Group"]
  SHELL --> PLAT["Platform Group"]
  SHELL --> SYS["System Group"]

  CORE --> V1["Alt+1: Overview (/overview)"]
  CORE --> V2["Alt+2: Projects (/projects)"]
  CORE --> V3["Alt+3: Inspection & Dry-Run (/inspect)"]
  CORE --> V4["Alt+4: Code Studio (/code-studio)"]
  CORE --> V5["Alt+5: Protection Studio (/protection)"]

  GOV --> V6["Alt+6: AI Policy & Anti-Nulling (/ai-policy)"]
  GOV --> V7["Alt+7: Skills & Plugins (/skills)"]

  PLAT --> V8["Alt+8: Runtime & Engines (/runtime)"]
  PLAT --> V9["Alt+9: Billing & Licensing (/billing)"]

  SYS --> V10["Alt+0: Privacy & Settings (/settings)"]
```

---

## 3. Detailed Specifications for All 10 WALLPHP Desktop Views

### View 1: Overview (`/overview`)
**Goal:** Give the engineer an immediate, factual summary of workspace health without vanity dashboards.

- **Header:** Title `Overview`, subtitle showing active workspace directory and local-first status, primary button `Add Project`.
- **Workspace Readiness Strip (4 compact hairline segments, no heavy cards):**
  1. Registered Projects count (links to Projects).
  2. Latest Inspection / Dry-Run status & timestamp (links to Inspection & Dry-Run).
  3. PHP Runtime & Vendor Adapters readiness (explicit `Verified` / `Vendor-stated` / `Unknown` / `Blocked` counts; links to Runtime & Engines).
  4. Active License & Local Policy posture (links to Billing & Licensing or AI Policy).
- **Recent Projects Table:** Columns: Project Name, Stack (`Laravel`, `PHP`, `Go`, `Rust`, `Unknown`), Source Path (truncated middle with monospace tooltip), Last Scan SHA-256 prefix, Latest Result badge. Row click opens Project Detail.
- **Active & Recent Jobs List:** Shows running/queued/completed jobs with deterministic stage (`queued`, `preflight`, `running`, `succeeded`, `failed`, `cancelled`), elapsed time, and inline `Cancel` button when cancellable.
- **Actionable Warnings Feed:** Renders *only* concrete items requiring action (e.g., `Web SAPI not inspected — CLI facts do not prove FPM parity`, `Skill pack signature unverified`, `Offline entitlement grace expires in 5 days`). Hidden when zero warnings exist (replaced by a quiet single-line `No active warnings` notice).
- **Empty State (First Run):** Clear 3-step onboarding checklist: (1) Add a local project directory (read-only), (2) Inspect a PHP executable, (3) Run a non-destructive dry-run report. Zero documentation required to complete first run.

---

### View 2: Projects (`/projects` and `/projects/:id`)
**Goal:** Register, organize, and inspect local project references while guaranteeing source trees are never modified or deleted.

- **List View Controls:** Search input (filters by name/path), Stack filter (`All`, `PHP/Laravel`, `Go`, `Rust`), Sort dropdown (`Recently Scanned`, `Name A–Z`, `Last Modified`), primary button `Add Project`.
- **Projects Table:** Columns: Project Name, Detected Stack & PHP Constraint (from `composer.json` without executing Composer scripts), Source Path (monospace), Last Scan, Latest Build/Dry-Run Status, Overflow Menu (`Inspect Now`, `Open Detail`, `Rename Reference`, `Remove Reference`).
- **Project Detail Sub-View (`/projects/:id`):**
  - **Summary Bar:** Source root path, Read-Only Source Lock badge, detected framework/constraints, Composer lockfile presence, last scan UTC timestamp.
  - **File Classification Tab:** Aggregated counts (`Protected Candidates`, `Intentionally Readable`, `Excluded by Profile`, `Warnings/Skipped`) with filterable file table (never loads tens of thousands of rows eagerly; paginated/virtualized with path filter and SHA-256 prefix).
  - **Protection & Codegen Profiles Tab:** Configured target engine (`WALLPHP-ENV-V1`, `PHPcube`, `ionCube`, or `Dry-Run Only`), target PHP runtime, explicit output directory (must be outside source root), Laravel-safe exclusion preview (keeps `public/index.php`, `config/`, `database/migrations/`, `vendor/`, `composer.json` readable by default unless explicitly reviewed).
  - **History & Reports Tab:** Chronological list of past inspections, dry-runs, and builds with status badge, report SHA-256 digest, and `Open Report` / `Export JSON` actions.
- **Destructive Action Guardrail:** `Remove Reference` opens a confirmation dialog explicitly stating: *"Removes `<project-name>` from WALLPHP's local SQLite registry. Your source files at `<path>` will NOT be deleted or modified."*

---

### View 3: Inspection & Dry-Run (`/inspect`)
**Goal:** Run bounded, read-only scans and produce deterministic dry-run action plans and SHA-256 verified reports without modifying source files.

- **Guided 3-Step Horizontal Stepper (inline, non-modal):**
  1. **Select Target & Scan Profile:** Choose registered project (or single file / manifest / ZIP input) and select a bounded scan profile showing explicit resource caps:
     - Max file count (default `25,000`)
     - Max per-file bytes (default `10 MiB`)
     - Max aggregate bytes (default `512 MiB`)
     - Max directory depth (default `32`)
     - Wall-clock timeout (default `120s`)
     - Symlink policy (`Do not follow symlinks or Windows reparse points` — locked on by default)
  2. **Preflight & Execution:** Displays explicit output directory path (verified outside source root), read-only source guarantee, and live job progress bar mapped to Go job states (`queued -> preflight -> running -> succeeded | failed | cancelled`) with elapsed timer (`tabular-nums`) and immediate `Cancel Job` action.
  3. **Deterministic Report Viewer:**
     - **Integrity Header:** Report ID, UTC timestamp, source tree digest, report SHA-256 digest (marked valid only after full write + digest check), and `Export JSON` / `Export Markdown` buttons.
     - **Findings Breakdown:** Categorized tables for: (a) Unsafe paths / symlink escapes / permission errors / limit-reached notices, (b) Proposed Protection Action Plan (for Laravel/PHP projects, distinguishing proprietary business logic from intentionally readable framework files), (c) Runtime prerequisites summary.
     - **Redacted Diagnostics Drawer:** Expandable, monospace log output stripped of environment secrets, tokens, or raw source code contents.

---

### View 4: Code Studio (`/code-studio`)
**Goal:** Plan and generate official Laravel 13 (`^13.0`, PHP `^8.3` / 8.3–8.5) projects, execute read-only Laravel Security Guard audits (`LSG-001`–`LSG-012`), and run end-to-end live protected Laravel verification without ever auto-labeling output "100% production-ready".

- **Mandatory Honesty Callout & Progressive Quality Ladder:**
  - Persistent banner stating that generated code is a template output (not proof of correctness or 100% production readiness) and contrasting portable `WALLPHP-ENV-V1` envelopes against native customer-licensed Zend bytecode encoders.
  - Inline 6-stage verification strip tracking the active Go-computed label (`Planned` -> `Scaffolded` -> `Buildable` -> `Tested` -> `Security-reviewed` -> `Deployment-validated`, with `Release candidate` requiring explicit human sign-off).
- **Tab 1 — Laravel 13 Generator & Dry-Run Plan:**
  - Validated specification inputs: App Name, Vendor Name, Package Slug, Domain Entity, PHP (`^8.3`) and Laravel (`^13.0`) constraints, Scaffold Mode (`blueprint` zero-network offline default vs `official_composer` allowlisted `composer create-project`), Layer Profile (`minimal`, `standard`, `enterprise` 14-layer), optional feature toggles (API, Auth Policies, Queues/Events, Static AI Directives, Nginx security headers), explicit fresh output directory, and optional project registration.
  - Displays the **13-extension Laravel 13 PHP preflight** matrix (`ctype` through `xml`, plus `pdo_sqlite`/`sodium` extras) and a filterable dry-run file plan showing each file's layer, purpose, and proposed protection disposition (`Protected`, `Intentionally Readable`, `Excluded`).
- **Tab 2 — Laravel Security Guard (`LSG-001`–`LSG-012`):**
  - Read-only, symlink-safe project directory audit evaluating all 12 `LSG-001`–`LSG-012` Laravel rules and `AN-001`–`AN-006` anti-nulling indicators.
  - Severity filter (`All`, `Error`, `Warning`, `Info`), rule-by-rule findings table with file path, line number, redacted snippet, remediation step, and explicit disclaimer that static checks cannot prove zero vulnerabilities.
- **Tab 3 — Live Protected Laravel Lab:**
  - One-click isolated sandbox run generating a Laravel 13 app, auditing it with Security Guard, protecting proprietary `app/**` code with `DefaultLaravelPolicy()` + `WALLPHP-ENV-V1`, verifying zero proprietary plaintext in sealed stubs, running live PHP CLI tests (`artisan test` / smoke harness) and loopback HTTP 200 checks, and reporting 4/4 fail-closed anti-tamper verdicts.

---

### View 5: Protection Studio (`/protection`)
**Goal:** Plan Laravel-safe protection dispositions, execute protection into fresh isolated output workspaces (preserving source read-only), and inspect live PHP CLI/HTTP and anti-tamper evidence.

- **Mandatory Honesty Banner:** Explains that `WALLPHP-ENV-V1` provides portable AES-256-GCM confidentiality at rest and Ed25519 tamper verification in userland PHP, whereas native in-RAM Zend bytecode compilation requires a customer-licensed PHPcube or ionCube Encoder 15 installation and ABI-matching loader.
- **Accessible Engine Selector (Keyboard Arrow-Key Radio Group + Canonical Badges):**
  - **WALLPHP Sealed Envelope (`WALLPHP-ENV-V1` · AES-256-GCM + Ed25519):** Badged `Verified` for tested live PHP CLI/HTTP targets; zero plaintext at rest with path/product AAD binding.
  - **PHPcube V2 (Licensed CLI):** Badged `Vendor-stated` until exact customer-licensed target validation passes; delegates via argument arrays to allowlisted PHPcube CLI and requires ABI-matched `phpcube.so`.
  - **ionCube Encoder 15 (Licensed CLI):** Badged `Vendor-stated` until exact customer-licensed target validation passes; invokes allowlisted Encoder 15 CLI with `--into` isolated output and requires Loader v15.x.
- **Input & Laravel-Safe Disposition Planner:**
  - Supports all 5 input modes (`single_file`, `file_list`, `manifest`, `directory`, `zip`), source path, fresh isolated output directory, optional reopen-verified ZIP bundle path, product ID, opt-in `Protect Routes` toggle (off by default under `DefaultLaravelPolicy()`), and optional static AI opt-out pack attachment.
  - Filterable disposition table (`Protected`, `Intentionally Readable`, `Excluded`, `Generated`, `Runtime Dependency`) with path search, rationale column, and source tree SHA-256 digest.
- **Live PHP CLI/HTTP & Anti-Tamper Evidence Inspector:**
  - Displays executed PHP CLI version/fingerprint, CLI smoke status, loopback HTTP 200 status, zero-plaintext stub check, 4-vector fail-closed tamper verdicts (`tamper_ciphertext_flip`, `wrong_decryption_key`, `missing_runtime_key`, `cross_file_aad_swap`), output `manifest.json` + `manifest.sig` digests, and verified ZIP SHA-256.

---

### View 6: AI Policy & Anti-Nulling (`/ai-policy`)
**Goal:** Configure standardized static AI opt-out directives and run fail-closed anti-nulling / tamper-integrity checks on manifests and build artifacts.

- **Mandatory Honesty Callout (persistent inline info banner, non-dismissible on first visit):**
  > *Static AI directives (`robots.txt`, `ai.txt`, `tdmrep.json`, HTTP headers, IDE ignore files) govern compliant AI crawlers, platforms, and coding agents. Technical integrity and vendor encoding raise attack cost and detect tampering, but cannot physically prevent a non-compliant actor or privileged host administrator from inspecting code executing on hardware they control.*
- **Tab 1 — Static AI Opt-Out Directives:**
  - Toggleable policy profile bound to project or global defaults:
    - **`robots.txt`:** Generates Oct 30 2026 unified IETF AIPREF token (`User-agent: __usage_ai-training`) plus explicit `Disallow` blocks for major crawlers (`GPTBot`, `OAI-SearchBot`, `ChatGPT-User`, `ClaudeBot`, `Claude-Web`, `anthropic-ai`, `Google-Extended`, `CCBot`, `Bytespider`, `PerplexityBot`, `Applebot-Extended`, `Meta-ExternalAgent`, `Amazonbot`, `Diffbot`, `cohere-ai`).
    - **Well-Known Declarations:** `/.well-known/ai.txt` and `/.well-known/ai.json` (`draft-car-ai-txt-wellknown-00`: `Spec-Version: 1.0`, `Training: deny`, `Scraping: deny`, `Indexing: deny`, `Caching: deny`) and `/.well-known/tdmrep.json` (W3C TDM Reservation Protocol, EU Directive 2019/790 Art. 4(3)).
    - **HTTP Header Snippets (Nginx, Apache, PHP/Laravel middleware, Go API):** `Content-Usage: train-ai=n, ai-use=n` (`draft-ietf-aipref-vocab-08` / `draft-ietf-aipref-attach-05`) and `X-Robots-Tag: noai, noimageai, noindex`.
    - **IDE & Coding-Agent Ignore Pack:** Generates `.aiignore`, `.cursorignore`, `.claudeignore`, `.copilotignore`, `.geminiignore`, `.codeiumignore` targeting protected outputs, manifests, license payloads, and proprietary directories.
  - **Live Diff & Preview Pane:** Side-by-side monospace preview before writing to an explicit output folder (never overwrites existing project files without diff review and explicit confirmation).
- **Tab 2 — Anti-Nulling & Tamper Verification:**
  - **Manifest Signature Verifier:** Select an output directory or `manifest.json` + `manifest.sig`; displays Ed25519 signature validity, signing Key ID (`kid`), per-file SHA-256 verification status, and explicit **Fail-Closed** verdict (`PASS` or `TAMPERED / UNSIGNED — BLOCKED`).
  - **Static Anti-Nulling Audit Results:** Lists heuristic detections without executing PHP: embedded null-byte (`\x00`) injection stubs, suspicious `eval(base64_decode(...))` / `gzinflate` wrapper anomalies, stripped/commented license-guard markers, and unexpected extra files missing from the signed manifest.
  - **Zero-AI-Egress Guard Status:** Read-only indicator confirming desktop core outbound AI transmission is `Disabled (Local-First Default)`.

---

### View 7: Skills & Plugins (`/skills`)
**Goal:** Inspect, verify, and manage Workspace Agent Skills (`.agents/skills/`) and WALLPHP Runtime Skill Packs with explicit deny-by-default capability visibility.

- **Sub-Tabs:**
  1. **Runtime Skill Packs (Tier 1 — Signed Declarative):**
     - Table of built-in and installed skill packs (`Safe Scanner`, `PHP Runtime Inspector`, `AI-Policy & Anti-Nulling Guard`, `Payment MoR Adapter Registry`, `PHPcube/ionCube Preflight Contracts`, `Privacy Compliance Pack`, plus stack packs for Laravel, Go, Rust, Hosting/cPanel).
     - Columns: Skill Name & Version, Trust Status (`Built-in`, `Ed25519 Verified`, `Unverified — Blocked`), Content SHA-256 prefix, Capability Scopes (explicit chips: `fs:read`, `php:inspect`, `policy:ai`, `crypto:verify`, `payment:webhook`, `vendor:preflight`, `report:export`), Enabled Toggle.
     - Clicking a row opens the Inspector Drawer showing full `skill.manifest.json`, public key fingerprint, exact capability justifications, and fail-closed rule: unsigned or digest-mismatched packs cannot be enabled.
  2. **Workspace Agent Skills (`.agents/skills/`):**
     - Read-only discovery view of `agentskills.io`-compliant `SKILL.md` directories in the repository/workspace, validating frontmatter (`name` matches directory name, non-empty `description`, line count health).
  3. **Wasm Plugin Sandbox (Tier 2 — `Planned`):**
     - Clearly badged `Planned` (Phase 3+ ADR-backed `wazero` pure-Go WebAssembly sandbox). Displays future zero-CGO memory-safe execution model and capability-mediated host function boundary; no fake install buttons while unimplemented.

---

### View 8: Runtime & Engines (`/runtime`)
**Goal:** Inspect exact PHP ABI/SAPI fingerprints and licensed vendor encoder readiness without conflating CLI with Web/FPM or assuming compatibility.

- **Section A — PHP Runtime Fingerprints:**
  - **Strict SAPI Separation:** Side-by-side comparison columns for **PHP CLI** (inspectable locally via allowlisted PHP binary) and **Web SAPI (PHP-FPM / Apache)** (marked `Unknown / not inspected` unless verified against an explicit target environment — never copied from CLI!).
  - **Captured ABI Axes (Monospace Table):** Executable path, PHP version & minor, `ZEND_MODULE_API_NO`, Architecture (`x86_64` / `aarch64`), Thread Safety (`NTS` / `ZTS`), Build Mode (`Release` / `Debug`), OS & libc (`glibc` / `musl`) or Windows VC Toolset, Loaded `php.ini`, Additional INI scan dirs, `extension_dir`, Loaded Zend/PHP extensions.
  - **Action:** `Inspect PHP Binary` lets user pick an explicit executable path (Go executes allowlisted non-mutating probe with argument array, timeout, and bounded stdout).
- **Section B — Licensed Vendor Engines (PHPcube & ionCube):**
  - Separate rows/panels for official **PHPcube** and **ionCube Encoder 15** adapters (never merged into one vague "encoder" state).
  - Shows: Installation Status (`Not Detected`, `Detected — Unverified`, `Ready`), Detected Version, Vendor License Prerequisite State (boolean/status only — never displays license keys or secrets), Capability Matrix with strict status badges:
    - Example PHPcube row: `Linux x86_64 PHP 8.3–8.5 phpcube.so` -> `Vendor-stated` until local exact-target test passes -> `Verified`; `Windows native loader` -> `Unknown` / `Unsupported` (never guessed).
    - Example ionCube row: `Encoder 15 PHP syntax <= 8.4 / runtime <= 8.5` -> `Vendor-stated` until verified.
  - Prominent note: *"Executable detected does not prove target runtime compatibility. Ubuntu verification does not prove Windows support."*
- **Section C — Hosting Preflight Profiles (cPanel / WHM & Hostinger):**
  - Checklist showing PHP version per domain, SAPI, loader availability, and Zend extension permission. If shared hosting disallows custom native extensions and the required loader is absent, status is explicitly **`Blocked`** with remediation steps (never silently bundles a mismatched `.dll`/`.so`).

---

### View 9: Billing & Licensing (`/billing`)
**Goal:** Provide clear, auditable visibility into WALLPHP licensing and Merchant-of-Record billing while maintaining PCI-DSS SAQ-A separation and zero payment card handling inside the desktop client.

- **License Separation Banner:** Clearly distinguishes three separate licenses so users are never confused:
  1. **WALLPHP License** (authorizes WALLPHP desktop features; Ed25519 signed by Owner API).
  2. **Vendor Encoder License** (separate PHPcube or ionCube commercial license managed in Runtime & Engines).
  3. **Customer Application Licenses** (optional entitlements you issue to your end-customers via Owner Console).
- **Current WALLPHP Entitlement Card:**
  - Status badge (`Active`, `Offline Grace`, `Expired`, `Unlicensed / Free Tier`, `Revoked`).
  - Plan tier, Seat / Device Activation count (e.g., `1 / 3 devices`), Issued & Expiry timestamps (UTC), Offline Grace remaining, Ed25519 Verification Status (`Signature Valid · Key ID: ed25519-2026-01`), and salted Device Fingerprint prefix.
  - Actions: `Activate License Key`, `Refresh Entitlement`, `Import Offline License File (.walllic)`, `Deactivate This Device` (requires destructive confirmation dialog).
- **Merchant of Record (MoR) Billing Handoff:**
  - Displays configured MoR provider (`Paddle Billing` primary B2B/Desktop MoR, `Polar.sh` developer/GitHub-native MoR, or `Stripe` enterprise option; Lemon Squeezy excluded due to Nov 2026 / Mar 2027 wind-down).
  - Primary CTA `Manage Subscription & Invoices` opens the MoR's hosted checkout or customer portal in the user's system browser.
  - Explicit PCI notice: *"Payment cards, VAT/GST/Sales Tax, and invoices are handled exclusively by the Merchant of Record's hosted portal. WALLPHP never collects or stores payment card data."*

---

### View 10: Privacy & Settings (`/settings`)
**Goal:** Give the user full control over local-first privacy boundaries, paths, appearance, diagnostics, and signed updates.

- **Section 1 — Local-First Privacy Controls:**
  - Read-only guarantee summary matching `PRIVACY.md` and `docs/03-security/PRIVACY-POLICY.md`: zero automatic source upload, zero silent AI model submission, zero secret telemetry, zero sale/sharing of personal data.
  - Toggle: **Strict Air-Gapped / Offline Mode** (blocks all outbound HTTP calls including update checks and Owner API license refreshes; uses offline signed `.walllic` entitlements only).
  - Consent boundary notice for any future opt-in remote service (must explicitly disclose payload before transmission).
- **Section 2 — Workspace & Isolated Output Directories:**
  - Default isolated build/report output directory (enforced outside project source directories).
  - Temporary workspace retention policy (clean on success / retain redacted metadata on failure).
- **Section 3 — Appearance & Accessibility:**
  - Theme selector: `Dark Neutral` (default), `Crisp Daylight`, `Match OS`.
  - Motion preference: `Follow OS prefers-reduced-motion` (default) or `Always Reduce Motion`.
  - UI density: `Standard` (`44px` table rows) or `Compact` (`36px` table rows).
- **Section 4 — Tool Allowlist & Owner API:**
  - Explicit configured paths for PHP executables and licensed vendor CLIs (no arbitrary shell commands).
  - Optional Owner API Base URL (HTTPS required; certificate errors fail closed).
- **Section 5 — Diagnostics, Local Storage & Signed Updates:**
  - Local SQLite database path, schema version, and `Export Redacted Diagnostics Bundle` (opens a preview showing redacted fields before saving).
  - `About WALLPHP`: version, commit SHA, OS/architecture, Go/Wails runtime versions, and signed update verification state (verifies Ed25519 manifest before offering an update).

---

## 4. Mandatory States, Feedback & Error Handling

Every view and async operation must implement all six operational states cleanly:

| State | Visual & Behavioral Contract |
|---|---|
| **Empty** | Calm neutral panel explaining why no records exist and providing the single next action (e.g., `Add Project`). Never shows broken tables or empty zero-charts. |
| **Loading** | Instant static layout skeleton or determinate stage bar (`preflight -> running`) with elapsed timer (`tabular-nums`). Never fakes linear percentages; respects `prefers-reduced-motion` (no shimmer wave when reduced motion is enabled). |
| **Success** | Inline persistent state change on the page plus optional brief auto-dismiss toast (`4s`, `role="status"`). Never hides critical output digests inside ephemeral toasts. |
| **Warning / Partial** | Semantic amber banner/badge detailing exact skipped files, uninspected web SAPI, or `Vendor-stated` limits without silently claiming full success. |
| **Blocked / Error** | Semantic red banner/badge (`role="alert"`) stating: (1) which stage failed, (2) known root cause (redacted of secrets/raw stack dumps), and (3) concrete remediation step. Preserves all user form inputs after validation failure. |
| **Offline** | Persistent subtle `Offline` indicator in top bar. All local views (Projects, Inspection & Dry-Run, Code Studio blueprint/audit, Protection Studio local sealing, AI Policy, Skills verification, Local PHP CLI inspection) remain fully usable. Network-dependent actions (official Composer download, License refresh, MoR portal, update check) disable gracefully with clear explanation. |

### Destructive Action Confirmation Rules
A confirmation modal is mandatory ONLY for destructive or irreversible actions (never for routine info):
- Removing a project reference (explicitly clarifies source files on disk are untouched).
- Purging generated output artifacts or cached job reports.
- Deactivating a license on the current device.
- Disabling or uninstalling a verified runtime skill pack.
- Overwriting existing policy files (`robots.txt`, `ai.txt`, `.aiignore`) inside an output directory.

Every confirmation modal must name the exact target resource, default focus to `Cancel`, trap keyboard focus cleanly, and close on `Esc`.

---

## 5. Accessibility & Keyboard-First Requirements

1. **Keyboard-only completion:** Every primary workflow—adding a project, inspecting PHP CLI, running a dry-run, planning/generating a Laravel 13 workspace, running Laravel Security Guard, executing protection, verifying an Ed25519 manifest, toggling a skill, checking license status, and exporting diagnostics—must be completable with zero pointer input.
2. **Skip link & landmarks:** Provide a visually hidden `Skip to main content` link as the first tab stop, plus semantic `<nav>`, `<header>`, `<main>`, and `<aside>` landmarks with unique `aria-label`s.
3. **Focus visibility:** Every interactive control uses a `2px solid` focus ring offset by `2px` (`:focus-visible`) with `>= 3.0:1` contrast against adjacent surfaces. Focus must never be suppressed with `outline: none` without a replacement ring.
4. **WCAG 2.1 AA Contrast:** Minimum `4.5:1` for normal text (`< 18pt`), `3.0:1` for large text (`>= 18pt` or `14pt` bold) and UI component borders/icons (SC 1.4.11). Exact verified pairs are defined in [Design System](DESIGN-SYSTEM.md).
5. **Reduced Motion:** `@media (prefers-reduced-motion: reduce)` disables drawer slides, hover transitions, and progress animations. Zero pulsing badges in any mode.
6. **Non-color encoding:** Every status badge combines distinct text label + semantic icon/glyph + color tint so colorblind users distinguish `Verified`, `Vendor-stated`, `Planned`, `Blocked`, `Unsupported`, and `Unknown` unambiguously.
7. **Screen reader live regions:** Job stage changes announce politely via `aria-live="polite"`; blocking errors and tamper verification failures announce via `role="alert"`.

### Global Keyboard Shortcuts (Non-Conflicting)

| Shortcut | Action |
|---|---|
| `Alt+1` .. `Alt+9`, `Alt+0` | Switch directly between the 10 primary navigation views (`Alt+1` Overview through `Alt+4` Code Studio, `Alt+5` Protection Studio, ..., `Alt+0` Privacy & Settings) |
| `Ctrl+B` / `Cmd+B` | Toggle compact/expanded left navigation rail |
| `/` (outside inputs) | Focus current view's search/filter input |
| `Esc` | Close active inspector drawer, dropdown, or confirmation modal |
| `Ctrl+Enter` / `Cmd+Enter` | Submit active inspection or policy generation form |

---

## 6. Honest Capability Badge System

All views rendering runtime, vendor, platform, or roadmap capabilities must use the exact vocabulary from `docs/04-platforms/COMPATIBILITY-MATRIX.md`:

| Badge | Meaning in UI | User Implication |
|---|---|---|
| `Verified` | Automated WALLPHP test passed on the exact OS/arch/PHP ABI combination with retained evidence. | Proven supported for the recorded fingerprint. |
| `Vendor-stated` | Documented by PHPcube/ionCube public specs, not yet independently tested by WALLPHP on this target. | Treat as provisional until exact-target test passes. |
| `Planned` | Scoped in roadmap; not yet implemented or tested. | Informational only; action controls disabled. |
| `Blocked` | Missing loader, PHP ABI mismatch, invalid signature, or host restriction (e.g., shared hosting). | Cannot proceed safely; displays actionable fix. |
| `Unsupported` | Explicitly excluded by vendor or platform ABI (e.g., Linux `.so` on Windows PHP). | Never offer override or mismatched binary packaging. |
| `Unknown` | Insufficient evidence (e.g., remote Web/FPM SAPI uninspected from desktop). | Never assume parity with CLI; prompt for target check. |

---

## 7. UX Acceptance & Security Checklist

Before any UI phase passes review (see `.agents/rules/testing.md`):
- [ ] First-time user completes Add Project -> PHP CLI Inspect -> Dry-Run Report without consulting external documentation or visiting Settings.
- [ ] Full keyboard-only walkthrough passes across all 10 views with visible focus indicators and zero focus traps.
- [ ] Automated contrast audit verifies WCAG 2.1 AA across both Dark Neutral and Crisp Daylight themes.
- [ ] `prefers-reduced-motion` verified: zero animations/transitions when enabled.
- [ ] All 6 operational states (Empty, Loading, Success, Warning, Blocked/Error, Offline) are tested via component tests.
- [ ] Destructive confirmations explicitly name targets and never delete user source directories.
- [ ] Zero forbidden visual clichés present (no purple-on-dark, no neon glows, no pulsing badges, no gradient headlines, no grid/mesh backgrounds, no over-nested cards).
- [ ] Svelte/TypeScript code contains zero cryptographic signing, raw license key validation, or shell execution logic (Go core owns all security decisions).
- [ ] Visual review completed at `1024×680`, `1280×800`, and `1920×1080` on both Ubuntu 24.04 (`webkit2gtk-4.1`) and Windows (`WebView2`) independently.