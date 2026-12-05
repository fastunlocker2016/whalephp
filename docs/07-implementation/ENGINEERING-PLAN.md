# WALLPHP — Master Engineering Plan

**Status:** Canonical step-by-step engineering specification (aligned with `AGENTS.md`, `ADR-0001`, `ADR-0002`, **`ADR-0003`**, and `docs/08-roadmap/ROADMAP.md`).  
**Date baseline:** December 2026.  
**Honesty invariant:** Every phase status reflects merged code and reproducible, platform-independent CI/test evidence. A green Ubuntu build never proves Windows compatibility, and technical protection raises attack cost without guaranteeing secrecy against a privileged host administrator.

---

## 1. Architectural Baseline & Technology Decisions

| Layer | Technology & Version | Rationale & Boundary |
|---|---|---|
| **Desktop Core** | `Go 1.24+` (modular monolith) | Primary language for project registry, safe scanner, archive guard, AI-policy/anti-nulling engine, skill/plugin host, runtime/compiler bootstrapper, native engine orchestration, and job state machine. |
| **Desktop Shell** | `Wails v2` (`v2.17.x`) | Cross-platform desktop host built with `-tags desktop,production,webkit2_41` on Ubuntu 24.04 (`libgtk-3-dev` + `libwebkit2gtk-4.1-dev`) and `-tags desktop,production -H windowsgui` + NSIS Auto-Installer on Windows WebView2. |
| **Desktop UI** | `Svelte 5` + `TypeScript` + `Vite 8` | Strictly presentational (`docs/01-DESIGN/UI-UX.md`, `DESIGN-SYSTEM.md`, 10 views). Zero cryptographic signing, shell invocation, or security decisions in frontend code. |
| **First-Party Native PHP Engine (`ADR-0003`)** | **Rust (`native/wallphp-crypto-rs`) + OpenSSL 3 `libcrypto` + Narrow C Zend Extension (`native/wallphp-zend-ext`)** | **100% proprietary WALLPHP encryption & runtime loader (`WPHP01` + `wallphp_loader.so` / `php_wallphp.dll`) — zero PHPcube or ionCube licenses required.** Hooks `zend_compile_file`, verifies Ed25519 + expiry + domain + path binding before AES-256-GCM decryption, compiles directly into Zend opcodes in RAM (**zero userland `eval()`**), enforces anti-debugger/introspection guards, and wipes RAM via `OPENSSL_cleanse`. |
| **Shared-Host Fallback** | **WALLPHP Portable Envelope (`WALLPHP-ENV-V1`)** | 100% first-party zero-extension fallback for restricted shared hosts (cPanel/Hostinger) prohibiting custom `.so`/`.dll` PHP modules. |
| **Local Storage** | `modernc.org/sqlite` (pure Go) | Zero-CGO SQLite driver simplifying cross-platform Ubuntu/Windows builds. Stores local metadata, jobs, scan profiles, reports, installed skills, AI policy profiles, and preferences. Never stores source code, private keys, or payment card data. |
| **Owner API & Storage** | `Go 1.24+` HTTPS service (`cmd/wallphp-api`) + `MySQL 8.x` | Single authority for customer accounts, orders, subscriptions, idempotent webhook processing, Ed25519 license issuance, activations, key rotation, and server audit logs. |
| **Merchant of Record (MoR) Billing** | Provider-agnostic `PaymentProvider` interface: **Paddle Billing** (primary), **Polar.sh** (secondary), **Stripe** (enterprise) | Hosted checkout and customer portals only (PCI-DSS SAQ-A). **Lemon Squeezy is explicitly excluded** (Nov 2026 / Mar 2027 sunset). |
| **Cryptography** | Vetted OpenSSL 3 `libcrypto` (Rust core) + Go stdlib (`crypto/ed25519`, `crypto/sha256`, `crypto/hmac`, `crypto/aes`, `crypto/cipher`) | Zero custom ciphers; zero third-party `crates.io` supply-chain dependencies. Ed25519 private keys stay server-side/HSM/offline; desktop/loaders verify using pinned public keys. |
| **AI Policy & Anti-Nulling** | Static IETF/W3C directives + fail-closed integrity engine | Generates `robots.txt` (`__usage_ai-training`), `/.well-known/ai.txt`, `ai.json`, `tdmrep.json`, HTTP headers (`Content-Usage`, `X-Robots-Tag`), and `.aiignore` pack. Static anti-nulling scanner (`AN-001`–`AN-006`) + Ed25519 manifest verification detects tampered/nulled builds. |
| **Skills & Plugins** | Dual-layer: `.agents/skills/` (`agentskills.io`) + Tier-1 Go/Signed Skill Packs + Tier-2 `wazero` Wasm (planned) | Go native `.so` plugins are rejected. Tier-1 uses compiled typed interfaces + Ed25519-signed declarative Skill Packs with deny-by-default scopes. |

---

## 2. Repository & Package Contracts

Dependency direction flows strictly inward: `frontend/` -> Wails bindings -> `internal/app` -> domain interfaces -> infrastructure adapters & first-party native engine (`native/wallphp-crypto-rs`, `native/wallphp-zend-ext`).

```text
cmd/
  wallphp/                  # Wails v2 desktop entrypoint (-tags desktop,production)
  wallphp-cli/              # Headless CLI & 33-method loopback preview RPC server
  wallphp-api/              # Go Owner API entrypoint (MySQL 8.x + MoR + Ed25519)
frontend/                   # Svelte 5 + TypeScript + Vite 8 (10 views, tokens.css)
native/
  wallphp-crypto-rs/        # First-party Rust WPHP01 crypto core (staticlib) + wallphp-encoder CLI
  wallphp-zend-ext/         # Narrow C PHP Zend extension (wallphp_loader.so / config.w32)
packaging/
  windows/                  # NSIS 3 per-user Windows Auto-Installer (WALLPHP-Setup-Windows-amd64.exe)
internal/
  app/                      # Use-case orchestration & 33 Wails/RPC service bindings
  bootstrap/                # SHA-256 verified runtime & compiler bootstrapper (PHP/Composer/Go/Rust/Node)
  config/                   # Typed config validation & safe defaults
  project/                  # Project registry & stack detection (read-only)
  scanner/                  # Bounded filesystem inventory & SHA-256 hashing
  archive/                  # Hardened ZIP engine (traversal/bomb/symlink defenses + fuzzing)
  runtimephp/               # PHP CLI/Web SAPI & ZEND_MODULE_API_NO fingerprinter
  nativeengine/             # First-party Rust encoder & wallphp_loader orchestrator + live server demo
  aipolicy/                 # Static AI opt-out pack, Ed25519 manifests & anti-nulling (AN-001..AN-006)
  skills/                   # Ed25519-signed Skill Pack registry & scope enforcer
  plugins/                  # Adapter contracts (Tier-1) & planned wazero sandbox (Tier-2)
  jobs/                     # Persistent cancellable job state machine
  report/                   # Deterministic JSON/Markdown report writer + digest check
  codegen/                  # Laravel 13 generator, Laravel Security Guard (LSG-001..LSG-012) & live tests
  protection/               # Isolated workspace builder (wallphp-native + sealed-envelope fallback)
  licensing/                # Offline/online Ed25519 entitlement verifier & device hash
  billing/                  # PaymentProvider interface + Paddle/Polar/Stripe adapters
  storage/
    sqlite/                 # pure-Go modernc.org/sqlite migrations & repos
    mysql/                  # Owner API MySQL 8.x migrations & repos
policies/ai-directives/     # Canonical static AI policy templates
.agents/
  rules/                    # architecture.md, security.md, testing.md
  skills/                   # Workspace Agent Skills (agentskills.io compliant)
  environment.json          # Idempotent non-interactive cloud repo setup (Go + Rust + php-dev + Node)
```

### Core Go Interface Contracts

| Package | Interface / Type | Strict Behavioral Invariant |
|---|---|---|
| `internal/project` | `ProjectRepository` | Persists metadata references only; **never** modifies or deletes the user's source directory. |
| `internal/scanner` | `Scanner.Scan(ctx, Root, Limits)` | Resolves root once; enforces path containment; does **not** follow symlinks or Windows reparse points; enforces max files, per-file bytes, total bytes, depth, and timeout; never executes PHP or Composer scripts. |
| `internal/archive` | `SafeArchiveReader.Extract(ctx, Src, Dest, Limits)` | Rejects `../`, absolute/drive/UNC paths, symlinks/special files, duplicate/case-fold collisions, encrypted archives (unless approved flow), nesting depth, and excessive compression ratios. Extracts only to a fresh isolated directory. |
| `internal/runtimephp` | `PHPInspector.InspectBinary(ctx, BinaryPath)` | Executes allowlisted binary via `exec.CommandContext` argument array with bounded stdout/stderr and timeout. Records CLI separately from Web/FPM; records missing Web SAPI as `Unknown / not inspected`. |
| `internal/aipolicy` | `PolicyGenerator.Render(Profile)` | Deterministically produces `robots.txt`, `ai.txt`, `ai.json`, `tdmrep.json`, HTTP header snippets, and `.aiignore` pack. Validates JSON outputs before write; previews diff before overwriting any file. |
| `internal/antinulling` | `Verifier.VerifyManifest(Dir, PubKey)` | Fail-closed Ed25519 signature check on `manifest.sig` + per-file SHA-256 verification + static scan for null-byte injection, suspicious `eval`/`base64_decode`/`gzinflate` stubs, and unauthorized extra files. |
| `internal/skills` | `SkillRegistry.LoadAndVerify(Dir, PubKey)` | Validates `skill.manifest.json`, SHA-256 content pins, Ed25519 signature, and explicit deny-by-default capability scopes (`fs:read`, `php:inspect`, `policy:ai`, `crypto:verify`, `payment:webhook`, `vendor:preflight`, `report:export`). Unsigned packs fail closed. |
| `internal/jobs` | `JobRunner` | Enforces transitions `queued -> preflight -> running -> succeeded | failed | cancelled` (plus `preflight -> failed`). Cooperative context cancellation; never marks partial outputs `succeeded`. |
| `internal/protection` | `VendorAdapter` | Methods: `DetectInstallation`, `GetVersion`, `GetCapabilities`, `CheckLicense`, `Preflight`, `BuildArguments`, `Run`, `CollectDiagnostics`, `ValidateOutput`, `GetRuntimeRequirements`. No shell interpolation; credentials redacted. |
| `internal/billing` | `PaymentProvider` | Methods: `Name`, `CreateCheckoutSession`, `CreatePortalSession`, `VerifyAndParseWebhook`, `FetchSubscriptionState`. Enforces fail-closed provider signature verification prior to event parsing (Paddle `Paddle-Signature` HMAC-SHA256 + 5s replay guard; Polar Standard Webhooks; Stripe signature) and idempotent `payment_events` recording. |
| `internal/licensing` | `EntitlementVerifier` | Offline-capable Ed25519 signature check on `.walllic` / API entitlement JSON, key ID (`kid`) lookup, expiry & grace window evaluation, and salted device fingerprint check. |

---

## 3. Step-by-Step Delivery Milestones

```mermaid
flowchart LR
  P0["Phase 0: Approval & Specs"] --> P1["Phase 1: Desktop Core & Safe Scan"]
  P1 --> P2["Phase 2: Code Studio (Laravel/Go/Rust)"]
  P1 --> P4["Phase 4: Runtime & ABI Inspector"]
  P2 --> P3["Phase 3: Protection Studio & Skills"]
  P4 --> P3
  P3 --> P5["Phase 5: Validation Lab & Fuzzing"]
  P5 --> P6["Phase 6: Owner API, MySQL & MoR Billing"]
  P6 --> P7["Phase 7: Installers, Signed Updates & Ops"]
  P7 --> P8["Phase 8: Security Audit, wazero Wasm & Ecosystem"]
```

### Phase 0 — Architecture, Security, Privacy & Design Approval (Current Documentation Wave)
- **Deliverables:** Approved `ADR-0001` & `ADR-0002`, `UI-UX.md`, `DESIGN-SYSTEM.md`, `PRIVACY.md` & `PRIVACY-POLICY.md`, `AI-PROTECTION-AND-ANTI-NULLING.md`, `PAYMENT-AND-BILLING-SYSTEM.md`, `SKILL-AND-PLUGIN-SYSTEM.md`, `INFRASTRUCTURE.md`, `DATABASE.md`, `ENGINEERING-PLAN.md`, `ENGINEERING-MIND-MAP.md`, `.agents/environment.json`, and 5 Workspace Agent Skills.
- **Exit Gate:** All JSON policy/environment files pass validation, all 5 `SKILL.md` files satisfy `agentskills.io` frontmatter rules, zero unsupported claims or secrets exist, and every documentation link resolves.

### Phase 1 — Local-First Desktop Foundation (Inspection & Dry-Run MVP)
- **Scope (non-mutating only — zero vendor invocation, zero source rewrites, zero remote upload):**
  1. Bootstrap `go.mod` (`Go 1.24`), `cmd/wallphp` Wails v2 shell, and `frontend/` (`Svelte 5` + `TypeScript` + `Vite` + `tokens.css`).
  2. Implement `internal/storage/sqlite` using `modernc.org/sqlite` with versioned embedded migrations (`schema_migrations`, `projects`, `scan_profiles`, `jobs`, `job_events`, `reports`, `installed_skills`, `ai_policy_profiles`, `preferences`).
  3. Implement `internal/project` registry and read-only `composer.json` / `go.mod` / `Cargo.toml` parser.
  4. Implement `internal/scanner` with root confinement, symlink/reparse-point refusal, resource caps, and SHA-256 hashing.
  5. Implement `internal/runtimephp` for non-mutating PHP CLI fingerprinting with explicit `Unknown / not inspected` Web/FPM representation.
  6. Implement `internal/aipolicy` static directive generator (`robots.txt`, `ai.txt`, `ai.json`, `tdmrep.json`, HTTP headers, `.aiignore`) and `internal/antinulling` Ed25519 manifest verifier + static tamper scanner.
  7. Implement `internal/skills` Tier-1 declarative Skill Pack loader/verifier and `internal/jobs` cancellable state machine + `internal/report` SHA-256 verified JSON/Markdown writer.
  8. Build all 8 Svelte views (with Phase 2/3/6 features honestly badged `Planned` where not yet wired) with Dark/Light themes, keyboard-only navigation, and WCAG 2.1 AA contrast.
  9. Add independent Ubuntu 24.04 (`-tags webkit2_41`) and Windows x64 GitHub Actions workflows.
- **Exit Gate:** Add/rename/remove project without touching source; bounded scan + dry-run report passes determinism & negative security tests; `gofmt`, `go vet`, `go test -race ./...`, frontend typecheck/lint/build/a11y checks pass on Ubuntu and Windows independently.

### Phase 2 — Code Studio (Laravel, Go & Rust Generation)
- **Scope:**
  1. Implement `internal/codegen` orchestrating official Laravel installer/Composer skeletons, Go HTTP service templates, and Rust Axum service templates.
  2. Support configurable 10–20 logical layer profiles (default 14-layer Laravel profile without empty abstractions), `.env.example` placeholders only, diff preview before write, and quality labels (`Scaffolded` -> `Buildable` -> `Tested` -> `Security-reviewed` -> `Deployment-validated`).
- **Exit Gate:** Generated Laravel sample passes Composer validation, PHP syntax, boot, migrations, feature tests, Pint/PHPStan, audit; Go sample passes `gofmt`/`go vet`/`go test -race`/`govulncheck`; Rust sample passes `cargo fmt --check`/`clippy -D warnings`/`cargo test`/`cargo audit`.

### Phase 3 — Protection Studio & Hardened Archive Pipeline
- **Scope:**
  1. Implement `internal/archive` hardened ZIP validator/extractor with full traversal, bomb, symlink, case-collision, and nesting fuzzing.
  2. Implement isolated workspace manager and official licensed `VendorAdapter` implementations for **PHPcube** and **ionCube Encoder 15** (argument arrays, clean env, timeouts, process-tree kill, secret redaction).
  3. Implement Laravel-aware protection policies (keep bootstrap, `public/index.php`, `config/`, `migrations/`, `vendor/` readable by default; protect selected proprietary logic).
  4. Generate Ed25519-signed build manifests (`manifest.sig`) + optional static AI opt-out bundle in output packages.
  5. Evaluate Tier-2 `wazero` WebAssembly plugin sandbox ADR & prototype if third-party runtime extensibility is validated.
- **Exit Gate:** Source SHA-256 inventory strictly unchanged post-build; licensed PHPcube and ionCube runs pass exact target runtime tests; negative tests pass for invalid vendor license, missing binary, timeout, crash, and archive attacks.

### Phase 4 — Runtime & Extension Manager + Hosting Preflight
- **Scope:**
  1. Full PHP ABI inspection matrix (`ZEND_MODULE_API_NO`, NTS/ZTS, debug/release, glibc/musl, Windows VC toolset, CLI vs Web/FPM).
  2. Vendor loader detection and read-only cPanel/WHM & Hostinger preflight checklists; block deployment cleanly (`Blocked`) when shared hosting forbids custom native Zend extensions or ABI mismatches occur.
  3. Reproducible evidence registry storing OS/PHP/encoder/loader versions and test artifact hashes.
- **Exit Gate:** Mismatched DLL/SO combinations and missing host loaders fail closed with actionable diagnostics; zero unapproved modifications to host `php.ini`.

### Phase 5 — Validation Lab & Security Hardening
- **Scope:**
  1. Independent Ubuntu (glibc/musl) and Windows x64 test workers executing exact PHP minor/SAPI compatibility suites against protected Laravel output.
  2. Continuous Go fuzz targets (`go test -fuzz`) for `internal/archive`, `internal/scanner`, and `internal/antinulling`.
  3. Process adapter chaos testing (timeouts, SIGKILL/process-tree cleanup, truncated/malformed stdout, non-zero exit codes).
  4. Automated SBOM generation (CycloneDX/SPDX), `govulncheck`, `npm audit`, license compliance inventory, and secret scanning.
- **Exit Gate:** Reproducible release-candidate evidence packet with pinned commit SHA, platform-specific test results, zero critical/high vulnerabilities.

### Phase 6 — Owner API, MySQL & MoR Billing / Licensing
- **Scope:**
  1. Implement `cmd/wallphp-api` Go HTTPS service backed by `MySQL 8.x` (`users`, `products`, `plans`, `orders`, `subscriptions`, `payment_events`, `licenses`, `activations`, `audit_logs`, `signing_keys`).
  2. Implement `internal/billing` adapters for **Paddle Billing** (`paddle-go-sdk`, `Paddle-Signature` HMAC-SHA256 + 5s replay protection), **Polar.sh** (Standard Webhooks + license key sync), and **Stripe** (enterprise direct option). Hosted checkout/portals only (PCI-DSS SAQ-A).
  3. Implement idempotent webhook ingestion writing to `payment_events`, triggering automatic license grant, renewal, suspension, or revocation on payment/refund/chargeback.
  4. Implement server-side/HSM Ed25519 entitlement signing, key rotation (`kid`), offline grace policy, and desktop `internal/licensing` verification.
  5. Serve `Content-Usage: train-ai=n, ai-use=n` and `X-Robots-Tag: noai, noimageai, noindex` on Owner API endpoints.
- **Exit Gate:** Webhook replay, duplicate delivery, invalid signature, refund revocation, key rotation, and offline grace expiry tests all pass against real MySQL test containers.

### Phase 7 — Packaging, Signed Updates & Operational Runbooks
- **Scope:** Windows installer (signed), optional Linux `.deb`/AppImage package, Ed25519-signed update manifests, cPanel/Hostinger deployment bundles (never bundling unauthorized vendor loaders), backup/restore verification, and incident/rollback runbooks.
- **Exit Gate:** Fresh install, upgrade, rollback, and MySQL backup/restore tests verified on target OSes.

### Phase 8 — Independent Audit & Ecosystem Expansion
- **Scope:** Independent third-party security assessment & penetration test, extended fuzzing, optional Tier-2 `wazero` Wasm third-party plugins, optional SourceGuardian adapter (only after legal/CLI review), ARM64 Linux targets driven by evidence, and optional CI/team workflows.

---

## 4. Verification, Security & Release Gates

No pull request or release candidate advances without running and recording exact command outputs:

| Gate Category | Exact Checks / Verification Requirements |
|---|---|
| **Go Static, Hardening & Unit** | `gofmt -l .` (empty), `go vet ./...`, `go test -race -count=1 ./...`, `govulncheck ./...`; release binaries compiled with `-trimpath -buildvcs=false -ldflags="-s -w"` (no DWARF/symbol/host-path leaks) |
| **Fuzzing & Negative Tests** | `go test -fuzz=FuzzValidateRelativePath -fuzztime=5s ./internal/scanner`, `go test -fuzz=FuzzScanForNullingIndicators -fuzztime=5s ./internal/aipolicy`, `go test -fuzz=FuzzVerifyWebhookSignatures -fuzztime=5s ./internal/billing`, process timeout/cancellation/malformed-output tests |
| **Anti-RE & Runtime Hygiene** | `build.sourcemap: false` verified in `frontend/vite.config.ts`; `AN-001`–`AN-006` anti-nulling & source-map/debug-exposure checks; `runtimephp` introspection-extension warnings (`xdebug`, `vld`, `uopz`, `runkit*`, `spx`, `tideways`, `xhprof`) |
| **Frontend Quality & A11y** | `npm ci`, `npm run check` (Svelte/TS typecheck), `npm test`, `npm run build`, WCAG 2.1 AA contrast check, keyboard-only & `prefers-reduced-motion` verification |
| **Platform Independence** | Separate GitHub Actions runners for Ubuntu 24.04 (`go build -tags webkit2_41`) and Windows x64 (`WebView2`). Never extrapolate one OS result to the other. |
| **Policy & Config Integrity** | `jq -e .` / `python3 -m json.tool` validation on all JSON policies and `.agents/environment.json`; YAML frontmatter validation on all `.agents/skills/*/SKILL.md` |
| **Security & Secrets** | Automated secret scan (zero real keys/tokens/vendor binaries), SBOM + dependency license check, fail-closed signature tests, zero shell interpolation audit |
| **Release Blockers** | Any critical/high CVE, private-key exposure, archive traversal/bomb failure, unauthorized command execution, license verification bypass, unsigned artifact, exposed production source maps/debug symbols, mismatched PHP extension packaging, or unintended source file mutation blocks release immediately. |

---

## 5. Engineering Risk Register

| Risk ID | Risk Description | Likelihood | Impact | Mitigation Strategy |
|---|---|---|---|---|
| **R-01** | **PHP ABI / Loader Mismatch in Production** (CLI passes locally while Web/FPM uses different PHP minor, NTS/ZTS, libc, or lacks loader) | High | Critical | Strict CLI vs Web/FPM separation in UI and `runtimephp`; mark uninspected Web SAPI `Unknown`; block packaging on missing/mismatched loader; never bundle arbitrary `.dll`/`.so`. |
| **R-02** | **ZIP Slip / Symlink Escape / Decompression Bomb** on untrusted customer archives | Medium | Critical | Dedicated `internal/archive` with canonical root confinement, symlink/reparse-point refusal, strict byte/count/ratio/depth caps, continuous Go fuzzing, and isolated extraction directories. |
| **R-03** | **Payment Provider Disruption** (e.g., Lemon Squeezy Nov 2026–Mar 2027 sunset) | Medium | High | Provider-agnostic `PaymentProvider` interface in Go; decouple licensing authority (WALLPHP Owner API + Ed25519) from MoR checkout; support Paddle Billing, Polar.sh, and Stripe adapters. |
| **R-04** | **Vendor Licensing / Redistribution Violation** (accidentally committing or bundling PHPcube/ionCube binaries) | Low | Critical | Hard `.gitignore` + CI binary/license gate + `AGENTS.md` rule prohibiting vendor binaries in git; users supply licensed local tools or host-provided loaders. |
| **R-05** | **Wails WebKitGTK / WebView2 Platform Drift** (Ubuntu 24.04 uses `webkit2gtk-4.1`, Windows uses WebView2) | Medium | Medium | Pin Wails v2 with `-tags webkit2_41` in `.agents/environment.json` and Ubuntu CI; test Windows WebView2 independently; track Wails v3 / Go 1.26 separately via ADR before upgrading. |
| **R-06** | **Signing Key Compromise** (Ed25519 private key leaked in desktop binary or repo) | Low | Critical | Private keys live exclusively server-side/HSM/offline; desktop ships public keys only; key IDs (`kid`) support rotation and revocation; secret scanning runs on every commit. |
| **R-07** | **Overstating AI / Encoding Security Guarantees** (misleading users into treating static directives or obfuscation as unbreakable) | Medium | High | Enforce mandatory honesty callouts in UI (`AI Policy & Anti-Nulling`), docs, and release gates: static directives govern compliant systems; technical protection raises attack cost but cannot stop a privileged host admin. |
| **R-08** | **Third-Party Plugin Compromise** (unsandboxed native code execution) | Medium | High | Reject Go `.so` plugins permanently; restrict Phase 1–2 to compiled interfaces + Ed25519-signed declarative Skill Packs with deny-by-default scopes; require pure-Go `wazero` Wasm sandbox for future third-party executable plugins. |
| **R-09** | **Reverse Engineering & Runtime Introspection of Desktop/Protected Software** (symbol/source-map leaks, active PHP debuggers/dumpers, binary tampering) | High | High | Apply the 7-layer defense-in-depth plan (`docs/09-research/REVERSE-ENGINEERING-THREATS.md`): server-side crown-jewel isolation, stripped `-trimpath -buildvcs=false -ldflags="-s -w"` Go builds, `sourcemap: false`, licensed PHPcube V2 / ionCube 15 bytecode encoding, Ed25519 manifest verification + `AN-001`–`AN-006`, and `runtimephp` debugger/introspection module warnings (`xdebug`/`vld`/`uopz`/`runkit*`). |
