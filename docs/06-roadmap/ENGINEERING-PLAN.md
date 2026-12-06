# WALLPHP — Master Engineering Plan (`v0.9.0`)

**Status:** Canonical step-by-step engineering specification (aligned with `AGENTS.md`, `ADR-0001`, `ADR-0002`, `ADR-0003`, **`ADR-0004`**, and `docs/06-roadmap/ROADMAP.md`).  
**Date baseline:** December 2026.  
**Honesty invariant:** Every phase status reflects merged code and reproducible, platform-independent CI/test evidence. A green Ubuntu build never proves Windows compatibility, generated code is never automatically labeled "100% production-ready", and technical protection raises attack cost without stopping a privileged host administrator.

---

## 1. Architectural Baseline & Technology Decisions

| Layer | Technology & Version | Rationale & Boundary |
|---|---|---|
| **Desktop & CLI Core** | `Go 1.26.0` (modular monolith) | Primary language for project registry, safe scanner, hardened ZIP guard, 4-language Code Studio, AI-policy/anti-nulling engine, skill/plugin host, runtime/compiler bootstrapper, native bytecode orchestration, and job state machine. |
| **Desktop Shell** | `Wails v2` (`v2.17.x`) | Cross-platform desktop host built with `-tags desktop,production,webkit2_41` on Ubuntu 24.04 (`libgtk-3-dev` + `libwebkit2gtk-4.1-dev`) and `-tags desktop,production -H windowsgui` + NSIS Auto-Installer on Windows WebView2. |
| **Desktop UI** | `Svelte 5` + `TypeScript` + `Vite 8` | Strictly presentational (`docs/01-architecture/UI-UX.md`, `DESIGN-SYSTEM.md`, 10 views). Zero cryptographic signing, shell invocation, or security decisions in frontend code. `build.sourcemap: false`. |
| **First-Party Native Bytecode Engine (`ADR-0003` & `ADR-0004`)** | **Rust (`native/wallphp-crypto-rs`) + OpenSSL 3 `libcrypto` + Narrow C Zend Extension (`native/wallphp-zend-ext`)** | **100% proprietary WALLPHP binary bytecode compiler, encoder & native Zend loader (`WPHP02`/`WPHPBC02` + `WPHP01`, `wallphp_loader.so` / `config.w32`) — zero PHPcube or ionCube licenses required.** Precompiles PHP into binary `WPHPBC02` Zend AST-bytecode (zero PHP source text on disk OR in RAM), seals with HKDF-SHA256 + AES-256-GCM + Ed25519, executes directly via `zend_compile_file` + `zend_ast_process` -> `zend_compile_top_stmt` (**zero userland `eval()`**), enforces OS core-dump disable + multi-key rotation + anti-debugger/introspection guards, and wipes RAM via `OPENSSL_cleanse`. |
| **Shared-Host Fallback** | **WALLPHP Portable Envelope (`WALLPHP-ENV-V1`)** | 100% first-party zero-extension fallback for restricted shared hosts (cPanel/Hostinger) prohibiting custom `.so`/`.dll` PHP modules. |
| **4-Language Code Studio (`ADR-0004`)** | **Go `internal/codegen`** (`Laravel 13`, `Pure Modern PHP 8.3–8.5`, `Go 1.24–1.26`, `Rust 2021`) | Isolated project scaffolding + native compiler/test verification (`php -l`/tests, `gofmt`/`go vet`/`go test -race`, `cargo fmt`/`clippy -D warnings`/`cargo test`), Laravel Security Guard (`LSG-001`–`LSG-012`), and 1-click **`WPHP02` bytecode auto-protection** for PHP & Laravel outputs. |
| **Local Storage** | `modernc.org/sqlite` (pure Go) | Zero-CGO SQLite driver storing local metadata, jobs, scan profiles, reports, installed skills, AI policy profiles, and secret-free auto-encrypt history. Never stores source code, private keys, or payment card data. |
| **Owner API & Storage** | `Go 1.26.0` HTTPS service (`cmd/wallphp-api`) + `MySQL 8.x` | Single authority for customer accounts, orders, subscriptions, idempotent webhook processing, Ed25519 license issuance, activations, key rotation, and server audit logs. |
| **Merchant of Record (MoR) Billing** | Provider-agnostic `PaymentProvider`: **Paddle Billing** (primary), **Polar.sh** (secondary), **Stripe** (enterprise) | Hosted checkout and customer portals only (PCI-DSS SAQ-A). **Lemon Squeezy is explicitly excluded** (Nov 2026 / Mar 2027 sunset). |
| **Cryptography** | Vetted OpenSSL 3 `libcrypto` (Rust core) + Go stdlib (`crypto/ed25519`, `crypto/sha256`, `crypto/hmac`, `crypto/aes`, `crypto/cipher`) | Zero custom ciphers; zero external `crates.io` supply-chain dependencies in `wallphp-crypto-rs`. Ed25519 private keys stay server-side/HSM/offline; desktop/loaders verify using pinned public keys. |
| **AI Policy & Anti-Nulling** | Static IETF/W3C directives + `internal/aipolicy` (`AN-001`–`AN-007`) | Generates `robots.txt` (`__usage_ai-training`), `/.well-known/ai.txt`, `ai.json`, `tdmrep.json`, HTTP headers (`Content-Usage`, `X-Robots-Tag`), and `.aiignore` pack. Fail-closed Ed25519 manifest check + `AN-001`–`AN-007` static tamper & secret-leak scanning. |
| **Skills & Plugins** | `.agents/skills/` (`agentskills.io`) + Tier-1 Go/Signed Skill Packs + Tier-2 `wazero` Wasm (planned) | Go native `.so` plugins are permanently rejected. Tier-1 uses compiled typed interfaces + Ed25519-signed declarative Skill Packs with deny-by-default scopes. |

---

## 2. Repository & Package Contracts

Dependency direction flows strictly inward: `frontend/` -> Wails bindings / Loopback RPC -> `internal/app` -> domain packages -> infrastructure adapters & first-party native engine (`native/wallphp-crypto-rs`, `native/wallphp-zend-ext`).

```text
VERSION                     # Authoritative SemVer version (0.9.0)
cmd/
  wallphp/                  # Wails v2 desktop entrypoint (-tags desktop,production)
  wallphp-cli/              # Headless CLI & 41-method loopback preview RPC server
  wallphp-api/              # Go Owner API entrypoint (MySQL 8.x + MoR + Ed25519)
frontend/                   # Svelte 5 + TypeScript + Vite 8 (10 views, tokens.css, sourcemap:false)
native/
  wallphp-crypto-rs/        # First-party Rust WPHP02/WPHP01 crypto core (staticlib) + wallphp-encoder CLI
  wallphp-zend-ext/         # Narrow C PHP Zend extension (wallphp_loader.c, wallphp_bytecode.c, config.m4, config.w32)
packaging/
  windows/                  # NSIS 3 per-user Windows Auto-Installer (WALLPHP-Setup-Windows-amd64.exe)
internal/
  app/                      # Use-case orchestration, Auto-Encrypt & 41 Wails/RPC service bindings
  bootstrap/                # SHA-256 verified runtime & compiler bootstrapper (PHP/Composer/Go/Rust/Node/Git)
  config/                   # Typed config validation & safe resource defaults
  project/                  # Project registry & read-only stack detection
  scanner/                  # Bounded root-confined filesystem inventory & SHA-256 hashing
  archive/                  # Hardened ZIP engine (traversal/bomb/symlink defenses + FuzzSafeArchiveExtract)
  runtimephp/               # PHP CLI/Web SAPI & ZEND_MODULE_API_NO fingerprinter + debugger preflight
  nativeengine/             # First-party WPHP02/WPHP01 bytecode compiler, encoder & live PHP server validator
  aipolicy/                 # Static AI opt-out pack, Ed25519 manifests & anti-nulling/secret-leak scanner (AN-001..AN-007)
  skills/                   # Ed25519-signed Skill Pack registry & deny-by-default scope enforcer
  plugins/                  # Tier-1 adapter registry & planned Tier-2 wazero Wasm sandbox
  jobs/                     # Persistent cancellable job state machine
  report/                   # Deterministic JSON/Markdown report writer + SHA-256 digest check
  codegen/                  # 4-Language Code Studio (Laravel 13, Pure Modern PHP, Go, Rust), LSG-001..LSG-012 & native gates
  protection/               # Isolated workspace builder, DefaultLaravelPolicy, wallphp-native & sealed-envelope fallback
  licensing/                # Offline/online Ed25519 entitlement verifier & salted device hash
  billing/                  # PaymentProvider interface + Paddle/Polar/Stripe adapters
  privacy/                  # GDPR/CCPA summary & diagnostic secret redaction
  version/                  # SemVer version & commit ldflags metadata
  storage/{sqlite,mysql}/   # pure-Go modernc.org/sqlite + MySQL 8.x migrations & repos
```

### Core Go Interface & Security Invariants

| Package | Contract | Strict Behavioral Invariant |
|---|---|---|
| `internal/project` | `ProjectRepository` | Persists metadata references only; **never** modifies or deletes the user's source directory. |
| `internal/scanner` | `Scanner.Scan` | Resolves root once; enforces path containment; refuses symlinks and Windows reparse points; enforces file/byte/depth/timeout caps; never executes untrusted PHP. |
| `internal/archive` | `ExtractSafe` / `ValidateZip` | Rejects `../`, absolute/drive/UNC paths, symlinks/special files, duplicate/case-fold collisions, encrypted/nested traps, and decompression bombs; extracts only to isolated directories. |
| `internal/runtimephp` | `Inspector.Inspect` | Executes allowlisted binary via explicit argument arrays with bounded output & timeout. Records CLI separately from Web/FPM (`Unknown / not inspected` when web SAPI unavailable). |
| `internal/aipolicy` | `RenderBundle`, `VerifyManifest`, `ScanForNullingIndicators` | Deterministically renders AI opt-out templates; fail-closed Ed25519 `manifest.sig` + SHA-256 check; static `AN-001`–`AN-007` scanning without echoing secret values. |
| `internal/nativeengine` | `Adapter.Encode`, `RunLiveNativeDemo`, `ValidateLiveNativeBuild` | Automatically compiles PHP to `WPHPBC02` binary bytecode (when `wallphp_loader` is present), seals into `WPHP02` via `wallphp-encoder --bytecode` with keys passed strictly via env (never argv), and runs live CLI/HTTP/OPcache + 6/6 fail-closed tamper verification. |
| `internal/codegen` | `GenerateMultiLangProject`, `VerifyGeneratedProject`, `GenerateLaravelApp`, `AuditLaravelSecurity` | Generates isolated `Laravel 13`, `Pure Modern PHP`, `Go`, and `Rust` projects; refuses non-empty or traversal output paths; advances quality labels only when native compiler/test/security gates pass. |
| `internal/billing` | `PaymentProvider` | Fail-closed webhook signature verification prior to event parsing (Paddle HMAC-SHA256 + 5s replay guard, Polar Standard Webhooks, Stripe) + idempotent `payment_events`. |
| `internal/licensing` | `Verifier` | Offline/online Ed25519 verification via pinned public keys (`kid`), expiry/grace evaluation, and salted device hash. |

---

## 3. Step-by-Step Delivery Milestones (Actual Verified Progression)

```mermaid
flowchart LR
  P0["Phase 0-1: Specs, Desktop Core & Safe Scan (Done)"] --> P3["Phase 2-3: Hardened ZIP & WALLPHP-ENV-V1 (Done)"]
  P3 --> P4["Phase 4-5: Laravel 13 Studio, Bootstrapper & NSIS (Done)"]
  P4 --> P6["Phase 6-7: Native WPHP01 Engine & 1-Click Auto-Encrypt (Done)"]
  P6 --> P8["Phase 8: Anti-Leak, Key Rotation, VCS & CI Sec (Done)"]
  P8 --> P9["Phase 9 (v0.9.0): WPHP02 Bytecode & 4-Lang Code Studio (Done)"]
  P9 --> P10["Phase 10 (v0.10.0): WPHP03 Anti-AI AST, CKL Revocation, Tier-0 RPC & Win/ARM64 DLL"]
  P10 --> P11["Phase 11: External Audit, PQC ML-DSA Hybrid & Optional wazero Wasm"]
```

- **Phase 0–1 (Completed — PRs #3 & #4):** Specifications, ADRs (`ADR-0001`, `ADR-0002`), Go/Wails v2/Svelte 5 desktop core, pure-Go SQLite, safe scanner, CLI, Owner API, static AI opt-out & anti-nulling engine.
- **Phase 2–3 (Completed — PR #5):** Hardened ZIP engine (`FuzzSafeArchiveExtract`), `DefaultLaravelPolicy()`, portable `WALLPHP-ENV-V1` shared-host fallback, Ed25519 signed manifests, Svelte 5 Protection Studio.
- **Phase 4–5 (Completed — PR #6):** Laravel 13 Code Studio + `LSG-001`–`LSG-012`, SHA-256 verified compiler/runtime bootstrapper (`PHP`, `Composer`, `Go`, `Rust`, `Node`, `Git`), Wails desktop tag guards, Windows NSIS Auto-Installer.
- **Phase 6–7 (Completed — PR #6, `ADR-0003`):** 100% first-party Rust cryptographic core (`native/wallphp-crypto-rs`) + narrow C Zend extension (`wallphp_loader.so`, verified on PHP 8.1–8.5 Linux x86_64 NTS), multi-file/folder/ZIP 1-click Auto-Encrypt & `0600` key vault.
- **Phase 8 (Completed — PR #6, `v0.8.0`):** Safe PHP comment/docblock stripper (`--strip-comments`), zero-downtime multi-key rotation (`wallphp_native_peek_key_id` + `wallphp.key_file`), OS kernel core-dump disable (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`), `AN-007` secret-leak detector, SemVer `VERSION`, `.githooks/pre-commit`, `security-scan.yml` & `release.yml`.
- **Phase 9 (Completed — PR #6, `v0.9.0`, `ADR-0004`, 15/15 CI PASS):**
  1. Complete documentation/plan audit fixing all 11 repository contradictions & wire-format specs, plus live before/after encryption demo (`docs/02-encryption/ENCRYPTION-DEMO-BEFORE-AFTER.md`) and 12-Article Anti-AI & Anti-RE Regulations (`docs/03-security/ANTI-AI-AND-ANTI-RE-REGULATIONS.md`).
  2. True automated **Native Binary PHP Bytecode Engine (`WPHP02` / `WPHPBC02`)** where zero PHP source exists on disk OR in RAM during execution, verified live across **PHP 8.1, 8.2, 8.3, 8.4 (6-child `ZEND_AST_PARAM`), and 8.5 (`zend_ast_fcc`)** + OPcache + 6/6 fail-closed security vectors.
  3. Unified **4-Language Code Studio (`Laravel 13`, `Pure Modern PHP 8.3–8.5`, `Go 1.24–1.26`, `Rust 2021`)** with live native compiler/test verification (`php -l`/tests, `gofmt`/`go vet`/`go test -race`, `cargo fmt`/`clippy -D warnings`/`cargo test`) and 1-click `WPHP02` bytecode handoff for PHP & Laravel outputs.
- **Phase 10 (Next — `v0.10.0`, `ADR-0005`):**
  1. **`WPHP03` / `WPHPBC03` Anti-AI Bytecode Hardening:** Deterministic scope-safe AST local/private symbol alpha-renaming (`$_w0`, `_C0`), opaque `SHA-256(rel_path)` AAD header binding (`FLAG_OPAQUE_PATH_HASH`), and authenticated non-PII forensic `tenant_fingerprint` watermarking (`FLAG_TENANT_WATERMARK`).
  2. **Compromised Key List (`wallphp.revoked_keys`) & Tier-0 Split-Execution SDK:** Sub-15-minute symmetric `key_id` revocation in `wallphp_loader`, `Tier0ComputeClient` mTLS+Ed25519 remote execution contract for irreplaceable crown-jewel algorithms, and `wallphp-cli audit-regulations` (`REG-01`–`REG-12`).
  3. **Multi-Platform Loaders & Signed Releases:** Windows PHP SDK VC16/VC17 `php_wallphp.dll` CI matrix, Linux ARM64 (`aarch64`) & Alpine/musl `wallphp_loader.so`, production Owner API KMS/HSM deployment, and Authenticode/Ed25519 signed update manifests.
- **Phase 11 (Planned):** Independent third-party cryptographic & C Zend security audit, NIST FIPS 204 ML-DSA + Ed25519 hybrid PQC signatures, continuous `cargo-fuzz`, and optional Tier-2 pure-Go `wazero` Wasm plugins (subject to security ADR).

---

## 4. Verification, Security & Release Gates

| Gate Category | Exact Checks / Verification Requirements |
|---|---|
| **Rust & Native C Zend** | `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` (zero external crates), `make build-native` (`-Wall -Wextra`, 0 warnings), live PHP 8.1–8.5 CLI/HTTP/OPcache + `WPHP02` zero-source payload assertion + 6/6 fail-closed tamper checks |
| **Go Static, Hardening & Unit** | `gofmt -l .` (empty), `go vet ./...`, `go vet -tags desktop,production,webkit2_41 ./...`, `go test -race -count=1 ./...`, release builds with `-trimpath -buildvcs=false -ldflags="-s -w"` |
| **7 Go Security Fuzzers** | `FuzzValidateRelativePath`, `FuzzSafeArchiveExtract`, `FuzzVerifyWebhookSignatures`, `FuzzScanForNullingIndicators`, `FuzzAuditLaravelSecurity`, plus protection/envelope fuzzing |
| **4-Language Codegen Live Gates** | Generate & natively verify `Laravel 13` (`php -l`, boot/smoke, `LSG-001..012`), `Pure Modern PHP` (`php -l`, smoke test, `WPHP02` bytecode encrypt & live run), `Go` (`gofmt`, `go vet`, `go test -race`, `go build`), `Rust` (`cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, `cargo build`) |
| **Frontend Quality & A11y** | `npm --prefix frontend ci`, `npm run check`, `npm test`, `npm run build` (assert zero `.map` files), live headless browser QA with 0 console errors, WCAG 2.1 AA contrast & keyboard navigation |
| **Security & Leak Prevention** | `.githooks/pre-commit`, `security-scan.yml` (`AN-001`–`AN-007` + PEM/secret/forbidden-binary guard), `jq` JSON policy check, independent Ubuntu & Windows CI evidence |

---

## 5. Engineering Risk Register

| Risk ID | Risk Description | Likelihood | Impact | Mitigation Strategy |
|---|---|---|---|---|
| **R-01** | **PHP ABI / Loader Mismatch in Production** (CLI passes while Web/FPM uses different PHP minor, NTS/ZTS, or lacks `wallphp_loader`) | High | Critical | Strict CLI vs. Web/FPM separation; `WPHPBC02` embeds & checks exact `ZEND_MODULE_API_NO` fail-closed; mark uninspected Web SAPI `Unknown`; offer `WALLPHP-ENV-V1` shared-host fallback. |
| **R-02** | **ZIP Slip / Symlink Escape / Decompression Bomb** on untrusted customer archives | Medium | Critical | Dedicated `internal/archive` with canonical root confinement, symlink/reparse-point refusal, strict byte/count/ratio/depth caps, continuous Go fuzzing, and isolated extraction directories. |
| **R-03** | **Payment Provider Disruption** (Lemon Squeezy Nov 2026–Mar 2027 sunset) | Medium | High | Provider-agnostic `PaymentProvider` interface in Go; decouple Ed25519 licensing authority from MoR checkout; support Paddle Billing, Polar.sh, and Stripe. |
| **R-04** | **Secret or Compiled Binary Leakage into Git / Artifacts** | Medium | Critical | `.gitignore`, `.githooks/pre-commit`, `AN-007` secret-leak detector, CI `security-scan.yml` rejecting `.so`/`.dll`/`.exe`/`.a`/`.pem`/keys, `0600` vault strictly outside webroot. |
| **R-05** | **Wails WebKitGTK / WebView2 Platform Drift** | Medium | Medium | Pin Wails v2 with `-tags desktop,production,webkit2_41` on Ubuntu 24.04 and `-tags desktop,production` + WebView2/NSIS on Windows; run stub-regression binary tests in CI. |
| **R-06** | **Signing Key Compromise** | Low | Critical | Private Ed25519 keys stay server-side/HSM/offline; desktop ships public keys only; `wallphp.key_file` + `wallphp_native_peek_key_id` enable zero-downtime key rotation. |
| **R-07** | **Overstating AI / Bytecode Security Guarantees** | Medium | High | Mandatory honesty banners in UI, CLI, docs, and release gates: static directives govern compliant AI systems; `WPHP02` bytecode eliminates source in RAM/disk and raises attack cost, but cannot stop a privileged `root` host admin. |
| **R-08** | **Third-Party Plugin Compromise** | Medium | High | Reject Go `.so` plugins permanently; restrict runtime extensions to Tier-1 Ed25519-signed declarative Skill Packs with deny-by-default scopes and planned Tier-2 pure-Go `wazero` Wasm sandbox. |
| **R-09** | **Reverse Engineering & Runtime Introspection** | High | High | 7-layer defense-in-depth (`docs/03-security/REVERSE-ENGINEERING-THREATS.md`): server-side crown-jewel isolation, stripped `-trimpath -buildvcs=false -ldflags="-s -w"` Go builds, `sourcemap: false`, first-party **`WPHP02` binary Zend bytecode** + `WPHP01` comment-stripping, `PR_SET_DUMPABLE=0` / `RLIMIT_CORE=0`, `strict_runtime` blocking 10 introspection modules + `phpdbg` + `TracerPid`, and `AN-001`–`AN-007`. |
