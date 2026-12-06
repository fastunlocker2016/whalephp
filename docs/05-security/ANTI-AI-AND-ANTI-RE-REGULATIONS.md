# WALLPHP Anti-AI Decoding, Anti-Reverse-Engineering & Catastrophe-Prevention Regulations

**Document ID:** `WALLPHP-SEC-REG-2026`  
**Status:** Authoritative Engineering & Governance Standard (`v0.9.0` implemented baseline + Phase 10 `v0.10.0` `WPHP03` controls)  
**Standards Alignment:** NIST SP 800-57 Part 1 Rev. 5 & Rev. 6 IPD (Dec 2025), IETF AIPREF (`draft-ietf-aipref-vocab-08`, `draft-ietf-aipref-attach-05`), Directive (EU) 2019/790 Art. 4(3), EU AI Act Regulation (EU) 2024/1689 Art. 53(1)(c), EU GPAI Code of Practice (July 2025), RFC 8032 (Ed25519), RFC 5869 (HKDF-SHA256), NIST SP 800-38D (AES-256-GCM).

> **Principal Security Architect Reality Statement (Mandatory Honesty Invariant):**
> Any code that executes directly on a customer-controlled CPU must eventually become executable instructions in RAM. A privileged `root` / kernel / hypervisor administrator on that host can always inspect memory or patch the PHP interpreter. **WALLPHP therefore NEVER promises "100% mathematically unbreakable client-side DRM."** Instead, this standard eliminates single-point catastrophic compromise through **4-Tier Crown-Jewel Isolation**, **NIST SP 800-57 blast-radius key hierarchies**, **zero-source binary bytecode (`WPHP02`/`WPHP03`)**, **anti-AI semantic stripping**, **strict runtime anti-introspection**, **machine-readable IETF AIPREF opt-outs**, and **legally binding anti-decompilation governance**.

---

## 1. Catastrophe Prevention: 4-Tier Crown-Jewel Classification (`REG-04`)

The #1 mistake that causes a catastrophic source-code collapse is shipping irreplaceable trade-secret algorithms inside a single globally keyed client package. Every software asset built or protected by WALLPHP MUST be classified into one of four mandatory tiers before release:

```mermaid
flowchart TD
  ASSET["Proprietary Application Codebase"] --> T0["Tier 0: Irreplaceable Crown Jewels\n(Master Pricing Formulas · AI Weights · Signing Keys · License Authority)"]
  ASSET --> T1["Tier 1: High-Value Proprietary Business Logic\n(Domain Engines · Billing Rules · Tenant Workflows)"]
  ASSET --> T2["Tier 2: Standard Application Glue\n(Controllers · Middleware · Internal Services)"]
  ASSET --> T3["Tier 3: Intentionally Readable Interfaces\n(public/index.php · Config · Migrations · vendor/ · AI Opt-Out Pack)"]

  T0 -->|"NEVER shipped to untrusted hosts"| T0C["Server-Side Split Execution Only\n(Owner API / Cloud mTLS + Ed25519 RPC / HSM)\n0% Local Decoding Surface"]
  T1 -->|"Compiled + Semantic-Stripped"| T1C["WPHP02 / Phase 10 WPHP03 Binary Bytecode\n(Per-Tenant KDK · HKDF Per-File DEK · AST Symbol Stripping · Domain+Expiry Lock)"]
  T2 -->|"Compiled Bytecode"| T2C["WPHP02 Binary Bytecode + Ed25519 manifest.sig\n(Zero Source Text · Zero Docblocks · Strict Runtime)"]
  T3 -->|"Signed Integrity Only"| T3C["Readable PHP + SHA-256 manifest.sig + IETF AIPREF Pack\n(Laravel-Safe Boot · Fail-Closed Tamper Check)"]
```

| Tier | Asset Examples | Allowed Delivery Mechanism | Blast Radius if One Customer Host Is Rooted |
|---|---|---|---|
| **Tier 0 (Crown Jewels)** | Private Ed25519 signing seeds, MoR webhook secrets, irreplaceable trade-secret algorithms, ML weights, license issuance | **Never distributed to customer servers.** Executed exclusively on WALLPHP-controlled / vendor-controlled HTTPS/mTLS API or HSM/Confidential Compute. | **Zero.** Customer server never possesses the code or keys. |
| **Tier 1 (Core Proprietary IP)** | Domain pricing engines, proprietary validators, tenant orchestration services | **`WPHP02` (`v0.9.0`) / `WPHP03` (`v0.10.0`)** binary Zend AST-bytecode with per-tenant KDK, HKDF per-file DEK, opaque SHA-256 `relPath`, AST local/private symbol alpha-renaming, domain + expiry lock, strict runtime. | **Contained to 1 tenant & 1 cryptoperiod.** Zero impact on other tenants; zero comments/docblocks/variable names for AI decompilers; revocable in < 15 minutes. |
| **Tier 2 (Standard App Logic)** | Application services, internal routers, domain DTOs | **`WPHP02`** binary bytecode + `manifest.sig` Ed25519 manifest + `wallphp.strict_runtime=1`. | **Contained to 1 tenant.** Zero source text on disk or RAM. |
| **Tier 3 (Framework Entrypoints)** | `public/index.php`, `bootstrap/app.php`, `config/`, `database/migrations/`, `vendor/` | Intentionally readable for Laravel/Composer boot, pinned by Ed25519 `manifest.sig` + SHA-256 + `AN-001`–`AN-007` + IETF AIPREF static opt-out pack. | **No trade secrets stored here.** Any tampering fails closed at manifest check. |

---

## 2. Cryptographic Key Hierarchy & Blast-Radius Isolation (NIST SP 800-57)

To ensure a single key leak can **never** compromise the entire codebase or other customers, WALLPHP enforces a strict 5-level key hierarchy with single-purpose key separation (NIST SP 800-57 Part 1 Rev. 5 §5.2, §5.3, §5.5, §6.2.2):

```mermaid
flowchart TD
  ROOT["Level 0: Offline Air-Gapped Root Trust Anchor\n(Ed25519 / Future FIPS 204 ML-DSA Hybrid · Hardware Safe · Never Online)"]
  ROOT -->|"Signs Release Key Certificate (1-3 yr OUP)"| REL["Level 1: Release Signing Key (HSM / CI OIDC KMS)\n(Signs manifest.sig & WPHP02/WPHP03 Ed25519 Artifact Headers)"]
  ROOT -->|"Never shared with signing keys"| KDKM["Level 2: Per-Tenant Master KDK (key_id = tenant-YYYYqN)\n(256-bit CSPRNG · 90-365d OUP · Stored ONLY in 0600 Vault Outside Webroot)"]
  KDKM -->|"HKDF-SHA256(master, salt=product|key_id|sha256(rel_path)|domain|expires)"| DEK["Level 3: Per-File Ephemeral DEK (256-bit AES-256-GCM)\n(Derived in RAM per file · Immediately zeroed via OPENSSL_cleanse)"]
  DEK -->|"Unique 96-bit CSPRNG Nonce per Encryption"| ART["Level 4: Protected File Ciphertext + 128-bit GCM Tag + Ed25519 Sig"]

  CKL["Compromised Key List (CKL)\n(wallphp.revoked_keys / Owner API Revocation)"] -.->|"Instant Fail-Closed Rejection (<15 min SLA)"| KDKM
```

| Key Level | Algorithm & Length | Purpose (Single-Use Only) | Storage & Custody | Recommended Cryptoperiod (NIST SP 800-57 Table 1) |
|---|---|---|---|---|
| **Level 0 — Root Anchor** | Ed25519 (RFC 8032); PQC roadmap: Hybrid Ed25519 + FIPS 204 ML-DSA | Certifies Release Signers only | Air-gapped offline HSM / hardware safe; split-knowledge quorum | 5–10 years (offline only) |
| **Level 1 — Release Signing Key** | Ed25519 (256-bit seed) | Verify-before-decrypt frame & `manifest.sig` signatures | Offline / server-side HSM/KMS only — **NEVER** in desktop clients, git, or SQLite | 1–2 years OUP; destroyed immediately after OUP |
| **Level 2 — Per-Tenant Master KDK** | 256-bit CSPRNG secret (`key.<key_id>.master`) | HKDF key-derivation input only (never directly encrypts files) | `0600` `wallphp.key_file` strictly outside webroot (or cloud KMS lease) | 90–365 days OUP; zero-downtime multi-key rotation |
| **Level 3 — Per-File DEK** | AES-256-GCM (256-bit HKDF-SHA256 derived) | Encrypts exactly one `(tenant, release, file)` bytecode stream | RAM only during encode/load; wiped via `OPENSSL_cleanse()` | Single artifact build |
| **Level 4 — Nonce / IV** | 96-bit OS CSPRNG (`RAND_bytes`) | Fresh unique IV per encryption operation | Authenticated header | Single encryption (never reused) |

---

## 3. The 12 Binding WALLPHP Rules & Regulations (`REG-01` – `REG-12`)

Every developer, release pipeline, generated project, and commercial deployment governed by WALLPHP MUST satisfy all twelve binding regulations below.

### `REG-01` — Vetted Cryptography & Zero-Custom-Cipher Rule
- **Mandate:** Only peer-reviewed, standards-track cryptographic primitives from vetted libraries (`OpenSSL 3 libcrypto` in Rust/C; Go stdlib `crypto/*`) are permitted: AES-256-GCM (NIST SP 800-38D), Ed25519 (RFC 8032), HKDF-SHA256 (RFC 5869), and SHA-256 (FIPS 180-4).
- **Prohibition:** Custom ciphers, XOR obfuscation masks, homegrown PRNGs, ECB mode, unauthenticated CBC, and key reuse across purposes are **strictly prohibited**.
- **PQC Readiness:** Per NIST SP 800-57 Rev. 6 IPD (Dec 2025), AES-256-GCM provides 128-bit post-quantum symmetric strength; `WPHP03` reserves header capability bits for hybrid Ed25519 + **FIPS 204 ML-DSA** signatures without breaking wire framing.

### `REG-02` — Zero-Source Binary Bytecode Mandate (`WPHP02`)
- **Mandate:** All Tier 1 and Tier 2 protected PHP files MUST be compiled via `wallphp_loader_compile_bytecode()` into binary `WPHPBC02` Zend AST-bytecode before AES-256-GCM + Ed25519 sealing (`WPHP02`, `FLAG_BYTECODE_PAYLOAD = 1 << 4`).
- **Guarantee:** Zero PHP source text (`<?php`), zero `//`/`#`/`/* ... */` comments, and zero `/** ... */` docblocks (`doc_comment = NULL`) exist either on disk or in runtime RAM during execution. Userland `eval()` is **unconditionally forbidden** (`uses_userland_eval: false`).

### `REG-03` — Anti-AI Semantic Stripping & Opaque Header Mandate (`WPHP03` — Phase 10)
- **Threat Reality:** Modern Large Language Models (LLMs) reconstruct proprietary business logic primarily from **semantic cues**: human-readable local variable names (`$wholesaleFloorMargin`), private helper method names (`calculateSecretTierDiscount()`), internal constants, comments, docblocks, and unencrypted file paths.
- **Mandate (Phase 10 `WPHP03` / `WPHPBC03`):**
  1. **Deterministic AST Local & Private-Symbol Alpha-Renaming:** Inside the binary AST before encryption, rewrite all local variables (`$unitPriceCents` -> `$_w0`, `$discountBps` -> `$_w1`), `private` methods, and `private const` names to non-semantic tokens while preserving public API signatures, Laravel DI constructor parameter names, named-argument boundaries, and PHP 8 `#[Attribute]` metadata.
  2. **Opaque Path Binding (`SHA-256(rel_path)`):** Replace cleartext `rel_path` in the unencrypted disk header with a 32-byte `SHA-256(normalized_rel_path)` digest bound into HKDF salt and GCM AAD — eliminating filename intelligence leakage on disk while preserving relocation-attack rejection.
  3. **Hardened Production Binaries:** Compile Go binaries with `-trimpath -buildvcs=false -ldflags="-s -w"`, C Zend extensions with `-ffunction-sections -fdata-sections -Wl,--gc-sections` + `strip --strip-unneeded`, and frontend bundles with `sourcemap: false` (0 `.map` files).

### `REG-04` — Crown-Jewel Tier-0 Split-Execution Mandate
- **Mandate:** Any algorithm whose disclosure would cause existential business damage (**Tier 0**) MUST NOT be shipped to untrusted customer-managed hosts in any encrypted or compiled form.
- **Required Architecture:** Expose Tier 0 capabilities exclusively via authenticated, rate-limited HTTPS/mTLS + Ed25519 RPC endpoints hosted on infrastructure under the owner's exclusive root control (or hardware-attested Confidential Compute / HSM).

### `REG-05` — Per-Tenant Key Separation, Key Custody & Cryptoperiod Rule
- **Mandate:** Every commercial tenant/license batch MUST receive an independent `key_id` and independent 256-bit Master KDK. Shared global master keys across unrelated customers are **strictly forbidden**.
- **Custody:** Ed25519 private signing seeds MUST reside strictly offline or inside server-side HSM/KMS (never committed to git, never embedded in desktop executables, never stored in SQLite/MySQL). Runtime `wallphp.key_file` keyrings MUST be `chmod 0600` strictly outside the web document root.

### `REG-06` — Strict Runtime Anti-Introspection, Kernel Core-Dump & Memory Hygiene Rule
- **Mandate:** Production PHP servers running `wallphp_loader` MUST enable:
  - `wallphp.strict_runtime=1` — fails closed if `xdebug`, `vld`, `uopz`, `runkit7`, `runkit`, `spx`, `xhprof`, `tideways_xhprof`, `pcov`, `zend_test`, `phpdbg` SAPI, or Linux `TracerPid > 0` is detected.
  - `wallphp.disable_core_dumps=1` — invokes `prctl(PR_SET_DUMPABLE, 0)` (Linux) and `setrlimit(RLIMIT_CORE, {0, 0})` (POSIX) during `PHP_MINIT` to block core-dump RAM extraction and non-root `ptrace`.
  - `wallphp.hide_error_paths=1` — replaces filesystem paths with `[protected-script]` in compile-error output.
  - Immediate `OPENSSL_cleanse()` zeroization of decrypted bytecode buffers and derived HKDF keys immediately after AST handoff to `zend_compile_top_stmt()`.

### `REG-07` — Fail-Closed Manifest Integrity, Anti-Nulling & Git Anti-Leak Gate
- **Mandate:** Every release bundle MUST include a canonical RFC 8032 Ed25519 `manifest.sig` pinning all relative paths, byte lengths, and SHA-256 hashes.
- **Automated Enforcement:** All source trees, generated outputs, and protected artifacts MUST pass:
  - Static anti-nulling & secret-leak rules **`AN-001`–`AN-007`** (and **`LSG-001`–`LSG-012`** for Laravel projects).
  - Local `.githooks/pre-commit` (`make install-hooks`) blocking `.env`, `.pem`, `.key`, `.keyring`, `WALLPHP_*_KEY`, API tokens, `.sqlite`, and compiled binaries (`.so`/`.dll`/`.exe`).
  - CI `.github/workflows/security-scan.yml` (`govulncheck`, zero-crate Rust Clippy `-D warnings`, supply-chain & source-map check).
  - Private source repository vs. public checksummed binary distribution separation (`SECURITY.md`).

### `REG-08` — Mandatory Machine-Readable AI Opt-Out Regulation
- **Mandate:** Every web-accessible or customer-distributed WALLPHP artifact MUST ship the complete multi-standard AI opt-out declaration bundle (`internal/aipolicy`):
  1. **HTTP Response Headers (`draft-ietf-aipref-vocab-08` & `draft-ietf-aipref-attach-05`):**
     - `Content-Usage: train-ai=n, ai-use=n`
     - `X-Robots-Tag: noai, noimageai, noindex`
     - `TDM-Reservation: 1`
  2. **`robots.txt` (`RFC 9309` + `draft-ietf-aipref-attach-05` + `__usage_ai-training`):** Explicit `Content-Usage: train-ai=n, ai-use=n` and `Disallow: /` directives for automated AI training and scraping crawlers.
  3. **Well-Known Metadata:** `/.well-known/ai.txt`, `/.well-known/ai.json`, and `/.well-known/tdmrep.json` (W3C TDM Reservation Protocol).
  4. **Developer & AI Coding-Agent Exclusion Pack:** `.aiignore`, `.cursorignore`, `.claudeignore`, `.copilotignore`, `.geminiignore`, `.codeiumignore`.
  5. **Local-First Zero-AI-Egress Default:** WALLPHP Desktop blocks outbound AI API calls and source uploads by default (`localFirstOnly: true`, `blockAIEgress: true`).

### `REG-09` — Forensic Tenant Watermarking & Attribution Rule (Phase 10)
- **Mandate:** Commercial builds MUST bind an authenticated, non-PII `tenant_fingerprint` (SHA-256 HMAC of `license_id || release_id`) inside the signed `WPHP03` AAD header and `SignedEntitlement` payload so leaked builds can be cryptographically attributed to the exact source license for immediate revocation without storing plaintext customer PII in artifacts.

### `REG-10` — Binding Commercial Legal & Anti-AI Licensing Clauses
Technical protection MUST be paired with legally enforceable licensing terms so unauthorized decoding, AI ingestion, or reverse engineering triggers enforceable contractual and statutory remedies:
1. **EU DSM Directive (EU) 2019/790 Art. 4(3) Express Reservation:** Machine-readable AIPREF (`Content-Usage: train-ai=n, ai-use=n`), `robots.txt`, and `tdmrep.json` constitute an express legal reservation of Text and Data Mining rights.
2. **EU AI Act Regulation (EU) 2024/1689 Art. 53(1)(c) & Recital 106:** General-Purpose AI (GPAI) model providers placing models on the EU market are legally obligated (effective 2 August 2025, regardless of training jurisdiction) to respect machine-readable Art. 4(3) opt-outs; EU GPAI Code of Practice (July 2025) Measures 1.2–1.3 explicitly prohibit circumventing technological protection measures and mandate honoring IETF `robots.txt` / AIPREF signals.
3. **Anti-Circumvention & Anti-AI Commercial EULA Clauses (Template — Review with Qualified Legal Counsel):**
   - *No Reverse Engineering or Decompilation:* Licensee shall not decompile, disassemble, dump Zend opcodes, attach runtime debuggers/profilers (`xdebug`, `vld`, `uopz`, `runkit`, `gdb`), strip signatures, or attempt to reconstruct source code from `WPHP01`/`WPHP02`/`WPHP03` artifacts, except strictly to the non-waivable extent permitted by applicable interoperability law.
   - *Prohibition on AI Ingestion & AI-Assisted Decoding:* Licensee shall not upload, transmit, prompt, fine-tune, or submit protected artifacts, bytecode dumps, runtime traces, or decrypted memory fragments to any third-party or local generative AI / LLM service for code analysis, decompilation, summarization, or model training.
   - *Technological Protection Measures (TPM):* WALLPHP cryptographic envelopes, Ed25519 signatures, and domain/expiry enforcement constitute effective technological protection measures protected under applicable copyright/anti-circumvention statutes (e.g., 17 U.S.C. §1201, EU Directive 2001/29/EC Art. 6).
   - *Immediate Termination & Audit Remedies:* Breach triggers immediate license revocation, key invalidation, and injunctive relief.

### `REG-11` — Catastrophe Compromise-Recovery & Emergency Key-Revocation SLA (NIST SP 800-57 §9.5.4)
If any key, build host, or tenant deployment is suspected of compromise, execute the mandatory 5-step Compromise Recovery Playbook within **15 minutes**:

```mermaid
stateDiagram-v2
  [*] --> Detect: Secret/Leak Alert (AN-007 / Forensic Watermark / Customer Report)
  Detect --> Contain: <15 min — Revoke affected key_id in Owner API & CKL
  Contain --> Assess: Identify exact blast radius (1 file vs 1 tenant vs 1 release)
  Assess --> Rotate: Generate fresh per-tenant key_id + re-encrypt clean source -> WPHP02/WPHP03
  Rotate --> Deploy: Dual-key zero-downtime rollout via wallphp.key_file -> remove compromised key_id
  Deploy --> Postmortem: Audit logs, update min-loader policy, notify affected tenant only
  Postmortem --> [*]
```

1. **Freeze & Contain (< 15 min):** Immediately mark the affected `key_id` and `license_id` revoked in the Owner API (`cmd/wallphp-api`) and publish to the Compromised Key List (`wallphp.revoked_keys`). Compromised keys MUST NEVER seal new artifacts.
2. **Scope Blast Radius:** Query the MySQL key/release inventory to verify that only the single affected `tenant_id` / `key_id` is exposed (other tenants remain mathematically isolated under `REG-05`).
3. **Zero-Downtime Key Rotation:** Issue a fresh `key_id` (`tenant-YYYYqN-r2`), re-encode from immutable clean source, add the new key entry to `wallphp.key_file`, deploy updated artifacts, and delete the compromised `key_id` from `wallphp.key_file`.
4. **Harden & Patch:** Rotate any leaked deployment credentials, verify `wallphp.strict_runtime=1` and `wallphp.disable_core_dumps=1`, and bump minimum required `wallphp_loader` version if a loader flaw was involved.
5. **Post-Incident Audit:** Preserve tamper-evident audit logs (never logging plaintext secrets or customer source) and deliver a scoped security advisory.

### `REG-12` — Security Honesty & Anti-Overclaim Invariant
- **Mandate:** Engineering docs, UI copy, marketing pages, and customer proposals MUST NEVER claim "100% unbreakable security", "mathematically impossible to reverse-engineer", "100% immune to AI", or "universal compatibility across untested PHP versions."
- **Verification:** Any PR introducing unsupported absolutes fails security review automatically (`AGENTS.md`, `.agents/rules/security.md`).

---

## 4. AI-Assisted Reverse-Engineering Resistance Matrix (Honest Assessment)

| Protection Level | What an AI / LLM Sees on Disk | What an AI Sees if Host Is Rooted & Dumped | AI Semantic Reconstruction Difficulty | Recommended Asset Tier |
|---|---|---|---|---|
| **Plaintext PHP** | Complete source, comments, docblocks, variable names | Complete source | **Trivial (seconds)** | Tier 3 (Public entrypoints only) |
| **Userland Obfuscator (`eval`/`base64`)** | Reversible PHP stub + encoded string | Plaintext PHP passed straight into `eval()` | **Trivial (1 prompt — LLMs decode in seconds)** | **FORBIDDEN by `REG-02`** |
| **WALLPHP `WPHP01` (`v0.8.0`)** | High-entropy AES-256-GCM ciphertext + Ed25519 sig | Stripped PHP source in RAM (briefly before `OPENSSL_cleanse`) | **High on disk (infeasible without keys); Moderate if rooted** | Cross-minor compatibility fallback |
| **WALLPHP `WPHP02` (`v0.9.0` — Live Now)** | High-entropy AES-256-GCM ciphertext (`WPHPBC02` binary AST) | **Zero PHP source text, zero comments, zero docblocks**; only Zend AST/opcodes in RAM | **Infeasible on disk; High if rooted (no source/docblocks)** | **Tier 2 & Tier 1 Production Standard** |
| **WALLPHP `WPHP03` (`v0.10.0` — Phase 10)** | Opaque SHA-256 `relPath` + AES-256-GCM ciphertext (`WPHPBC03`) | Zero source, zero comments, zero docblocks, **alpha-renamed local/private symbols (`$_w0`, `_m1`)** | **Infeasible on disk; Very High if rooted (semantic cues stripped)** | **Tier 1 High-Value Proprietary IP** |
| **Tier-0 Server-Side Split Execution** | Only an authenticated HTTPS/mTLS RPC client stub | **Nothing — algorithm bytes never enter customer RAM** | **Mathematically Impossible from customer host** | **Tier 0 Irreplaceable Crown Jewels** |
