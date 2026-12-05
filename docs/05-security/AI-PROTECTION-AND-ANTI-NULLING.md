# WALLPHP AI Policy Directives, Anti-Nulling, and Anti-Tamper Specification

**Document status:** Canonical security specification  
**Effective baseline:** December 5, 2026  
**Related documents:** [Threat Model](THREAT-MODEL.md) | [Reverse-Engineering Threats](../09-research/REVERSE-ENGINEERING-THREATS.md) | [Protection Pipeline](../03-protection/PROTECTION-PIPELINE.md) | [Vendor Research](../09-research/VENDOR-AND-MARKET-RESEARCH.md) | [Privacy Policy](PRIVACY-POLICY.md) | [Test Strategy](../06-testing/TEST-STRATEGY.md)

---

## 1. Purpose, Scope, and Honesty Invariant

WALLPHP defends proprietary PHP applications and developer workspaces through a **layered, defense-in-depth model** combining four distinct mechanisms:

1. **Zero-AI-Egress Desktop Defaults** — keeping source code, scan results, and artifacts strictly local by default.
2. **Static AI Policy & Opt-Out Directives** — machine-readable web, HTTP, well-known, and IDE directives prohibiting unauthorized AI training, scraping, indexing, caching, and context ingestion.
3. **Technical Anti-Nulling & Anti-Tamper Controls** — Ed25519-signed build manifests (`manifest.sig`), per-file SHA-256 verification, fail-closed integrity gates, and static anti-nulling scanning.
4. **Licensed Vendor Encoder Layering** — orchestrating official licensed **PHPcube V2** and **ionCube Encoder 15** pipelines via allowlisted CLI interfaces.

> **Mandatory Honesty Invariant (AGENTS.md & Threat Model)**
>
> - Static directives (`robots.txt`, `/.well-known/ai.txt`, `/.well-known/ai.json`, `/.well-known/tdmrep.json`, HTTP `Content-Usage` / `X-Robots-Tag` headers, `.aiignore` / IDE ignore files, and legal EULA clauses) are **compliance and policy directives** obeyed by compliant AI systems, crawlers, and IDEs. They are **NOT** physical or cryptographic barriers against a non-compliant scraper, unauthorized model trainer, or privileged host administrator with local filesystem or runtime access.
> - Protected programs must execute. Technical integrity checks, anti-nulling scanners, and licensed bytecode/opcode encoders **raise attack cost and detect tampering**, but cannot prevent a privileged host administrator who controls the OS, PHP binary, or memory from observing runtime execution.
> - WALLPHP **never** claims that protected output is "100% undetectable by AI", "impossible to decode", or "100% unbreakable".
> - WALLPHP **must never** implement decoding, decompilation, binary patching, or license bypass of any third-party encoder or loader (including PHPcube, ionCube, or SourceGuardian).

---

## 2. Layered Defense Architecture

```mermaid
flowchart TD
  DEV["Developer Workspace (Local Machine)"] --> CORE["Layer 1: WALLPHP Desktop Core (Zero-AI-Egress Default)"]
  CORE --> SCAN["Layer 3a: Static Anti-Nulling and Tamper Scanner (No PHP Execution)"]
  SCAN --> ENCODE["Layer 4: Official Licensed Vendor Adapter (PHPcube V2 / ionCube 15)"]
  ENCODE --> MANIFEST["Layer 3b: Canonical manifest.json + SHA-256 Inventory"]
  MANIFEST --> SIGN["Server-Side / Offline Ed25519 Signing Key (Emit manifest.sig)"]
  SIGN --> PKG["Isolated Deployment Package"]
  PKG --> DIRECTIVES["Layer 2: Static AI Policy Bundle (robots.txt / well-known / IDE ignore / HTTP headers)"]
  PKG --> VERIFY["Fail-Closed Integrity Gate (Verify manifest.sig + Per-File SHA-256)"]
  VERIFY -->|"Valid"| DEPLOY["Target Runtime Validation (Ubuntu / Windows)"]
  VERIFY -->|"Missing, Mismatch, or Tampered"| BLOCK["Reject Build or Deployment (integrity_failure)"]
```

---

## 3. Layer 1: Zero-AI-Egress Defaults in WALLPHP Desktop Core

WALLPHP desktop (`cmd/wallphp`) is architected as a **local-first Go application** with zero automatic external AI communication:

- **Default-deny AI egress:** Source code, directory inventories, static scan findings, manifests, license keys, and build artifacts remain exclusively on the local filesystem and local SQLite database. WALLPHP never transmits workspace contents to third-party LLM APIs or telemetry collectors by default.
- **Strict network boundary:** Outbound network calls from the Go core are restricted to user-initiated, explicitly configured endpoints (such as the WALLPHP Owner API for license verification/activation and official package verification). No background AI SDKs or hidden prompt relays are embedded.
- **Explicit consent gate for any future optional AI tooling:** If an opt-in AI helper is ever added in a future release, it must:
  1. Be disabled by default.
  2. Display exact file paths and payload previews before transmission.
  3. Automatically exclude all paths matched by `.aiignore` / project exclusion policies, secret patterns, signing keys, and protected artifacts.
  4. Never transmit raw protected binaries or customer license credentials.

---

## 4. Layer 2: Static AI Policy & Opt-Out Directives (December 2026 Standards)

WALLPHP provides ready-to-deploy static directive templates under [`policies/ai-directives/`](../../policies/ai-directives/) and a repository-level [`.aiignore`](../../.aiignore). The Packaging Engine can stage these templates into isolated deployment outputs without mutating original source trees.

### 4.1 Unified `robots.txt` Directives

Canonical template: [`policies/ai-directives/robots.txt`](../../policies/ai-directives/robots.txt)

1. **Unified IETF AIPREF Signal (October 30, 2026):** Includes the standardized training preference token specified in `draft-kelley-aipref-training-preference-signal`, honored by compliant crawlers from OpenAI, Google, Microsoft, and Anthropic:
   ```text
   User-agent: __usage_ai-training
   Disallow: /
   ```
2. **Explicit Named Bot Disallow Rules:** Explicitly disallows all major AI training crawlers, retrieval scrapers, and web-browsing assistants:
   - `GPTBot`, `OAI-SearchBot`, `ChatGPT-User`
   - `ClaudeBot`, `Claude-Web`, `anthropic-ai`
   - `Google-Extended`
   - `CCBot`
   - `Bytespider`
   - `PerplexityBot`
   - `Applebot-Extended`
   - `Meta-ExternalAgent`
   - `Amazonbot`
   - `Diffbot`
   - `cohere-ai`
3. **Sensitive Path Guardrails (`User-agent: *`):** Disallows crawling of `/api/`, `/build/`, `/dist/`, `/licenses/`, `/manifests/`, `/protected/`, `/storage/`, `/vendor/`, `/.env`, and `/.git/`. For private Owner APIs or non-public portals, operators should set `User-agent: *` with `Disallow: /`.

### 4.2 HTTP Response Headers (IETF AIPREF + X-Robots-Tag + TDMRep)

Because crawlers and automated agents may fetch deep URLs, API responses, or release assets directly without consulting `robots.txt` on every request, WALLPHP Owner API (`cmd/wallphp-api`) and customer web servers SHOULD attach HTTP response headers on protected endpoints and downloadable packages:

| Header | Value | Standard / Basis |
|---|---|---|
| `Content-Usage` | `train-ai=n, ai-use=n` | IETF AIPREF (`draft-ietf-aipref-vocab-08` & `draft-ietf-aipref-attach-05`) |
| `X-Robots-Tag` | `noai, noimageai, noindex` | De facto search & AI crawler opt-out header |
| `tdm-reservation` | `1` | W3C TDM Reservation Protocol (EU Directive 2019/790 Art. 4(3)) |

**Nginx example:**
```nginx
add_header Content-Usage "train-ai=n, ai-use=n" always;
add_header X-Robots-Tag "noai, noimageai, noindex" always;
add_header tdm-reservation "1" always;
```

**Apache (`.htaccess` / VirtualHost) example:**
```apache
<IfModule mod_headers.c>
    Header always set Content-Usage "train-ai=n, ai-use=n"
    Header always set X-Robots-Tag "noai, noimageai, noindex"
    Header always set tdm-reservation "1"
</IfModule>
```

**Go `net/http` middleware example (for `cmd/wallphp-api`):**
```go
func AIPolicyHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Usage", "train-ai=n, ai-use=n")
		h.Set("X-Robots-Tag", "noai, noimageai, noindex")
		h.Set("tdm-reservation", "1")
		next.ServeHTTP(w, r)
	})
}
```

### 4.3 Well-Known Declarations (`/.well-known/`)

Operators deploying WALLPHP services or protected web applications SHOULD serve all three well-known policy files over HTTPS with appropriate `Content-Type` headers:

1. **`/.well-known/ai.txt`** — Template: [`policies/ai-directives/well-known/ai.txt`](../../policies/ai-directives/well-known/ai.txt)
   - Conforms to `draft-car-ai-txt-wellknown-00`.
   - Declares `Spec-Version: 1.0`, `Agent: *`, `Training: deny`, `Scraping: deny`, `Indexing: deny`, and `Caching: deny`.
   - Served as `text/plain; charset=utf-8`.
2. **`/.well-known/ai.json`** — Template: [`policies/ai-directives/well-known/ai.json`](../../policies/ai-directives/well-known/ai.json)
   - Machine-readable JSON companion conforming to `draft-car-ai-txt-wellknown-00`, cross-referencing IETF AIPREF (`draft-ietf-aipref-vocab-08`, `draft-ietf-aipref-attach-05`, `__usage_ai-training`) and W3C TDMRep (`tdm-reservation: 1`).
   - Served as `application/json; charset=utf-8`.
3. **`/.well-known/tdmrep.json`** — Template: [`policies/ai-directives/well-known/tdmrep.json`](../../policies/ai-directives/well-known/tdmrep.json)
   - Conforms to the **W3C Text and Data Mining Reservation Protocol (TDMRep)** implementing rights reservation under **EU Directive (EU) 2019/790 Article 4(3)**.
   - Top-level JSON array setting `"tdm-reservation": 1` across protected paths (`/api/*`, `/dist/*`, `/manifests/*`, `/protected/*`) and site-wide fallback (`/*`).
   - Served as `application/json; charset=utf-8`.

> Operators MUST replace placeholder `example.com` contact and policy URLs in these templates with their verified production domain before deployment.

### 4.4 IDE and Coding-Agent Static Ignore Templates

To prevent compliant AI-assisted IDEs and CLI coding agents from indexing protected artifacts, signed manifests, license files, secrets, or designated proprietary source directories into model prompts or remote context windows:

- **Repository root policy:** [`.aiignore`](../../.aiignore) protects local workspaces, build outputs, keys, vendor binaries, and staged customer archives within the WALLPHP repo itself.
- **Reusable customer/project template:** [`policies/ai-directives/ide-ignore.template`](../../policies/ai-directives/ide-ignore.template) can be staged into customer projects or isolated build packages under the target filenames supported by compliant developer tools:

| Filename | Primary Compliant Ecosystem |
|---|---|
| `.aiignore` | JetBrains AI Assistant and cross-tool standard |
| `.cursorignore` | Cursor IDE |
| `.claudeignore` | Claude Code |
| `.copilotignore` | GitHub Copilot / compatible context-filter extensions |
| `.geminiignore` | Gemini Code Assist / Antigravity |
| `.codeiumignore` | Windsurf / Codeium |

### 4.5 Legal & Contractual Layer (EULA / Terms)

Machine-readable directives reinforce—but do not replace—contractual software license terms (EULA) prohibiting unauthorized reverse engineering, redistribution, automated scraping, or model training. Legal wording must be reviewed by qualified counsel for each commercial deployment and jurisdiction.

---

## 5. Layer 3: Technical Anti-Nulling and Anti-Tamper Controls

In the commercial PHP ecosystem, **"nulling"** refers to two closely related threat patterns:
1. **License-bypassed ("nulled") distributions:** Modified copies of commercial PHP packages where license checks, signature verifications, or domain/expiry validations have been patched out, stripped, redirected to loopback/attacker endpoints, or bundled with stealth backdoors.
2. **Null-byte and stub injection:** Inserting raw `\x00` bytes (historically abused for path/parser truncation or polyglot evasion) or obfuscated loader/backdoor stubs (`eval(base64_decode(...))`, `gzinflate(...)`) into PHP files or archives.

WALLPHP enforces **cryptographic integrity + fail-closed verification + static anti-nulling scanning** across build, packaging, and validation stages.

### 5.1 Ed25519-Signed Build Manifests (`manifest.json` + `manifest.sig`)

Every WALLPHP release package emits a canonical build manifest (`manifest.json`) accompanied by a detached RFC 8032 **Ed25519** signature (`manifest.sig`):

- **Manifest contents (`manifest.json`):**
  - `schema_version`: Semantic version of the manifest schema (e.g., `"1.0"`).
  - `build_id` & `built_at`: Unique build identifier and UTC RFC 3339 timestamp.
  - `key_id` (`kid`): Identifier of the Ed25519 signing key used (supports key rotation and revocation lists).
  - `encoder`: Engine identifier (`phpcube` / `ioncube` / `none`), exact detected CLI version, and target PHP ABI fingerprint (PHP minor, `ZEND_MODULE_API_NO`, OS, arch, NTS/ZTS, libc/compiler).
  - `files[]`: Lexicographically sorted array of POSIX-normalized relative paths, each recording:
    - `path` (strictly relative, no `..`, no leading `/`, no drive/UNC prefix)
    - `classification` (`protected`, `readable`, `excluded`, `generated`, `runtime-dependency`)
    - `size_bytes` (exact byte count)
    - `sha256` (lowercase 64-char hex digest)
- **Key custody invariant:** Private Ed25519 signing keys MUST live exclusively in server-side HSM/KMS infrastructure or offline hardware signing environments—**never** inside WALLPHP desktop binaries, SQLite databases, or Git repositories. Only pinned public keys (`kid` -> 32-byte Ed25519 public key) and revocation metadata are distributed to verifiers.

### 5.2 Per-File SHA-256 Verification & Fail-Closed Sequence

```mermaid
sequenceDiagram
  participant V as Verifier (Desktop / Validation Lab)
  participant K as Pinned Ed25519 Key Store
  participant P as Deployment Package

  V->>P: 1. Read manifest.json and manifest.sig (bounded size)
  alt Missing manifest.json or manifest.sig
    V-->>V: FAIL CLOSED - integrity_failure (unsigned or stripped)
  end
  V->>K: 2. Lookup key_id (kid) and check revocation status
  alt Unknown or revoked kid
    V-->>V: FAIL CLOSED - integrity_failure (untrusted signing key)
  end
  V->>V: 3. Verify Ed25519 signature over raw manifest.json bytes
  alt Signature invalid
    V-->>V: FAIL CLOSED - integrity_failure (manifest tampered)
  end
  loop 4. For every entry in manifest.json
    V->>P: Check path safety, exact size_bytes, and SHA-256 digest
    alt File missing, path traversal, size mismatch, or SHA-256 mismatch
      V-->>V: FAIL CLOSED - integrity_failure (file altered or stripped)
    end
  end
  V->>P: 5. Scan package tree for unlisted PHP or executable files
  alt Unexpected file present outside manifest
    V-->>V: FAIL CLOSED - integrity_failure (unaccounted file injected)
  end
  V-->>V: PASS - Verified artifact integrity
```

**Fail-Closed Guarantees:**
- Unsigned builds, stripped `manifest.sig` files, truncated signatures, unknown/revoked `kid`s, 1-byte file modifications, missing protected files, or unexpected extra `.php` files injected into protected directories MUST immediately abort validation with a typed `integrity_failure` error.
- Verification never degrades to a warning-only mode when strict integrity verification is enabled.
- Archive verification reopens output ZIP packages and validates every entry's normalized path, size limit, compression ratio, and SHA-256 hash against the manifest before marking a build `Packaged`.

### 5.3 Static Anti-Nulling & Tamper Scanner

WALLPHP includes a deterministic, **purely static** scanner (`internal/scanner` / `internal/aipolicy`) that inspects source files, staged builds, and imported packages **without ever executing untrusted PHP code**:

| Rule ID | Category | Detection Target | Default Severity |
|---|---|---|---|
| `AN-001` | Null-byte payload | Embedded `\x00` bytes inside text PHP files (`.php`, `.phtml`, `.inc`) that are not recognized verified vendor-encoded binary headers | **Error (Block)** |
| `AN-002` | Polyglot / header smuggling | Image or archive magic headers (`GIF89a`, `\x89PNG`, `PK\x03\x04`) concatenated with `<?php` tags in PHP or uploadable asset files | **Error (Block)** |
| `AN-003` | Obfuscated injection stub | Chained dynamic execution stubs commonly used in nulled backdoors: `eval(base64_decode(...))`, `eval(gzinflate(...))`, `eval(gzuncompress(...))`, `eval(str_rot13(...))`, `assert(base64_decode(...))`, legacy `preg_replace` `/e` modifier | **Error (Block)** |
| `AN-004` | Superglobal dynamic dispatch | Obfuscated variable-function dispatch sourced directly from HTTP input (e.g., `call_user_func($_POST[...])`, `$_REQUEST` function-name indirection, hex/octal string-concatenated `eval`/`system`) | **High (Review/Block)** |
| `AN-005` | License-bypass markers | Tampered license verifier stubs (hardcoded `return true` replacing entitlement validation, commented-out signature verification calls, unauthorized Ed25519 public-key replacement, hardcoded `127.0.0.1` / `localhost` sinkholes overriding production Owner API hosts, known nulling banner artifacts) | **Error (Block)** |
| `AN-006` | Manifest stripping & drift | Missing `manifest.json` or `manifest.sig`, modified hashes compared to baseline inventory, or newly injected `.php` files absent from the build plan | **Error (Block)** |
| `AN-007` | High-risk shell execution drift | Newly introduced `shell_exec`, `exec`, `passthru`, `proc_open`, `popen`, or `pcntl_exec` calls not present in the approved pre-protection source inventory | **High (Review/Block)** |

**Scanner Operational Safety:**
- Runs with strict per-file byte limits, total scan size caps, path canonicalization, and symlink-escape rejection (per [Threat Model](THREAT-MODEL.md) and `.agents/rules/security.md`).
- Never logs raw secret values or full source snippets into telemetry or external logs.
- Every finding records `{rule_id, file_path, line, byte_offset, severity, summary}`. Legitimate code matching a heuristic rule (e.g., a framework utility intentionally calling `proc_open`) requires an explicit, auditable operator exception tied to the file's SHA-256 hash—never silent suppression.

### 5.4 Server-Side Authorization Boundary

Client-side or offline Ed25519 entitlement verification deters casual license copying and detects local tampering, but because an attacker with root privileges on a self-hosted server controls the execution environment, **any business-critical entitlement or metered capability that cannot tolerate local patching MUST enforce authorization server-side** via the Go Owner API (`cmd/wallphp-api`).

---

## 6. Layer 4: Licensed Vendor Encoder Layering

WALLPHP does **not** reimplement proprietary PHP encoders or loaders and does **not** treat Go binaries as PHP Zend extensions. Instead, WALLPHP's Protection Orchestrator invokes **official, customer-licensed vendor tools** via allowlisted executables, argument arrays (never shell interpolation), clean environments, timeouts, and bounded output capture.

> **Evidence Status Notice:** Vendor capabilities below are **Vendor-stated** based on public vendor documentation (see [Vendor Research](../09-research/VENDOR-AND-MARKET-RESEARCH.md)). Compatibility claims remain `Vendor-stated` or `Planned` until WALLPHP executes reproducible exact-environment tests on Ubuntu and Windows independently.

### 6.1 PHPcube V2 (Vendor-Stated Layering)

- **Format & Cryptography (Vendor-stated):** Binary format `PHPCUBE\x02` combining **AES-256** encryption, **HMAC-SHA256** payload integrity verification, and **Ed25519** cryptographic signatures.
- **Native Runtime Loader (Vendor-stated):** Native C Zend extension (`phpcube.so`) that decrypts and executes Zend opcodes directly in RAM with zero temporary plaintext disk writes.
- **Runtime Hardening (Vendor-stated):** Anti-debugging checks (`ptrace` / Linux `TracerPid` inspection) and explicit memory zeroization (`explicit_bzero`) to minimize plaintext opcode lifetime in memory.
- **WALLPHP Adapter Boundary:**
  - Verify official PHPcube CLI installation, version, and customer vendor license during Preflight.
  - Inspect target PHP exact ABI (`ZEND_MODULE_API_NO`, PHP minor, OS, arch, NTS/ZTS, glibc/musl) separately for CLI and web/FPM SAPIs.
  - Never commit, emulate, patch, or redistribute `phpcube.so` without verified vendor redistribution permission.

### 6.2 ionCube Encoder 15 (Vendor-Stated Layering)

- **Bytecode Protection (Vendor-stated):** Compiles PHP source into protected bytecode (vendor docs state PHP syntax support through 8.4 and runtime loader compatibility through PHP 8.5 under stated loader rules).
- **Keying Modes (Vendor-stated):** Supports **Dynamic Keys** (runtime-generated keys tied to execution context/functions) and **External Keys** (decryption keys supplied externally via environment or server configuration rather than embedded statically in the encoded file), alongside tamper protection, file signatures, obfuscation, and edition-dependent license/domain/expiry restrictions.
- **WALLPHP Adapter Boundary:**
  - Invoke official licensed ionCube CLI strictly via argument arrays.
  - Verify exact platform/compiler/libc loader compatibility independently for Linux (glibc vs. musl) and Windows (NTS/ZTS, MSVC toolset).
  - Never commit or redistribute ionCube Loaders unless explicitly permitted by vendor licensing terms.

### 6.3 Framework-Aware Selective Encoding

Per [Protection Pipeline](../03-protection/PROTECTION-PIPELINE.md), do **not** encode every file in a Laravel or Composer application blindly. Encode selected proprietary domain logic/services/controllers while keeping entrypoints, `composer.json`/`composer.lock`, configuration files, migrations, views/assets, and `vendor/` readable unless verified by exact target runtime tests.

---

## 7. Compliance vs. Threat Reality Matrix

| Actor / Scenario | What Static AI Directives Do | What Anti-Nulling & Signed Manifests Do | What Licensed Vendor Encoders Do | Residual Risk / Honest Limit |
|---|---|---|---|---|
| **Compliant AI Crawler / Foundation-Model Trainer** (e.g., honoring `__usage_ai-training`, `Content-Usage`, `ai.txt`, `tdmrep.json`) | Signals binding opt-out / EU DSM Art. 4(3) reservation; crawler skips indexing/training. | Ensures downloadable packages carry intact policy files and verified hashes. | Prevents raw PHP source from being served as plaintext even if misconfigured. | Does not stop non-compliant crawlers that ignore policy headers/files. |
| **Compliant AI IDE / Coding Agent** (honoring `.aiignore`, `.cursorignore`, `.claudeignore`, etc.) | Excludes protected builds, manifests, keys, licenses, and proprietary dirs from prompt context. | Prevents modified or nulled artifacts from entering builds undetected. | Encoded artifacts cannot be trivially read as plaintext PHP in editor tabs. | Non-compliant tools or manual copy/paste by a user bypass IDE ignore lists. |
| **Casual Tamperer / "Nuller" Redistributing Cracked ZIP** | N/A (malicious actor ignores opt-out directives). | **High effectiveness:** Fail-closed Ed25519 `manifest.sig` + SHA-256 verification and static anti-nulling scanner detect stripped signatures, patched checks, null-byte payloads, and injected `eval`/`base64_decode` backdoors. | Raises reverse-engineering effort via compiled bytecode/encrypted opcodes and external/dynamic keys. | An attacker who also replaces the verifier binary or public key on an untrusted host can bypass purely local verification. |
| **Non-Compliant Automated Web Scraper** | Establishes legal/contractual record of non-consent (e.g., EU TDM reservation), but does not physically block HTTP requests. | Protects artifact integrity at rest and in transit. | Prevents source disclosure if encoded files are executed server-side properly. | Must pair with server-side authentication, deny-by-default web root isolation, WAF, and rate limiting. |
| **Privileged Host Administrator (Root / Kernel Control)** | Policy/contractual boundary only. | Detects offline file tampering unless admin replaces the verifier and pinned public key. | Minimizes plaintext on disk (`phpcube.so` in-RAM / ionCube bytecode + Dynamic/External Keys), raising analysis cost. | **Cannot be eliminated locally:** A root admin controlling the OS, PHP process, or debugger can inspect runtime execution. Keep critical authorization server-side. |

---

## 8. Verification, Testing, and Security Gates

All controls in this specification must be backed by repeatable tests before release (see [Test Strategy](../06-testing/TEST-STRATEGY.md) and `.agents/rules/testing.md`):

1. **Static Policy Validation:**
   - Syntax-validate [`policies/ai-directives/well-known/ai.json`](../../policies/ai-directives/well-known/ai.json) and [`policies/ai-directives/well-known/tdmrep.json`](../../policies/ai-directives/well-known/tdmrep.json) in CI (`jq .` / `python3 -m json.tool`).
   - Assert presence of `User-agent: __usage_ai-training` and all 15 named crawler rules in [`policies/ai-directives/robots.txt`](../../policies/ai-directives/robots.txt).
   - Unit-test Owner API HTTP middleware to verify `Content-Usage: train-ai=n, ai-use=n`, `X-Robots-Tag: noai, noimageai, noindex`, and `tdm-reservation: 1` headers on all relevant routes.
2. **Manifest & Cryptographic Negative Tests:**
   - Valid Ed25519 signature + matching SHA-256 -> **Pass**.
   - Single-bit flip in `manifest.json`, `manifest.sig`, or any protected file -> **Fail closed (`integrity_failure`)**.
   - Missing `manifest.sig`, unknown `kid`, revoked `kid`, truncated signature -> **Fail closed**.
   - Unlisted `.php` file added to package directory, path traversal entry (`../`), symlink escape -> **Fail closed**.
3. **Anti-Nulling Scanner & Fuzz Tests:**
   - Positive fixtures: embedded `\x00` bytes, GIF89a+PHP polyglot, `eval(base64_decode(...))`, `eval(gzinflate(...))`, patched license-bypass stubs.
   - Negative fixtures: clean Laravel controllers/services, valid UTF-8 templates, verified binary assets outside `.php`.
   - Resource limits & fuzzing: oversized files, deeply nested directories, malformed encodings, and `go test -fuzz` targets on manifest/scanner/archive parsers.
4. **Vendor Encoder & Runtime Compatibility Tests:**
   - Independent Ubuntu and Windows test suites verifying exact PHP ABI, loader loading across CLI and FPM/web SAPIs, and application boot/feature tests after encoding. Never extrapolate Ubuntu pass results to Windows.
