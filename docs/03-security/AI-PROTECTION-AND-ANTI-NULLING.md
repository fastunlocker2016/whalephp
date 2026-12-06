# WALLPHP AI Policy Directives, Anti-Nulling, and Anti-Tamper Specification

**Document status:** Canonical security specification  
**Effective baseline:** December 5, 2026  
**Related documents:** [Threat Model](THREAT-MODEL.md) | [Reverse-Engineering Threats](REVERSE-ENGINEERING-THREATS.md) | [Protection Pipeline](../02-encryption/PROTECTION-PIPELINE.md) | [Vendor Research](../07-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md) | [Privacy Policy](PRIVACY-POLICY.md) | [Test Strategy](../05-testing/TEST-STRATEGY.md)

---

## 1. Purpose, Scope, and Honesty Invariant

WALLPHP defends proprietary PHP applications and developer workspaces through a **layered, defense-in-depth model** combining four distinct mechanisms:

1. **Zero-AI-Egress Desktop Defaults** — keeping source code, scan results, and artifacts strictly local by default.
2. **Static AI Policy & Opt-Out Directives** — machine-readable web, HTTP, well-known, and IDE directives prohibiting unauthorized AI training, scraping, indexing, caching, and context ingestion.
3. **Technical Anti-Nulling & Anti-Tamper Controls** — Ed25519-signed build manifests (`manifest.sig`), per-file SHA-256 verification, fail-closed integrity gates, and static anti-nulling scanning.
4. **First-Party Native Bytecode Protection (`ADR-0003` / `ADR-0004`)** — encrypting and compiling PHP into binary **`WPHP02` (`WPHPBC02`)** Zend AST-bytecode or **`WPHP01`** frames via WALLPHP's own Rust cryptographic core (`wallphp-encoder`) and native C Zend extension (`wallphp_loader.so`), with zero third-party PHPcube/ionCube license requirement and a zero-extension `WALLPHP-ENV-V1` shared-host fallback.

> **Mandatory Honesty Invariant (AGENTS.md & Threat Model)**
>
> - Static directives (`robots.txt`, `/.well-known/ai.txt`, `/.well-known/ai.json`, `/.well-known/tdmrep.json`, HTTP `Content-Usage` / `X-Robots-Tag` headers, `.aiignore` / IDE ignore files, and legal EULA clauses) are **compliance and policy directives** obeyed by compliant AI systems, crawlers, and IDEs. They are **NOT** physical or cryptographic barriers against a non-compliant scraper, unauthorized model trainer, or privileged host administrator with local filesystem or runtime access.
> - Protected programs must execute. Technical integrity checks, anti-nulling scanners, and native binary bytecode encryption **raise attack cost and detect tampering**, but cannot prevent a privileged host administrator who controls the OS, PHP binary, or memory from observing runtime execution.
> - WALLPHP **never** claims that protected output is "100% undetectable by AI", "impossible to decode", or "100% unbreakable".
> - WALLPHP **must never** implement decoding, decompilation, binary patching, or license bypass of any third-party encoder or loader (including PHPcube, ionCube, or SourceGuardian).

---

## 2. Layered Defense Architecture

```mermaid
flowchart TD
  DEV["Developer Workspace (Local Machine)"] --> CORE["Layer 1: WALLPHP Desktop Core (Zero-AI-Egress Default)"]
  CORE --> SCAN["Layer 3a: Static Anti-Nulling & Secret-Leak Scanner (AN-001..AN-007, No PHP Execution)"]
  SCAN --> ENCODE["Layer 4: WALLPHP Native Bytecode Engine (WPHP02 / WPHP01 Rust + wallphp_loader) or WALLPHP-ENV-V1"]
  ENCODE --> MANIFEST["Layer 3b: Canonical manifest.json + SHA-256 Inventory"]
  MANIFEST --> SIGN["Server-Side / Offline Ed25519 Signing Key (Emit manifest.sig)"]
  SIGN --> PKG["Isolated Deployment Package"]
  PKG --> DIRECTIVES["Layer 2: Static AI Policy Bundle (robots.txt / well-known / IDE ignore / HTTP headers)"]
  PKG --> VERIFY["Fail-Closed Integrity Gate (Verify manifest.sig + Per-File SHA-256)"]
  VERIFY -->|"Valid"| DEPLOY["Target Runtime Validation (PHP 8.1-8.5 Ubuntu / Windows)"]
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

### 5.3 Static Anti-Nulling, Anti-Tamper & Secret-Leak Scanner (`internal/aipolicy/antinull.go`)

WALLPHP includes a deterministic, **purely static** scanner (`internal/aipolicy/antinull.go`) that inspects source files, staged builds, and imported packages **without ever executing untrusted PHP code**:

| Rule ID | Category | Detection Target (Exact Code Parity) | Default Severity |
|---|---|---|---|
| `AN-001` | Null-byte payload | Embedded `\x00` bytes inside text PHP/source files (`.php`, `.phtml`, `.inc`, `.js`, `.ts`, `.json`) — automatically skipping the binary payload after `__halt_compiler();` in verified `WPHP01`/`WPHP02` artifacts | **Error (Block)** |
| `AN-002` | Obfuscated dynamic execution | Chained dynamic execution stubs used in nulled backdoors: `eval(base64_decode(...))`, `eval(gzinflate(...))`, `eval(gzuncompress(...))`, `eval(str_rot13(...))`, `assert(base64_decode(...))` | **Error (Block)** |
| `AN-003` | Nulled / license-bypass markers | Explicit nulled distribution or bypass markers (`nulled by`, `license bypassed`, `cracked by`, `return true; // bypass license`) | **Error (Block)** |
| `AN-004` | Runtime hook tampering | Dangerous PHP runtime function-tampering calls (`runkit_function_redefine`, `runkit7_function_redefine`, `uopz_set_return`, `uopz_set_hook`, `override_function`) | **Error (Block)** |
| `AN-005` | Missing static AI protection files | Absent mandatory static AI opt-out artifacts (`robots.txt`, `.well-known/ai.txt`, `.well-known/ai.json`, `.well-known/tdmrep.json`, `.aiignore`) when AI directive verification is enabled | **Warning / Gate** |
| `AN-006` | Reverse-engineering surface / debug exposure | Exposed frontend source maps (`.js.map`, `.css.map`, `.ts.map`) or production PHP introspection calls (`phpinfo(`, `xdebug_`, `vld_`, `opcache_get_status(`) | **Warning / Error** |
| `AN-007` | Leaked private keys & live secrets | Private PEM keys (`BEGIN ... PRIVATE KEY`), 64-hex `WALLPHP_*` master/signing secrets, GitHub PATs (`ghp_`, `github_pat_`), AWS access keys (`AKIA...`), and live Stripe keys (`sk_live_`) — values always redacted | **Error (Block)** |

**Scanner Operational Safety:**
- Runs with strict per-file byte limits, total scan size caps, path canonicalization, and symlink-escape rejection (per [Threat Model](THREAT-MODEL.md) and `.agents/rules/security.md`).
- Never logs or echoes raw secret values or full source snippets into telemetry or external logs.
- Every finding records `{rule_id, file_path, line, severity, summary}`.

### 5.4 Server-Side Authorization Boundary

Client-side or offline Ed25519 entitlement verification deters casual license copying and detects local tampering, but because an attacker with root privileges on a self-hosted server controls the execution environment, **any business-critical entitlement or metered capability that cannot tolerate local patching MUST enforce authorization server-side** via the Go Owner API (`cmd/wallphp-api`).

---

## 6. Layer 4: First-Party WALLPHP Native Bytecode Engine (`WPHP02` / `WPHP01`)

Under [ADR-0003](../07-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md) and [ADR-0004](../07-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md), WALLPHP owns its complete, 100% first-party native PHP protection stack — requiring **zero third-party PHPcube or ionCube licenses**:

### 6.1 `WPHP02` Native Binary Zend Bytecode Engine (Primary)

- **Format & Cryptography (`native/wallphp-crypto-rs`):** Zero-external-crate Rust static library & `wallphp-encoder` CLI backed by vetted OpenSSL 3 `libcrypto`: RFC 8032 **Ed25519** verify-before-decrypt, RFC 5869 **HKDF-SHA256** per-file key derivation (`WALLPHP-NATIVE-V1|<product>|<rel_path>`), NIST **AES-256-GCM** with header/policy AAD, `FLAG_BYTECODE_PAYLOAD` (`1 << 4`), built-in expiry, exact/wildcard domain lock, path relocation binding, and immediate `OPENSSL_cleanse` RAM wiping.
- **Zero-Source Binary Payload (`WPHPBC02`):** Precompiles PHP source via Zend's native parser (`wallphp_loader_compile_bytecode`) into a bounds-checked, depth-limited, ABI-pinned (`ZEND_MODULE_API_NO`) binary Zend AST-bytecode stream with **all comments, docblocks, and PHP source text removed**.
- **Native Runtime Loader (`native/wallphp-zend-ext` → `wallphp_loader.so`):** Hooks `zend_compile_file` + `zend_ast_process` to deserialize `WPHPBC02` directly into `CG(ast_arena)` -> `zend_compile_top_stmt()` -> native `zend_op_array*` (zero userland `eval()`, zero temp files, OPcache compatible, verified across PHP 8.1, 8.2, 8.3, 8.4, and 8.5).
- **Runtime Hardening:** `wallphp.disable_core_dumps=1` (`prctl(PR_SET_DUMPABLE, 0)` + `RLIMIT_CORE=0`), zero-downtime multi-key keyring rotation (`wallphp.key_file` + `wallphp_native_peek_key_id`), `wallphp.hide_error_paths=1`, and `wallphp.strict_runtime=1` blocking 10 introspection modules (`xdebug`, `vld`, `uopz`, `runkit7`, `runkit`, `spx`, `xhprof`, `tideways_xhprof`, `pcov`, `zend_test`), `phpdbg` SAPI, and Linux `TracerPid > 0`.

### 6.2 `WPHP01` Portable Native Mode & `WALLPHP-ENV-V1` Shared-Host Fallback

- **`WPHP01` Native Mode:** Seals comment-stripped (`--strip-comments`) PHP source inside the same authenticated `WPHP01` binary frame for cross-PHP-minor deployments when a single build artifact must run across different PHP minors (each running its matching `wallphp_loader.so`).
- **`WALLPHP-ENV-V1` Portable Envelope:** Zero-extension shared-host fallback (`openssl` + `sodium`) for restricted cPanel/Hostinger accounts prohibiting custom `.so` extensions.
- **Optional Legacy External Adapters:** Any customer-licensed external encoder adapter remains strictly optional and isolated behind allowlisted argument-array process invocations; WALLPHP never bundles, emulates, or bypasses third-party vendor binaries.

### 6.3 Framework-Aware Selective Encoding

Per [Protection Pipeline](../02-encryption/PROTECTION-PIPELINE.md), do **not** encode every file in a Laravel or Composer application blindly. Encode proprietary business logic (`app/Domain/**`, `app/Services/**`, `app/Http/Controllers/**`) while keeping entrypoints (`public/index.php`, `artisan`), `composer.json`/`composer.lock`, `config/`, `database/migrations/`, Blade views, and `vendor/` readable unless verified by exact target runtime tests.

---

## 7. Compliance vs. Threat Reality Matrix

| Actor / Scenario | What Static AI Directives Do | What Anti-Nulling (`AN-001`–`AN-007`) & Signed Manifests Do | What First-Party `WPHP02` Bytecode Engine Does | Residual Risk / Honest Limit |
|---|---|---|---|---|
| **Compliant AI Crawler / Foundation-Model Trainer** (honoring `__usage_ai-training`, `Content-Usage`, `ai.txt`, `tdmrep.json`) | Signals binding opt-out / EU DSM Art. 4(3) reservation; crawler skips indexing/training. | Ensures downloadable packages carry intact policy files and verified hashes (`AN-005`). | Prevents raw PHP source from being served as plaintext even if misconfigured. | Does not stop non-compliant crawlers that ignore policy headers/files. |
| **Compliant AI IDE / Coding Agent** (honoring `.aiignore`, `.cursorignore`, `.claudeignore`, etc.) | Excludes protected builds, manifests, keys, licenses, and proprietary dirs from prompt context. | Prevents leaked secrets (`AN-007`) or nulled artifacts (`AN-001`–`AN-004`) from shipping. | Encoded `WPHP02` files are encrypted binary bytecode; no source readable in editor tabs. | Non-compliant tools or manual copy/paste by a user bypass IDE ignore lists. |
| **Casual Tamperer / "Nuller" Redistributing Cracked ZIP** | N/A (malicious actor ignores opt-out directives). | **High effectiveness:** Fail-closed Ed25519 `manifest.sig` + SHA-256 verification and `AN-001`–`AN-007` detect stripped signatures, patched stubs, null-byte payloads, and injected `eval`/`base64_decode` backdoors. | Fails closed on 1-bit tamper (Ed25519), wrong key (AES-GCM), path relocation, expired timestamp, or mismatched domain; zero PHP source on disk or in decrypted RAM payload. | An attacker who replaces the `wallphp_loader.so` binary and public key on an untrusted host can bypass purely local verification. |
| **Non-Compliant Automated Web Scraper** | Establishes legal/contractual record of non-consent (e.g., EU TDM reservation), not a physical HTTP block. | Protects artifact integrity at rest and in transit. | Prevents source disclosure if encoded files execute server-side properly. | Must pair with server-side auth, deny-by-default web root isolation, WAF, and rate limiting. |
| **Privileged Host Administrator (Root / Kernel Control)** | Policy/contractual boundary only. | Detects offline file tampering unless admin replaces verifier and pinned public key. | Eliminates PHP source on disk & in RAM, disables core dumps (`PR_SET_DUMPABLE=0`), blocks debuggers/introspection extensions, wipes RAM with `OPENSSL_cleanse`. | **Cannot be eliminated locally:** A `root` admin controlling the OS kernel or PHP process memory can still inspect compiled Zend opcodes. Keep critical authorization server-side. |

---

## 8. Verification, Testing, and Security Gates

All controls in this specification must be backed by repeatable tests before release (see [Test Strategy](../05-testing/TEST-STRATEGY.md) and `.agents/rules/testing.md`):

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
