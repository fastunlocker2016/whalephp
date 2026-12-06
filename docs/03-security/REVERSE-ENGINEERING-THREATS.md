# Reverse-Engineering, Decoding & Anti-Tamper Defense-in-Depth Plan

This is a defensive threat-analysis and hardening specification, not a guide to decoding or bypassing third-party products.

## 1. Fundamental Security Reality (Honesty Invariant)

Protected programs must eventually execute on a CPU or interpreter. Runtime components process protected instructions or opcodes in memory, and a privileged host administrator (root/SYSTEM) with control over the host OS can attach debuggers, dump memory, substitute binaries/extensions, or inspect execution behavior. Client-side-only authorization is always exposed to local tampering.

Accordingly, per `AGENTS.md` and `docs/03-security/THREAT-MODEL.md`:
- **WALLPHP must never claim** that software is "impossible to reverse-engineer", "100% unbreakable", "100% undetectable by AI", or immune to inspection by a privileged host administrator.
- **WALLPHP must never implement** decoding, deobfuscation, or license bypass of third-party encoders or software.
- **WALLPHP's goal is defense-in-depth:** keep true secrets server-side where attackers lack host control, and systematically raise static, dynamic, cryptographic, runtime, and legal reverse-engineering cost across seven coordinated layers.

---

## 2. Threat Classes

| Threat Class | Attack Surface | Concrete Examples |
|---|---|---|
| **Static metadata & symbol leakage** | Desktop Go/Wails binaries, frontend bundles, PHP headers | DWARF debug tables, unstripped Go symbol/file paths, Vite `.js.map`/`.css.map` source maps, verbose error traces, internal comments |
| **Static source & bytecode recovery** | Distributed PHP files & packages | Reversible source-only obfuscators, unencoded proprietary PHP services, exposed `.env`/backup/debug files |
| **Runtime observation & opcode dumping** | PHP runtime & desktop process memory | Active `xdebug`, `vld` (Vulcan Logic Dumper), `phpdbg`, `spx`, `tideways`/`xhprof`, `gdb`/`strace`/memory dumps |
| **Runtime hooking & function redefinition** | PHP Zend engine & OS libraries | `uopz_set_return`, `uopz_set_hook`, `runkit7_function_redefine`, `override_function`, substituted `php.ini` or unverified loader `.so`/`.dll` |
| **Nulling, binary patching & manifest stripping** | License checks & release archives | Patched license validators, stripped signatures, injected `eval(base64_decode(...))` stubs, embedded NUL-byte payloads, extra unauthorized files |
| **License & key abuse** | Entitlements & signing keys | Client-embedded private keys, replay attacks, clock rollback, shared keys without activation limits, unrevoked refunded licenses |
| **Build & supply-chain leakage** | CI artifacts, logs, databases, workspaces | Leftover temp workspaces, plaintext source in SQLite/logs/telemetry, unverified third-party plugins, compromised vendor binaries |

---

## 3. Seven-Layer Anti-Reverse-Engineering Architecture

```mermaid
flowchart TD
  L1["Layer 1: Server-Side Crown-Jewel Isolation (Owner API · HSM · Offline Keys)"] --> L2["Layer 2: Hardened Go, Rust & Frontend Release Builds (-trimpath -s -w · No Source Maps · Signed)"]
  L2 --> L3["Layer 3: First-Party Native Binary Bytecode Engine (WPHP02 / WPHPBC02 Rust + wallphp_loader.so)"]
  L3 --> L4["Layer 4: Ed25519 Manifest Integrity & Anti-Nulling / Secret-Leak Scanner (AN-001 to AN-007)"]
  L4 --> L5["Layer 5: OS Core-Dump Disable, Key Rotation & Debugger/Introspection Blocks (10 Modules + phpdbg + TracerPid)"]
  L5 --> L6["Layer 6: Isolated Build Workspaces, 0600 Vault & Zero-Leakage Storage/Logging"]
  L6 --> L7["Layer 7: Static AI Opt-Out Directives, Legal EULA Deterrence & Incident Response"]
```

### Layer 1 — Server-Side Crown-Jewel Isolation (Strongest Control)
- Keep irreversible high-value business logic, billing webhook verification, license issuance, entitlement decisions, and Ed25519 private signing keys strictly inside the authenticated Go Owner API (`cmd/wallphp-api`) or offline HSM/KMS custody.
- Desktop binaries (`cmd/wallphp`, `cmd/wallphp-cli`) embed **public verification keys only** (keyed by `kid` for seamless rotation) and never hold private keys or webhook secrets.
- Recommend the same architecture to WALLPHP customers: move crown-jewel SaaS logic behind authenticated APIs when threat models involve untrusted self-hosted administrators.

### Layer 2 — Hardened Go, Rust & Frontend Release Builds (WALLPHP's Own Software)
- **Go binary hardening (`Makefile` & `.github/workflows/ci.yml`):** Compile release binaries (`wallphp`, `wallphp-cli`, `wallphp-api`) with:
  - `-trimpath` to remove absolute build-machine filesystem paths from binaries and panic traces.
  - `-buildvcs=false` to omit build-host VCS metadata from release artifacts.
  - `-ldflags="-s -w"` to strip Go symbol tables and DWARF debug information.
- **Native Rust & C Loader hardening (`native/wallphp-crypto-rs`, `native/wallphp-zend-ext`):**
  - Zero third-party `crates.io` supply-chain dependencies; OpenSSL 3 `libcrypto` vetted primitives only.
  - `-ffunction-sections -fdata-sections -Wl,--gc-sections` + `strip --strip-unneeded` on compiled `wallphp_loader.so` modules.
- **Frontend asset hardening (`frontend/vite.config.ts`):**
  - Strictly enforce `build.sourcemap: false` so production builds never ship `.js.map` or `.css.map` files.
  - Keep all security, licensing, cryptographic verification, and policy enforcement in Go/Rust services; the Svelte UI is strictly presentational.
- **Binary authenticity & anti-tamper:** Publish SHA-256 release digests (`checksums.sha256`), sign Windows installers/binaries when Authenticode certificates are provisioned, and verify Ed25519-signed update manifests before installing updates.

### Layer 3 — First-Party Native Binary Bytecode Engine (`WPHP02` / `WPHP01`, `ADR-0003` & `ADR-0004`)
- Replace reversible source-only PHP obfuscators with WALLPHP's own proprietary native protection engine (zero third-party PHPcube/ionCube licenses required):
  - **`WPHP02` Native Binary Zend Bytecode (`WPHPBC02`):** Precompiles PHP through Zend's native parser (`wallphp_loader_compile_bytecode`) into an ABI-pinned binary Zend AST-bytecode stream stripping **all** comments, docblocks, and PHP source text, sealed with HKDF-SHA256 + AES-256-GCM + Ed25519 (`FLAG_BYTECODE_PAYLOAD = 1 << 4`), and executed directly in RAM via `zend_compile_file` + `zend_ast_process` -> `zend_compile_top_stmt` -> native `zend_op_array*` with **zero PHP source text on disk or in RAM**, zero userland `eval()`, and immediate `OPENSSL_cleanse` wiping.
  - **`WPHP01` Native Stripped-Source Mode:** Comment/docblock-stripped (`--strip-comments`) authenticated container for single-artifact cross-PHP-minor deployments.
  - **`WALLPHP-ENV-V1` Portable Envelope:** Zero-extension shared-host fallback where custom `.so` extensions are prohibited.
- Apply Laravel-aware selective encoding (`DefaultLaravelPolicy()`): protect proprietary services/domain logic while preserving required readable entrypoints, config, migrations, and `vendor/`.

### Layer 4 — Cryptographic Integrity, Anti-Tamper & Anti-Nulling Controls (`internal/aipolicy`)
- Sign every release/build directory with RFC 8032 Ed25519 (`SignedManifest` / `manifest.sig`) pinning exact canonical relative paths, file sizes, and SHA-256 digests.
- Fail closed on missing signatures, invalid signatures, wrong/revoked `kid`, modified bytes, missing files, symlinks, or unexpected injected files.
- Enforce static non-executing anti-nulling, RE-surface & secret-leak rules (`AN-001`–`AN-007`):
  - `AN-001`: Embedded NUL byte (`0x00`) inside PHP/text source files (skipping authenticated `WPHP01`/`WPHP02` binary tails after `__halt_compiler();`).
  - `AN-002`: Suspicious obfuscated dynamic execution chains (`eval`/`assert` with `base64_decode`/`gzinflate`/`str_rot13`).
  - `AN-003`: Explicit nulled/license-bypass distribution markers.
  - `AN-004`: Dangerous PHP runtime hook tampering (`runkit_function_redefine`, `runkit7_function_redefine`, `uopz_set_return`, `uopz_set_hook`, `override_function`).
  - `AN-005`: Missing static AI protection files (`robots.txt`, `ai.txt`, `ai.json`, `tdmrep.json`, `.aiignore`).
  - `AN-006`: Reverse-engineering surface / debug exposure (`.js.map`/`.css.map`/`.ts.map` source maps, `phpinfo()`, `xdebug_*`, `vld_*`, `opcache_get_status()` calls).
  - `AN-007`: Leaked private keys (PEM), 64-hex `WALLPHP_*` secrets, GitHub PATs, AWS keys, and live Stripe tokens (always redacted in findings).

### Layer 5 — Runtime Environment Hardening, Core-Dump Disable & Multi-Key Rotation
- **`wallphp_loader.so` kernel & runtime defenses:**
  - `wallphp.disable_core_dumps=1` invokes `prctl(PR_SET_DUMPABLE, 0)` on Linux and `setrlimit(RLIMIT_CORE, 0)` on POSIX at `MINIT` to block core-dump RAM leakage and non-root `ptrace` attachment.
  - `wallphp.strict_runtime=1` blocks execution fail-closed if any of 10 introspection modules (`xdebug`, `vld`, `uopz`, `runkit7`, `runkit`, `spx`, `xhprof`, `tideways_xhprof`, `pcov`, `zend_test`), the `phpdbg` SAPI, or an attached Linux debugger (`TracerPid > 0`) is present.
  - `wallphp.key_file` (`chmod 0600`, strictly outside webroot) + `wallphp_native_peek_key_id` enable zero-downtime multi-key rotation (`key.<id>.master` / `key.<id>.public`).
  - `wallphp.hide_error_paths=1` redacts server filesystem paths in compile-error messages.
- `internal/runtimephp` also warns during desktop preflight whenever introspection extensions are detected, while tracking CLI and Web/FPM SAPIs independently.

### Layer 6 — Build Pipeline & Artifact Leakage Prevention
- Build into fresh, isolated temporary workspaces and clean them up deterministically; never mutate the original source tree.
- Never persist customer PHP source code, private keys, or vendor credentials in SQLite, MySQL, routine logs, crash dumps, or telemetry.
- Redact tokens, keys, passwords, and DSNs from all diagnostics (`internal/privacy/redact.go`).
- Enforce CI hygiene checks rejecting committed `.so`, `.dll`, `.dylib`, `.exe`, `.pem`, `.key`, `.db`, and vendor binaries.

### Layer 7 — Static AI Opt-Out, Legal Deterrence & Incident Response
- Ship deterministic static AI opt-out declarations (`robots.txt` with Oct 30, 2026 IETF `__usage_ai-training` + 15 AI crawlers, `Content-Usage: train-ai=n, ai-use=n`, `X-Robots-Tag: noai, noimageai, noindex`, `/.well-known/ai.txt`, `/.well-known/ai.json`, `/.well-known/tdmrep.json`, and 6 IDE ignore files) governing compliant AI crawlers and coding agents.
- Pair technical controls with explicit EULA/Terms anti-reverse-engineering and anti-nulling clauses.
- Maintain incident response readiness: vulnerability disclosure contact, affected-version inventory, Ed25519 key rotation/revocation, license suspension on refund/chargeback/abuse, minimum safe loader version policies, and migration advisories — while preserving audit logs without collecting customer source.