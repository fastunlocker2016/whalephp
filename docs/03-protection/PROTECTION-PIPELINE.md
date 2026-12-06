# WALLPHP Protection Pipeline (`WPHP02` Binary Bytecode · `WPHP01` Native · `WALLPHP-ENV-V1`)

## Input modes
One PHP file; multiple selected files (drag-and-drop or OS dialog); text manifest; entire project folder; hardened ZIP archive; generated Code Studio project (`Laravel 13` / `Pure Modern PHP`); or CLI/CI invocation. Every run shows included/excluded counts and a dry-run plan before writing to a fresh isolated output directory.

## Pipeline
```mermaid
flowchart TD
  SOURCE["Files / Folder / ZIP / Code Studio Output"] --> INGEST["Safe ingest and hardened ZIP validation"]
  INGEST --> SCAN["Bounded inventory, classification & SHA-256 baseline"]
  SCAN --> POLICY["Protection policy & exclusions (DefaultLaravelPolicy / Standalone)"]
  POLICY --> PREFLIGHT["Local PHP ABI, wallphp_loader & runtime preflight"]
  PREFLIGHT --> WORKSPACE["Fresh isolated workspace (source read-only)"]
  WORKSPACE --> BC["Automated Zend Bytecode Compiler (wallphp_loader_compile_bytecode -> WPHPBC02)"]
  BC --> ADAPTER["Rust wallphp-encoder --bytecode (WPHP02) or WPHP01 / WALLPHP-ENV-V1 Fallback"]
  ADAPTER --> VERIFY["Output integrity, AN-001..AN-007 anti-nulling & zero-plaintext/zero-source checks"]
  VERIFY --> RUNTIME["Live PHP CLI + HTTP server + OPcache + 6-vector fail-closed tamper tests"]
  RUNTIME --> PACKAGE["Ed25519 manifest, SHA-256 checksums, 0600 key vault & verified ZIP"]
  PACKAGE --> REPORT["Build report and honest compatibility audit record"]
```

## Primary Engine: WALLPHP Native Engine (`WPHP02` Binary Bytecode & `WPHP01` Native — Rust Core + PHP Zend Extension)

`wallphp-native` (`native/wallphp-crypto-rs` + `native/wallphp-zend-ext` + `internal/nativeengine`) is WALLPHP's **100% first-party, proprietary PHP bytecode compiler, cryptographic encoder, and native Zend runtime loader** (see [ADR-0003](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md) and [ADR-0004](../11-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md)). It requires **zero PHPcube or ionCube licenses**.

### Exact Authenticated Binary Frame Wire Format (`WPHP01` / `WPHP02` — Verified Against `format.rs`)

Every protected `.php` file starts with an optional fail-closed PHP guard prefix (executed ONLY if `wallphp_loader` is absent) ending in `__halt_compiler();\n`, followed immediately by the little-endian binary frame:

| Offset / Order | Field | Size | Encoding / Role |
|---|---|---|---|
| 0 (optional) | `guard_prefix` | `265 bytes` | Fail-closed PHP message + `exit(1)` / HTTP `500` + `__halt_compiler();\n` (bypassed when `wallphp_loader` intercepts `zend_compile_file`) |
| 1 | `magic` | `6 bytes` | Fixed ASCII sentinel `WPHP01` (header magic shared across `WPHP01` source & `WPHP02` bytecode payloads) |
| 2 | `version` | `2 bytes` | Little-endian `uint16` (`1`) |
| 3 | `flags` | `4 bytes` | Little-endian `uint32` bitmask: `1<<0` `STRICT_RUNTIME`, `1<<1` `DOMAIN_BOUND`, `1<<2` `TIME_LIMITED`, `1<<3` `COMMENTS_STRIPPED`, **`1<<4` `BYTECODE_PAYLOAD` (`WPHP02` mode)** |
| 4 | `min_php_version_id` | `4 bytes` | Little-endian `uint32` minimum `PHP_VERSION_ID` (e.g., `70400` / `80100`) |
| 5 | `max_php_version_id` | `4 bytes` | Little-endian `uint32` maximum `PHP_VERSION_ID` (e.g., `89999`) |
| 6 | `issued_at_unix` | `8 bytes` | Little-endian `int64` UTC Unix timestamp of sealing |
| 7 | `expires_at_unix` | `8 bytes` | Little-endian `int64` UTC Unix expiry (`0` = no expiry) |
| 8 | `key_id` | `2 + N` bytes | Little-endian `uint16` length (`<= 128`) + UTF-8 key ID (enables zero-downtime `wallphp.key_file` keyring rotation via `wallphp_native_peek_key_id`) |
| 9 | `product_id` | `2 + N` bytes | Little-endian `uint16` length (`<= 128`) + UTF-8 product ID |
| 10 | `rel_path` | `2 + N` bytes | Little-endian `uint16` length (`<= 512`) + normalized POSIX relative path (prevents cross-file swapping/relocation) |
| 11 | `allowed_domain` | `2 + N` bytes | Little-endian `uint16` length (`<= 255`) + comma-separated exact or `*.suffix` domain lock |
| — | *AAD boundary* | — | Bytes `[magic .. end of allowed_domain]` are authenticated as NIST AES-256-GCM AAD |
| 12 | `nonce` | `12 bytes` | Fresh CSPRNG 96-bit AES-256-GCM nonce **and** RFC 5869 HKDF-SHA256 salt (`file_key = HKDF-SHA256(master_key, salt=nonce, info="WALLPHP-NATIVE-V1\|" \|\| product_id \|\| "\|" \|\| rel_path)`) |
| 13 | `tag` | `16 bytes` | 128-bit NIST SP 800-38D AES-256-GCM authentication tag |
| 14 | `ciphertext_len` | `4 bytes` | Little-endian `uint32` (`1 .. 16 MiB`) |
| 15 | `ciphertext` | `ciphertext_len` | AES-256-GCM encrypted payload: binary **`WPHPBC02` Zend AST-bytecode** when `FLAG_BYTECODE_PAYLOAD` is set (`WPHP02`), or comment-stripped PHP bytes in `WPHP01` mode |
| 16 (trailing) | `signature` | `64 bytes` | RFC 8032 **Ed25519** signature over the complete frame `[magic .. end of ciphertext]` — verified **fail-closed before decryption** |

### Binary Zend AST-Bytecode Payload (`WPHPBC02` — Inside `WPHP02` Ciphertext)

When `FLAG_BYTECODE_PAYLOAD` (`1 << 4`) is set, the encrypted ciphertext contains a compact, bounds-checked, little-endian **`WPHPBC02`** binary Zend AST stream with **zero PHP source text, zero comments, and zero docblocks**:

| Field | Size | Role |
|---|---|---|
| `bc_magic` | `8 bytes` | Fixed ASCII sentinel `WPHPBC02` |
| `zend_module_api_no` | `4 bytes` (LE) | Exact `ZEND_MODULE_API_NO` (`20210902` PHP 8.1, `20220829` PHP 8.2, `20230831` PHP 8.3, `20240924` PHP 8.4, `20250925` PHP 8.5); fails closed on ABI mismatch |
| `php_version_id` | `4 bytes` (LE) | Compiler `PHP_VERSION_ID` |
| `bc_flags` | `4 bytes` (LE) | Reserved (`0`) |
| `ast_nodes` | variable | Depth-limited (`<= 512`) and node-capped (`<= 200,000`) recursive tagged binary stream (`0=NULL`, `1=ZVAL`, `2=CONSTANT`, `3=LIST`, `4=DECL` with `doc_comment=NULL`, `5=NORMAL` `0..5` children + PHP 8.5 `zend_ast_fcc` support) |

### Automated `WPHP02` Bytecode Sealing & Zero-Source In-RAM Execution Flow

```mermaid
sequenceDiagram
  autonumber
  participant AUTO as Go Auto-Encrypt / nativeengine
  participant PHPB as Local PHP + wallphp_loader.so
  participant ENC as Rust Encoder (wallphp-encoder --bytecode)
  participant DISK as Protected WPHP02 Artifact
  participant EXT as C Zend Extension (wallphp_loader.so)
  participant CORE as Rust Crypto Core (libwallphp_crypto.a)
  participant ZEND as PHP Zend Compiler & OPcache

  Note over AUTO,DISK: Phase A — Automated Build Host (Zero Vendor Licenses)
  AUTO->>PHPB: Invoke wallphp_loader_compile_bytecode(src.php)
  PHPB->>PHPB: Parse via Zend, intercept CG(ast) via zend_ast_process, strip docblocks & serialize WPHPBC02
  PHPB-->>AUTO: Binary WPHPBC02 bytecode stream (zero PHP source text)
  AUTO->>ENC: wallphp-encoder encrypt --bytecode (master key & Ed25519 seed via env only)
  ENC->>ENC: HKDF-SHA256 per-file key + AES-256-GCM (AAD=header) + Ed25519 signature + FLAG_BYTECODE_PAYLOAD
  ENC->>DISK: Write fail-closed PHP guard + __halt_compiler() + encrypted WPHP02 frame

  Note over DISK,ZEND: Phase B — Live PHP Server (CLI / php -S / PHP-FPM / Apache)
  ZEND->>EXT: zend_compile_file(file_handle)
  EXT->>DISK: Peek first 512 bytes for WPHP01 magic (unprotected PHP passes through untouched)
  EXT->>CORE: wallphp_native_peek_key_id() -> resolve matching key.<id>.master/public from 0600 wallphp.key_file
  EXT->>CORE: wallphp_native_open_payload(bytes, keys, PHP_VERSION_ID, now, HTTP_HOST, fs_path)
  CORE->>CORE: Verify Ed25519 BEFORE decrypt -> check PHP bounds, expiry, domain lock, path suffix -> decrypt AES-256-GCM
  CORE-->>EXT: Return decrypted WPHPBC02 bytecode + out_flags (FLAG_BYTECODE_PAYLOAD)
  EXT->>EXT: If STRICT_RUNTIME: block xdebug, vld, uopz, runkit7, spx, xhprof, pcov, zend_test, phpdbg, TracerPid > 0
  EXT->>ZEND: Arm zend_ast_process hook -> zend_compile_string("<?php ;") -> deserialize WPHPBC02 into CG(ast_arena)
  EXT->>CORE: Immediately scrub WPHPBC02 RAM via wallphp_native_free_buffer() (OPENSSL_cleanse)
  ZEND-->>ZEND: zend_compile_top_stmt(CG(ast)) + pass_two() -> native zend_op_array* (OPcache & real __FILE__/__DIR__)
```

### 6 Mandatory Fail-Closed Native Security Vectors (Live Tested Across PHP 8.1–8.5)

| Vector ID | Mutation / Fault Injected | Failing Gate | Required Result |
|---|---|---|---|
| `no_loader_guard` | Run protected `.php` without `wallphp_loader.so` | Embedded PHP guard prefix (`__halt_compiler()`) | Fail closed (non-zero CLI exit / HTTP 500), zero source leaked |
| `tamper_ciphertext_flip` | Flip 1 bit in encrypted ciphertext | RFC 8032 Ed25519 verify-before-decrypt | Fail closed (`E_COMPILE_ERROR`) |
| `wrong_decryption_key` | Supply a different valid 32-byte master key | HKDF-SHA256 + NIST AES-256-GCM tag authentication | Fail closed (`E_COMPILE_ERROR`) |
| `relocated_file_path_binding` | Move protected file to a different relative path | Signed `rel_path` suffix binding check | Fail closed (`E_COMPILE_ERROR`) |
| `expired_license_reject` | Run artifact whose `expires_at_unix` is in the past | Signed Unix epoch expiry check | Fail closed (`E_COMPILE_ERROR`) |
| `unauthorized_domain_http_500` | Send live HTTP request with mismatched `Host:` header | Signed `allowed_domain` check against `$_SERVER['HTTP_HOST']` | Fail closed (HTTP 500) |

## Secondary Engine: WALLPHP Portable Envelope (`WALLPHP-ENV-V1` — Zero-Extension Shared-Host Fallback)

`WALLPHP-ENV-V1` (`internal/protection/envelope.go`) is WALLPHP's zero-extension fallback for restricted shared hosting (such as cPanel or Hostinger accounts where installing a custom `.so` PHP extension is not permitted). It uses reviewed NIST AES-256-GCM authenticated encryption and RFC 8032 Ed25519 digital signatures via PHP's standard `sodium` and `openssl` extensions.

### Binary Frame Layout (`WPHP\x01`)

| Field | Size | Encoding / Role |
|---|---|---|
| `magic` | `5 bytes` | Fixed ASCII + version sentinel `WPHP\x01` |
| `version` | `1 byte` | Wire format version `0x01` |
| `keyIDLen` | `2 bytes` | Big-endian `uint16` (`1..128` bytes) |
| `aadLen` | `2 bytes` | Big-endian `uint16` (`1..2048` bytes) |
| `cipherLen` | `4 bytes` | Big-endian `uint32` ciphertext byte length |
| `keyID` | `keyIDLen` | Signing key identifier (`header` = first `14 + keyIDLen` bytes) |
| `aad` | `aadLen` | Canonical binding `wallphp.envelope.v1\|<rel_path>\|<product_id>` |
| `nonce` | `12 bytes` | Fresh CSPRNG 96-bit AES-256-GCM nonce |
| `tag` | `16 bytes` | 128-bit AES-256-GCM authentication tag |
| `signature` | `64 bytes` | RFC 8032 Ed25519 signature over `"wallphp.envelope.sig.v1\n" \|\| header \|\| aad \|\| nonce \|\| tag \|\| ciphertext` |
| `ciphertext` | `cipherLen` | AES-256-GCM sealed PHP payload (zero plaintext in stub) |

### 4 Mandatory Fail-Closed Tamper Vectors (`WALLPHP-ENV-V1`)

| Vector ID | Mutation / Fault Injected | Failing Gate | Required Result |
|---|---|---|---|
| `tamper_ciphertext_flip` | Flip 1 bit in sealed envelope ciphertext | RFC 8032 Ed25519 signature check (before decrypt) | Fail closed (non-zero CLI exit / HTTP 500) |
| `wrong_decryption_key` | Supply a distinct valid 32-byte AES-256 key | NIST AES-256-GCM authentication tag verification | Fail closed (non-zero CLI exit / HTTP 500) |
| `missing_runtime_key` | Unset or blank `WALLPHP_ENVELOPE_KEY` | Runtime key loader pre-decrypt check | Fail closed (non-zero CLI exit / HTTP 500) |
| `cross_file_aad_swap` | Copy valid sealed envelope from file A into file B | Canonical `realpath` vs signed `path\|product` AAD check | Fail closed (non-zero CLI exit / HTTP 500) |

### Explicit Honest Security Boundary
- **WALLPHP Native Bytecode Engine (`WPHP02` / `WPHPBC02`):** Eliminates PHP source text both on disk **and** inside the decrypted runtime payload; injects precompiled binary Zend AST directly into `CG(ast_arena)` -> native `zend_op_array*` with zero userland `eval()`, zero temp files, OS core-dump disable (`PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`), multi-key rotation, and `OPENSSL_cleanse` wiping. Bound to exact target PHP `ZEND_MODULE_API_NO` (CI-verified on Linux x86_64 NTS PHP 8.1, 8.2, 8.3, 8.4, and 8.5).
- **WALLPHP Native Source Engine (`WPHP01`):** Comment-stripped AES-256-GCM + Ed25519 protected frame portable across PHP minors when a single build artifact must target multiple PHP minor versions (requires matching `wallphp_loader` on each server).
- **WALLPHP Portable Envelope (`WALLPHP-ENV-V1`):** Zero-extension shared-host fallback with confidentiality at rest, Ed25519 verify-before-decrypt, and `sodium_memzero()` scrubbing in userland PHP.
- **No PHP protection engine** can physically stop a privileged `root` host administrator inspecting live process RAM or instrumenting the OS kernel. WALLPHP raises attack cost, enforces policy/licensing, and fails closed on tampering; it never promises 100% security or unverified PHP compatibility.

## Filesystem/archive safety
Source read-only; never execute during scan. Reject traversal, absolute/drive/UNC paths, symlink escapes, duplicate normalized paths, and unsupported special files. Enforce file count, total/per-file size, nesting, path length, and compression-ratio limits. Reject encrypted ZIPs unless an approved password flow exists. Never extract over an existing project.

## Laravel policy
Do not encode every Laravel file blindly. Under `DefaultLaravelPolicy()`, keep public entrypoints (`public/index.php`, `artisan`), `bootstrap/**`, `config/**`, `database/migrations/**`, `database/seeders/**`, Composer metadata (`composer.json`, `composer.lock`), `.env.example`, Blade views (`*.blade.php`, `resources/views/**`), and routes (`ProtectRoutes=false`) intentionally readable, while protecting proprietary business logic (`app/Domain/**`, `app/Services/**`, `app/Http/Controllers/**`, `app/Policies/**`, `app/Repositories/**`) and excluding `.git/**`, `vendor/**`, `node_modules/**`, `tests/**`, `storage/logs/**`, `storage/framework/cache/**`, and `*.map` source maps.

## Process & Anti-Nulling Controls
Invoke `wallphp-encoder` and `php` strictly with allowlisted executable paths and explicit argument arrays — never shell interpolation. Enforce explicit working directories, clean environments, bounded output, timeouts, and cancellation. Every protected artifact is audited by `internal/aipolicy` (`AN-001`..`AN-007`); for binary `WPHP01`/`WPHP02` artifacts, only the PHP guard prefix before `__halt_compiler();` is scanned for source-level patterns while the binary frame is verified cryptographically.

## Output & License Separation
Fresh output directory; preserve relative paths; never overwrite source. Emit source/output manifests, Ed25519 `manifest.sig`, `0600` key vault strictly outside webroot, compatibility report, and verified ZIP package reopened and hash-checked. WALLPHP is 100% self-contained: zero third-party PHPcube or ionCube licenses are required.