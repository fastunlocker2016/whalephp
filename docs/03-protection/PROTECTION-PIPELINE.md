# WALLPHP Protection Pipeline

## Input modes
One PHP file; multiple selected files; text manifest; entire project folder; ZIP archive; Composer/CI invocation. Show included/excluded counts and dry-run plan.

## Pipeline
~~~mermaid
flowchart TD
  SOURCE["Files / Folder / ZIP"] --> INGEST["Safe ingest and archive validation"]
  INGEST --> SCAN["Inventory, classify and hash"]
  SCAN --> POLICY["Protection policy and exclusions (DefaultLaravelPolicy)"]
  POLICY --> PREFLIGHT["Vendor/runtime/license preflight"]
  PREFLIGHT --> WORKSPACE["Fresh isolated workspace"]
  WORKSPACE --> ADAPTER["WALLPHP Native Engine (WPHP01 Rust + Zend) or WALLPHP-ENV-V1 Fallback"]
  ADAPTER --> VERIFY["Output integrity, AN-001..AN-006 anti-nulling & zero-plaintext checks"]
  VERIFY --> RUNTIME["Live PHP HTTP server + OPcache + 6-vector fail-closed tamper tests"]
  RUNTIME --> PACKAGE["Ed25519 manifest, SHA-256 checksums and verified ZIP package"]
  PACKAGE --> REPORT["Build report and honest compatibility audit record"]
~~~

## Primary Engine: WALLPHP Native Engine (`WPHP01` — Rust Core + PHP Zend Extension)

`wallphp-native` (`native/wallphp-crypto-rs` + `native/wallphp-zend-ext` + `internal/nativeengine`) is WALLPHP's **100% first-party, proprietary PHP encryption and native runtime loader engine** (see [ADR-0003](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md)). It requires **zero PHPcube or ionCube licenses**.

### `WPHP01` Protected File Structure

Every protected `.php` file consists of a fail-closed PHP guard prefix (executed ONLY if `wallphp_loader` is absent) followed by `__halt_compiler();` and the binary `WPHP01` container:

| Field | Size | Encoding / Role |
|---|---|---|
| `guard_prefix` | ~220 bytes | Fail-closed PHP message + `exit(1)` / HTTP `500` + `__halt_compiler();` (bypassed when `wallphp_loader` intercepts `zend_compile_file`) |
| `magic` | `6 bytes` | Fixed ASCII sentinel `WPHP01` |
| `version` | `1 byte` | Wire format version `0x01` |
| `flags` | `4 bytes` | Big-endian `uint32` (`bit 0 = STRICT_RUNTIME` anti-debugger / anti-introspection) |
| `min_php_id` / `max_php_id` | `4 + 4 bytes` | Big-endian `PHP_VERSION_ID` execution policy bounds (e.g. `80100`..`80599`) |
| `expires_at` | `8 bytes` | Big-endian `int64` Unix epoch expiry (`0` = no expiry) |
| `policy_fields` | length-prefixed | `product_id`, `rel_path`, `domain_lock` (exact or `*.domain` wildcard) |
| `file_salt` | `32 bytes` | Fresh CSPRNG per-file salt for RFC 5869 HKDF-SHA256 key derivation (`file_key = HKDF-SHA256(master_key, file_salt, "wallphp.native.v1.filekey\|" \|\| product_id \|\| "\|" \|\| rel_path)`) |
| `nonce` | `12 bytes` | Fresh CSPRNG 96-bit NIST AES-256-GCM nonce |
| `tag` | `16 bytes` | 128-bit NIST AES-256-GCM authentication tag (AAD = full binary header) |
| `signature` | `64 bytes` | RFC 8032 Ed25519 signature over `"wallphp.native.sig.v1\n" \|\| header \|\| file_salt \|\| nonce \|\| tag \|\| ciphertext` |
| `ciphertext` | `uint32` len | AES-256-GCM encrypted PHP source (zero plaintext bytes on disk) |

### Native Sealing & In-RAM Zend Compilation Flow

```mermaid
sequenceDiagram
  autonumber
  participant ENC as Rust Encoder (wallphp-encoder)
  participant DISK as Protected PHP Artifact (WPHP01)
  participant EXT as C Zend Extension (wallphp_loader.so)
  participant CORE as Rust Crypto Core (libwallphp_crypto.a)
  participant ZEND as PHP Zend Compiler & OPcache

  Note over ENC,DISK: Phase A — Offline Build Host (Zero Vendor Licenses)
  ENC->>ENC: Derive unique 32-byte per-file AES key via RFC 5869 HKDF-SHA256
  ENC->>ENC: Encrypt PHP source with NIST AES-256-GCM (header bound as AAD)
  ENC->>ENC: Sign full frame with offline RFC 8032 Ed25519 private key
  ENC->>DISK: Write fail-closed PHP guard + __halt_compiler() + WPHP01 binary frame

  Note over DISK,ZEND: Phase B — Live PHP Server (CLI / php -S / PHP-FPM / Apache)
  ZEND->>EXT: zend_compile_file(file_handle)
  EXT->>DISK: Peek first 512 bytes for WPHP01 magic (non-WPHP01 passes through untouched)
  EXT->>CORE: wallphp_native_open_payload(bytes, keys, PHP_VERSION_ID, now, HTTP_HOST, fs_path)
  CORE->>CORE: Verify Ed25519 signature BEFORE decrypt (fail-closed)
  CORE->>CORE: Check PHP version bounds, Unix expiry, domain lock, and path suffix binding
  CORE->>CORE: Derive per-file HKDF-SHA256 key and decrypt AES-256-GCM
  CORE-->>EXT: Return plaintext buffer (zeroize key & scratch buffers via OPENSSL_cleanse)
  EXT->>EXT: If STRICT_RUNTIME: block xdebug, vld, uopz, runkit7, spx, xhprof, TracerPid > 0
  EXT->>ZEND: Compile directly in RAM via zend_compile_string (ZERO userland eval(), real __FILE__/__DIR__)
  EXT->>CORE: wallphp_native_free_buffer() scrubs RAM via OPENSSL_cleanse
  ZEND-->>ZEND: Return native zend_op_array* (compatible with OPcache and require_once)
```

### 6 Mandatory Fail-Closed Native Security Vectors (Live Tested)

| Vector ID | Mutation / Fault Injected | Failing Gate | Required Result |
|---|---|---|---|
| `no_loader_guard` | Run protected `.php` without `wallphp_loader.so` | Embedded PHP guard prefix (`__halt_compiler()`) | Fail closed (non-zero CLI exit / HTTP 500), zero source leaked |
| `tamper_ciphertext_flip` | Flip 1 bit in `WPHP01` ciphertext | RFC 8032 Ed25519 verify-before-decrypt | Fail closed (`E_COMPILE_ERROR`) |
| `wrong_decryption_key` | Supply a different valid 32-byte master key | HKDF-SHA256 + NIST AES-256-GCM tag authentication | Fail closed (`E_COMPILE_ERROR`) |
| `relocated_file_path_binding` | Move protected file to a different relative path | Signed `rel_path` suffix binding check | Fail closed (`E_COMPILE_ERROR`) |
| `expired_license_reject` | Run artifact whose `expires_at` timestamp is in the past | Signed Unix epoch expiry check | Fail closed (`E_COMPILE_ERROR`) |
| `unauthorized_domain_http_500` | Send live HTTP request with mismatched `Host:` header | Signed `domain_lock` check against `$_SERVER['HTTP_HOST']` | Fail closed (HTTP 500) |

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
- **WALLPHP Native Engine (`wallphp-native`)** compiles decrypted PHP directly in RAM inside PHP's native Zend engine (`zend_compile_file` -> `zend_compile_string`, zero userland `eval()`, zero temporary files, `OPENSSL_cleanse` memory zeroization, anti-debugger and anti-introspection guards, domain lock, expiry, and path binding). Each target PHP minor version requires its exact ABI-matching `wallphp_loader` extension (currently CI-verified on Linux x86_64 NTS PHP 8.1, 8.2, 8.3, 8.4, and 8.5).
- **WALLPHP Portable Envelope (`sealed-envelope`)** delivers confidentiality at rest, zero plaintext on disk, Ed25519 verify-before-decrypt, and `sodium_memzero()` buffer scrubbing on shared hosts without native `.so` extensions, with the explicit trade-off that decrypted PHP executes in userland rather than a native C Zend hook.
- **No PHP protection engine** — neither WALLPHP Native Engine, nor `WALLPHP-ENV-V1`, nor commercial Zend encoders — can physically stop a privileged root/kernel host administrator inspecting live process RAM or instrumenting the OS kernel. WALLPHP raises attack cost, enforces policy/licensing, and fails closed on tampering; it never promises 100% security or unverified PHP compatibility.

## Filesystem/archive safety
Source read-only; never execute during scan. Reject traversal, absolute/drive/UNC paths, symlink escapes, duplicate normalized paths and unsupported special files. Enforce file count, total/per-file size, nesting, path length and compression-ratio limits. Reject encrypted ZIPs unless an approved password flow exists. Never extract over an existing project. Show exclusions.

## Laravel policy
Do not encode every Laravel file blindly. Framework boot depends on autoloading, reflection, configuration, package discovery, migrations and caching.

Evaluate proprietary business logic in selected services/domain logic/controllers/modules. Under `DefaultLaravelPolicy()`, keep public entrypoints (`public/index.php`, `artisan`), `bootstrap/**`, `config/**`, `database/migrations/**`, `database/seeders/**`, Composer metadata (`composer.json`, `composer.lock`), `.env.example`, Blade views (`*.blade.php`, `resources/views/**`), and routes (opt-in `ProtectRoutes=false`) intentionally readable, while excluding `.git/**`, `vendor/**`, `node_modules/**`, `tests/**`, `storage/logs/**`, `storage/framework/cache/**`, and `*.map` source maps. Test framework boot, Composer autoload, route/config cache, migrations, jobs and feature tests against protected output.

## Process & Anti-Nulling Controls
Invoke `wallphp-encoder` (and any optional legacy external encoder) strictly with allowlisted executable paths and explicit argument arrays — never shell interpolation. Enforce explicit working directories, clean environments, bounded output, timeouts, and cancellation. Every protected artifact is audited by `internal/aipolicy` (`AN-001`..`AN-006`) to confirm guard stubs were not altered or nulled; for binary `WPHP01` artifacts, only the PHP guard prefix before `__halt_compiler();` is scanned for source-level bypass patterns while the binary frame is verified cryptographically.

## Output
Fresh output directory; preserve relative paths; never overwrite source. Emit source/output manifests, engine report, compatibility report and deployment instructions. Mark each file protected, intentionally readable, excluded, generated or runtime dependency. Validate ZIP output by reopening and checking paths/hashes.

## License separation
WALLPHP itself is 100% self-contained: encrypting and running protected PHP files with **WALLPHP Native Engine** or **WALLPHP Portable Envelope** requires **zero PHPcube or ionCube licenses**. Owner-issued customer application licenses (Ed25519-signed entitlements, domain locks, and expiry timestamps) remain cleanly separated from WALLPHP desktop licenses and optional legacy third-party adapter licenses.