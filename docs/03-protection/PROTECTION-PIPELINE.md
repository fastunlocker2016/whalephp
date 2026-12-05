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
  WORKSPACE --> ADAPTER["WALLPHP-ENV-V1 or Licensed PHPcube / ionCube Adapter"]
  ADAPTER --> VERIFY["Output integrity and zero-plaintext checks"]
  VERIFY --> RUNTIME["Exact target runtime and 4-vector tamper tests"]
  RUNTIME --> PACKAGE["Manifest, signatures and verified ZIP package"]
  PACKAGE --> REPORT["Build report and audit record"]
~~~

## WALLPHP-ENV-V1 Cryptographic Envelope Binary Frame & Runtime Verification

`WALLPHP-ENV-V1` (`internal/protection/envelope.go`) is WALLPHP's built-in standard-crypto PHP protection envelope using reviewed NIST AES-256-GCM authenticated encryption and RFC 8032 Ed25519 digital signatures (zero custom ciphers).

### Binary Frame Layout (`WPHP\x01`)

| Field | Size | Encoding / Role |
|---|---|---|
| `magic` | `5 bytes` | Fixed ASCII + version sentinel `WPHP\x01` |
| `version` | `1 byte` | Wire format version `0x01` |
| `keyIDLen` | `2 bytes` | Big-endian `uint16` (`1..128` bytes) |
| `aadLen` | `2 bytes` | Big-endian `uint16` (`1..2048` bytes) |
| `cipherLen` | `4 bytes` | Big-endian `uint32` ciphertext byte length |
| `keyID` | `keyIDLen` | Signing key identifier (`header` = first `14 + keyIDLen` bytes) |
| `aad` | `aadLen` | Canonical binding `wallphp.envelope.v1|<rel_path>|<product_id>` |
| `nonce` | `12 bytes` | Fresh CSPRNG 96-bit AES-256-GCM nonce |
| `tag` | `16 bytes` | 128-bit AES-256-GCM authentication tag |
| `signature` | `64 bytes` | RFC 8032 Ed25519 signature over `"wallphp.envelope.sig.v1\n" \|\| header \|\| aad \|\| nonce \|\| tag \|\| ciphertext` |
| `ciphertext` | `cipherLen` | AES-256-GCM sealed PHP payload (zero plaintext in stub) |

### Sealing & Runtime Verification Sequence

```mermaid
sequenceDiagram
  autonumber
  participant SEALER as Go Sealer (internal/protection)
  participant OUT as Isolated Output (Stub + Bootstrap)
  participant LOADER as PHP EnvelopeLoader Runtime
  participant ENV as Host Env (WALLPHP_ENVELOPE_KEY)
  participant PHP as PHP 8.3-8.5 (sodium + openssl)

  Note over SEALER,OUT: Phase A — Go Sealer (Offline / Build Host)
  SEALER->>SEALER: PreparePHPPlaintext() strips UTF-8 BOM, optional POSIX shebang, and PHP open/close tags
  SEALER->>SEALER: Generate 12-byte CSPRNG nonce and bind AAD (wallphp.envelope.v1|rel_path|product_id)
  SEALER->>SEALER: Seal plaintext with NIST AES-256-GCM (32-byte key, 16-byte tag) and zeroize plaintext buffer
  SEALER->>SEALER: Sign domain prefix || header || aad || nonce || tag || ciphertext with RFC 8032 Ed25519
  SEALER->>OUT: Emit zero-plaintext PHP stub (EnvelopeLoader::load) and public-key-only wallphp_runtime_bootstrap.php

  Note over OUT,PHP: Phase B — PHP Runtime Fail-Closed Verification & Execution
  OUT->>LOADER: require_once wallphp_runtime_bootstrap.php and invoke EnvelopeLoader::load(__FILE__, payloadB64)
  LOADER->>PHP: Assert sodium + openssl loaded, if WALLPHP_STRICT_RUNTIME=1 reject xdebug, vld, uopz, runkit, runkit7
  LOADER->>LOADER: Resolve realpath(__DIR__) and realpath(__FILE__) to enforce canonical root confinement
  LOADER->>LOADER: Parse WPHP\x01 binary frame and constant-time check key_id (hash_equals)
  LOADER->>PHP: Verify RFC 8032 Ed25519 signature BEFORE decrypt (sodium_crypto_sign_verify_detached)
  LOADER->>LOADER: Constant-time verify AAD path and product binding (hash_equals)
  LOADER->>ENV: Load 32-byte key from WALLPHP_ENVELOPE_KEY (64 hex or base64) and zeroize raw env string
  LOADER->>PHP: Decrypt and authenticate ciphertext via openssl_decrypt (aes-256-gcm + AAD + tag)
  LOADER->>PHP: Execute decrypted PHP body in runtime scope
  LOADER->>PHP: finally block scrubs aesKey and plaintext via sodium_memzero()

  Note over LOADER,PHP: Phase C — 4 Mandatory Fail-Closed Tamper Vectors (Live Validator)
  alt tamper_ciphertext_flip (1-bit ciphertext flip)
    LOADER->>PHP: Ed25519 verify fails BEFORE AES-GCM decrypt
    PHP-->>OUT: Fail closed (RuntimeException / HTTP 500 / non-zero exit)
  else wrong_decryption_key (mismatched 32-byte AES key)
    LOADER->>PHP: AES-256-GCM tag authentication fails
    PHP-->>OUT: Fail closed (RuntimeException / HTTP 500 / non-zero exit)
  else missing_runtime_key (WALLPHP_ENVELOPE_KEY unset or empty)
    LOADER->>ENV: Key read fails before decryption
    ENV-->>OUT: Fail closed (RuntimeException / HTTP 500 / non-zero exit)
  else cross_file_aad_swap (valid envelope from file A placed at file B)
    LOADER->>LOADER: Canonical rel_path mismatches signed AAD binding
    LOADER-->>OUT: Fail closed (RuntimeException / HTTP 500 / non-zero exit)
  end
```

### 4 Mandatory Fail-Closed Tamper Vectors

| Vector ID | Mutation / Fault Injected | Failing Gate | Required Result |
|---|---|---|---|
| `tamper_ciphertext_flip` | Flip 1 bit in sealed envelope ciphertext | RFC 8032 Ed25519 signature check (before decrypt) | Fail closed (non-zero CLI exit / HTTP 500) |
| `wrong_decryption_key` | Supply a distinct valid 32-byte AES-256 key | NIST AES-256-GCM authentication tag verification | Fail closed (non-zero CLI exit / HTTP 500) |
| `missing_runtime_key` | Unset or blank `WALLPHP_ENVELOPE_KEY` | Runtime key loader pre-decrypt check | Fail closed (non-zero CLI exit / HTTP 500) |
| `cross_file_aad_swap` | Copy valid sealed envelope from file A into file B | Canonical `realpath` vs signed `path\|product` AAD check | Fail closed (non-zero CLI exit / HTTP 500) |

### Explicit Honest Security Boundary (`WALLPHP-ENV-V1` vs. Licensed PHPcube / ionCube Encoder 15)
- `WALLPHP-ENV-V1` delivers **confidentiality at rest**, **zero plaintext in protected stubs**, **path/product-bound Ed25519 anti-tamper verification**, and **post-execution `sodium_memzero()` buffer scrubbing**, enabling reproducible live PHP 8.3–8.5 testing without third-party binaries.
- `WALLPHP-ENV-V1` executes decrypted source in userland PHP and does **not** perform native in-RAM Zend bytecode compilation. Native Zend bytecode compilation requires an official customer-licensed **PHPcube** or **ionCube Encoder 15** CLI and an exact ABI-matching runtime loader (`phpcube.so` or ionCube Loader) on the target host.
- Neither `WALLPHP-ENV-V1` nor native commercial Zend bytecode encoders can physically stop a privileged host administrator who controls OS memory, kernels, or PHP binaries from inspecting runtime execution. WALLPHP raises attack cost and detects tampering; it never claims 100% security or 100% compatibility.

## Filesystem/archive safety
Source read-only; never execute during scan. Reject traversal, absolute/drive/UNC paths, symlink escapes, duplicate normalized paths and unsupported special files. Enforce file count, total/per-file size, nesting, path length and compression-ratio limits. Reject encrypted ZIPs unless an approved password flow exists. Never extract over an existing project. Show exclusions.

## Laravel policy
Do not encode every Laravel file blindly. Framework boot depends on autoloading, reflection, configuration, package discovery, migrations and caching.

Evaluate proprietary business logic in selected services/domain logic/controllers/modules. Under `DefaultLaravelPolicy()`, keep public entrypoints (`public/index.php`, `artisan`), `bootstrap/**`, `config/**`, `database/migrations/**`, `database/seeders/**`, Composer metadata (`composer.json`, `composer.lock`), `.env.example`, Blade views (`*.blade.php`, `resources/views/**`), and routes (opt-in `ProtectRoutes=false`) intentionally readable, while excluding `.git/**`, `vendor/**`, `node_modules/**`, `tests/**`, `storage/logs/**`, `storage/framework/cache/**`, and `*.map` source maps. Test framework boot, Composer autoload, route/config cache, migrations, jobs and feature tests against protected output.

## Vendor process controls
Detect executable/version; check vendor license and target support. Build args as array; no shell interpolation. Use explicit working directory, clean environment, bounded output, timeout, cancellation and concurrency limits. Redact credentials. Verify expected output and hashes.

## Output
Fresh output directory; preserve relative paths; never overwrite source. Emit source/output manifests, engine report, compatibility report and deployment instructions. Mark each file protected, intentionally readable, excluded, generated or runtime dependency. Validate ZIP output by reopening and checking paths/hashes.

## License separation
Vendor licenses authorize PHPcube/ionCube. WALLPHP license authorizes WALLPHP. Customer application licenses are optional owner-issued entitlements. A WALLPHP key cannot replace vendor license or runtime loader.