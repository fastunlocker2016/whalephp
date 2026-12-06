# WhalePHP `WPHP03` & `WPHPBC03` Wire Format & Cryptographic Specification (`v1.0.0`)

This document specifies the **WhalePHP `v1.0.0`** first-party PHP protection format (`WPHP03` ASCII-armored container + `WPHPBC03` anti-AI binary Zend AST-bytecode) implemented in:

- Rust Cryptographic Core (OpenSSL 3 `libcrypto`, zero external crates): `native/wallphp-crypto-rs/src/format.rs`, `native/wallphp-crypto-rs/src/ffi.rs`
- Native C PHP Zend Extension (`whalephp.so` / `whalephp_php8.x.so` / `php_whalephp.dll`): `native/wallphp-zend-ext/wallphp_loader.c`, `native/wallphp-zend-ext/wallphp_bytecode.c`

---

## 1. Design Goals

1. **100% Printable 7-Bit ASCII on Disk (`WPHP03`):** Immune to FTP ASCII-mode transfer corruption, Git CRLF rewriting, cPanel file-manager corruption, and NUL-byte security-scanner false positives.
2. **Zero PHP Source, Zero Docblocks, Zero Local Variable Names (`WPHPBC03`):** Precompiled binary Zend AST-bytecode with deterministic scope-safe local-variable alpha-renaming (`$secretUnitRate` -> `$_w0`), leaving zero source code, zero comments, and zero semantic local variable names on disk or in decrypted RAM.
3. **Zero Disk Filename Leakage (`FLAG_OPAQUE_PATH_HASH`):** Relocated/swapped files are rejected via `sha256:<hex>` of the normalized relative path rather than storing plaintext filenames in the container header.
4. **Verify-Before-Decrypt (`Ed25519` + Constant-Time Armored Header Binding):** Every byte of the binary frame AND both ASCII JOSE/Claims header lines are cryptographically authenticated BEFORE AES-256-GCM decryption is attempted.
5. **Instant Catastrophe Isolation (`whalephp.revoked_keys` & `revoked.<id>=1`):** Revoked `key_id`s fail closed immediately upon peeking the header — before key loading or decryption.
6. **OPcache & PHP 8.1–8.5 Compatibility:** Hooks `zend_compile_file` + `zend_ast_process` cleanly beneath OPcache (including PHP 8.5 built-in OPcache) and injects `zend_add_system_entropy("whalephp", "format", "WPHP03-1.0.0", 12)` into `zend_system_id` so `opcache.file_cache` isolates upgrades cleanly.

---

## 2. Outer Protected PHP File Format (`WPHP03`)

```php
<?php
// WhalePHP Protected File - WPHP03 Native Binary Bytecode
// Requires the WhalePHP Zend Engine Loader Extension (whalephp)
if (!extension_loaded('whalephp')) {
    if (PHP_SAPI === 'cli') {
        fwrite(STDERR, "This application requires the WhalePHP loader extension.\n");
    } else {
        http_response_code(500);
        echo "This application requires the WhalePHP loader extension.\n";
    }
    exit(1);
}
/* WHALEPHP:B64:<base64url(canonical_jose_json)>
   <base64url(canonical_claims_json)>
   <76-char wrapped standard Base64(authenticated_binary_frame)>
   WHALEPHP:END */
```

### 2.1 Canonical JOSE Header & Claims Binding (Anti-Tamper)

The first two whitespace-delimited tokens after `/* WHALEPHP:B64:` are Base64URL-encoded (unpadded) canonical JSON strings:

- **Token 0 (JOSE Header):**
  ```json
  {"alg":"Ed25519","enc":"A256GCM","kdf":"HKDF-SHA256","fmt":"WPHP03","bc":"WPHPBC03"}
  ```
- **Token 1 (Claims Summary):**
  ```json
  {"kid":"<key_id>","prod":"<product_id>","path":"sha256:<64_hex>","domain":"<allowed_domain>","exp":<unix_i64>,"flags":<u32>}
  ```
- **Tokens 2..N:** Concatenated standard Base64 of the signed binary frame (wrapped at 76 characters per line, 3-space indented).

**Verification Rule:** On decode, `parse_frame()` decodes the binary frame, verifies `FLAG_ARMORED_B64` is set in the Ed25519-signed header, deterministically regenerates `expected_jose` and `expected_claims` from the signed binary metadata, and compares both against Token 0 and Token 1 using OpenSSL `CRYPTO_memcmp` (`constant_time_eq`). Tampering even a single character of the JOSE line, Claims line, or Base64 body fails closed immediately.

---

## 3. Authenticated Binary Frame Layout (Inside Base64 Armor or Legacy `__halt_compiler()`)

All multi-byte integers are **little-endian**.

| Offset / Order | Field | Size | Description |
|---|---|---|---|
| 0 | `magic` | 6 bytes | ASCII `"WPHP01"` (inner binary frame magic) |
| 6 | `version` | `u16` | `1` |
| 8 | `flags` | `u32` | Bitmask (see Section 3.1) |
| 12 | `min_php_version_id` | `u32` | Minimum allowed `PHP_VERSION_ID` (e.g. `80100`) |
| 16 | `max_php_version_id` | `u32` | Maximum allowed `PHP_VERSION_ID` (e.g. `89999`) |
| 20 | `issued_at_unix` | `i64` | UTC issuance timestamp |
| 28 | `expires_at_unix` | `i64` | UTC expiration timestamp (`0` = no expiry) |
| 36 | `key_id` | `u16` + UTF-8 (≤128) | Tenant/epoch key identifier for multi-key keyring & CKL revocation |
| ... | `product_id` | `u16` + UTF-8 (≤128) | Product/application identifier bound into HKDF & AAD |
| ... | `bound_rel_path` | `u16` + UTF-8 (≤512) | `sha256:<64_lower_hex>` when `FLAG_OPAQUE_PATH_HASH` is set, else normalized relative path |
| ... | `allowed_domain` | `u16` + UTF-8 (≤255) | Comma-separated exact or `*.suffix` domain lock list |
| **`aad_end`** | — | — | **All bytes `[0 .. aad_end)` form the AES-256-GCM AAD** |
| +0 | `nonce` | 12 bytes | 96-bit OpenSSL CSPRNG nonce (`RAND_bytes`) — also serves as HKDF-SHA256 salt |
| +12 | `gcm_tag` | 16 bytes | 128-bit AES-256-GCM authentication tag |
| +28 | `ct_len` | `u32` | Ciphertext byte length (`1 .. 16 MiB`) |
| +32 | `ciphertext` | `ct_len` bytes | AES-256-GCM encrypted `WPHPBC03` / `WPHPBC02` / source payload |
| **`ct_end`** | — | — | **All bytes `[0 .. ct_end)` are signed by RFC 8032 Ed25519** |
| +0 | `signature` | 64 bytes | Ed25519 detached signature over `frame[0 .. ct_end)` |

### 3.1 Flags Bitmask

| Bit | Constant | Meaning |
|---|---|---|
| `1 << 0` | `FLAG_STRICT_RUNTIME` | Block 10 introspection extensions (`xdebug`, `vld`, `uopz`, `runkit7`, `runkit`, `spx`, `xhprof`, `tideways_xhprof`, `pcov`, `zend_test`), `phpdbg` SAPI, and Linux `TracerPid > 0` |
| `1 << 1` | `FLAG_DOMAIN_BOUND` | Enforce `allowed_domain` against `$_SERVER['HTTP_HOST']` / `SERVER_NAME` / `whalephp.allowed_host` / `WHALEPHP_SERVER_HOST` |
| `1 << 2` | `FLAG_TIME_LIMITED` | Enforce `now_unix <= expires_at_unix` fail-closed |
| `1 << 3` | `FLAG_COMMENTS_STRIPPED` | Legacy source mode comment/docblock strip marker |
| `1 << 4` | `FLAG_BYTECODE_PAYLOAD` | Payload is binary Zend AST-bytecode (`WPHPBC03` or `WPHPBC02`), injected via `zend_ast_process` (zero source in RAM) |
| `1 << 5` | `FLAG_OPAQUE_PATH_HASH` | `bound_rel_path` stores `sha256:<hex>` of normalized relative path (zero disk filename leakage) |
| `1 << 6` | `FLAG_SEMANTIC_STRIPPED` | `WPHPBC03`/`WPHPBC04` deterministic scope-safe local-variable alpha-renaming applied |
| `1 << 7` | `FLAG_ARMORED_B64` | Outer container is ASCII-armored `/* WHALEPHP:B64:... WHALEPHP:END */` |
| `1 << 8` | `FLAG_STRING_VAULT` | `WPHPBC04` per-file keyed HKDF/SHA-256-CTR string-literal vault enabled |
| `1 << 9` | `FLAG_PRIVATE_SYMBOLS_STRIPPED` | Opt-in conservative `final class` private-symbol alpha-renaming (`_C0`, `_m0`, `_p0`) applied |
| `1 << 10` | `FLAG_REQUIRE_APP_LICENSE` | Requires a verified Ed25519 `.whalelic` runtime license bound to the frame's `product_id` |

### 3.2 Per-File Key Derivation (RFC 5869 HKDF-SHA256)

```
info = "WALLPHP-NATIVE-V1|" || product_id || "|" || bound_rel_path
DEK  = HKDF-SHA256(IKM = master_key[key_id], salt = nonce[12], info = info, L = 32)
```

Every file receives a unique 256-bit DEK derived from the tenant master key, per-file CSPRNG nonce, product ID, and opaque path binding. Derived keys and decrypted plaintext buffers are scrubbed immediately using OpenSSL `OPENSSL_cleanse()`.

---

## 4. `WPHPBC04` String-Vault Binary Zend AST-Bytecode (`v2.0.0`)

### 4.1 36-Byte `WPHPBC04` Bytecode Header (Backward-Compatible with 20-Byte `WPHPBC03`/`WPHPBC02`)

| Offset | Field | Size | Value |
|---|---|---|---|
| 0 | `bc_magic` | 8 bytes | `"WPHPBC04"` (`v2.0.0` string-vault), `"WPHPBC03"` (semantic-stripped), or `"WPHPBC02"` (legacy) |
| 8 | `zend_module_api_no` | `u32` | Exact `ZEND_MODULE_API_NO` (`20210902` PHP 8.1, `20220829` PHP 8.2, `20230831` PHP 8.3, `20240924` PHP 8.4, `20250925` PHP 8.5) |
| 12 | `php_version_id` | `u32` | Compiler `PHP_VERSION_ID` |
| 16 | `bc_flags` | `u32` | Bitmask: `1` (`SEMANTIC_STRIPPED`), `2` (`STRING_VAULT`), `4` (`PRIVATE_SYMBOLS_STRIPPED`) |
| 20 | `vault_nonce` *(WPHPBC04 only)* | 16 bytes | Per-file CSPRNG nonce (`RAND_bytes`) feeding HKDF/SHA-256-CTR string-literal masking |

### 4.2 String-Literal Vaulting, Local-Var Renaming & Opt-In `final class` Private-Symbol Stripping

- **Keyed String-Literal Vault (`WPHPBC04`):** Every non-empty string literal in the serialized AST is XOR-masked with a deterministic per-file, per-index SHA-256-CTR keystream derived from `vault_nonce`, `zend_module_api_no`, and string index. Even if decrypted bytecode is inspected in RAM, no plaintext SQL, license constants, or business strings appear verbatim in the stream.
- **Scope-Safe Local-Variable Alpha-Renaming:** Preserves `$this`, superglobals, parameters (preserving PHP 8 named arguments and Laravel DI), closure `use (...)`, `static` locals, and attributes while deterministically renaming local variables (`_w0`, `_w1`, ...), with automatic per-scope bailout on `$$var`/`global`/`include`/`eval`/arrow-fn/`compact`/`extract`/`get_defined_vars`/`parse_str`.
- **Opt-In `final class` Private-Symbol Alpha-Renaming (`--strip-private-symbols`):** Conservatively renames `private` methods (`_m0`, ...), properties (`_p0`, ...), and constants (`_C0`, ...) only on `final class` declarations without dynamic `$this->$prop` / `$this->$method()` / `ReflectionClass` / `__get`/`__set`/`__call` usage, preserving magic methods and all `public`/`protected` contracts.
- **Runtime-Only vs. Builder Split (`WHALEPHP_RUNTIME_ONLY`):** Production `whalephp_php8.x.so` omits the entire AST serializer/renamer (`compiler_enabled = false`) and exports ONLY `get_module`. Workstations/CI compile `WPHPBC04` with `whalephp_builder_php8.x.so`.

---

## 5. Runtime Execution Sequence, `.whalelic` / Signed CRL & INI Directives

```mermaid
sequenceDiagram
  autonumber
  participant PHP as PHP 8.1–8.5 (CLI / FPM / OPcache)
  participant Ext as whalephp.so (1 ELF Symbol · Runtime-Only)
  participant Rust as libwallphp_crypto.a (OpenSSL 3)
  participant AST as wallphp_bytecode.c (zend_ast_process)

  Note over PHP,Ext: RINIT captures SAPI host & server IP immutably (blocks $_SERVER['HTTP_HOST'] spoofing)
  PHP->>Ext: Compile protected.php (single atomic open(O_RDONLY) + fstat(S_ISREG))
  Ext->>Ext: Pre-decrypt hostile guard (10 modules, zend_extensions allowlist, phpdbg, LD_PRELOAD, Frida, TracerPid)
  Ext->>Rust: Peek key_id + product_id + flags -> check CKL + Ed25519 Signed CRL (revocations.sig.json)
  Ext->>Rust: Verify HMAC anti-rollback watermark & Ed25519 customer .whalelic (product/domain/IP/FP/PHP/expiry)
  Ext->>Ext: Resolve 0600 whalephp.key_file[key_id] (or INI/env)
  Ext->>Rust: Constant-time JOSE/Claims match + Ed25519 verify BEFORE decrypt
  Ext->>Rust: Enforce PHP bounds, expiry, immutable RINIT host, opaque SHA-256(rel_path)
  Ext->>Rust: HKDF-SHA256 -> AES-256-GCM decrypt WPHPBC04 in RAM
  Ext->>AST: Unmask String Vault & deserialize WPHPBC04 into CG(ast_arena) (optional scrub_debug_info=1)
  AST->>PHP: Native zend_compile_top_stmt() -> zend_op_array* (OPcache isolated via WPHP04-2.0.0 entropy)
  Ext->>Rust: OPENSSL_cleanse() scrubs decrypted bytecode & DEK immediately
```

### Canonical `whalephp.*` INI Directives (`PHP_INI_SYSTEM`)

| Directive | Default | Description |
|---|---|---|
| `whalephp.key_file` | `""` | Path to owner-only `0600` keyring file outside webroot (`key.<id>.master`, `key.<id>.public`, `revoked.<id>=1`) |
| `whalephp.master_key` | `""` | Single-key 64-hex AES-256 master key (also accepts `whalephp.decrypt_key`, `WHALEPHP_MASTER_KEY`) |
| `whalephp.public_key` | `""` | Single-key 64-hex Ed25519 public verification key (also accepts `WHALEPHP_PUBLIC_KEY`) |
| `whalephp.license_file` | `""` | Path to Ed25519-signed customer `.whalelic` runtime license (`whalephp-license-v1` schema) |
| `whalephp.revocation_file` | `""` | Path to Ed25519-signed CRL (`revocations.sig.json`, `whalephp-crl-v1` schema) |
| `whalephp.require_signed_crl` | `0` | When `1`, fail closed if `whalephp.revocation_file` is missing, invalid, or expired |
| `whalephp.watermark_file` | `""` | Path to HMAC-SHA256 monotonic anti-rollback clock watermark file |
| `whalephp.revoked_keys` | `""` | Comma-separated revoked `key_id`s blocked fail-closed BEFORE decryption (CKL) |
| `whalephp.allowed_host` | `""` | Explicit server hostname pinned at `RINIT` (takes precedence over SAPI headers) |
| `whalephp.server_ip` | `""` | Explicit server IP pinned at `RINIT` for `.whalelic` `allowed_server_ips` binding |
| `whalephp.strict_runtime` | `1` | Pre-decrypt hostile-runtime guard (10 extensions, `zend_extensions` allowlist, `phpdbg`, `LD_PRELOAD`, Frida/Valgrind/ltrace, `TracerPid`) |
| `whalephp.disable_core_dumps` | `1` | Apply `PR_SET_DUMPABLE=0` and `RLIMIT_CORE=0` on `MINIT` |
| `whalephp.hide_error_paths` | `0` | Redact filesystem paths as `[protected-script]` in compile error messages |
| `whalephp.scrub_debug_info` | `0` | Zero reconstructed AST line numbers during `WPHPBC04` deserialization |

### Customer PHP Runtime Licensing API (`whalephp.so`)

- `whalephp_license_status(): array` — Returns active `.whalelic` verification state (`loaded`, `license_id`, `product_id`, `plan`, `expires_at`, `features`, `key_id`).
- `whalephp_license_has_feature(string $feature): bool` — Returns `true` iff the verified `.whalelic` grants `$feature` (or `"*"`).
- `whalephp_license_require(string $feature): true` — Returns `true` if entitled; throws a fatal runtime error fail-closed otherwise.

*(Backward-compatible `wallphp.*` INI aliases and `wallphp_loader_*` PHP function aliases remain supported.)*

---

## 6. Honest Security Boundary (`REG-12`)

WhalePHP `v2.0.0` (`WPHP04` / `WPHPBC04`) eliminates source code, comments, docblocks, local variable names, plaintext string literals, and disk filenames from protected PHP releases, locks `whalephp.so` down to **1 exported ELF symbol (`get_module`)**, verifies `.whalelic` runtime licenses, signed CRLs, HMAC anti-rollback watermarks, and Ed25519 + AES-256-GCM frames **before** decryption, and blocks common debuggers/preloaders/dumpers. However, as an honest security engineering boundary, **no client-side PHP loader can mathematically stop a privileged `root` host administrator who controls the server OS and CPU from inspecting live Zend opcodes in RAM**. Keep Tier-0 irreplaceable algorithms or secret APIs server-side behind an authenticated service boundary.
