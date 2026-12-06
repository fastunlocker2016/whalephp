# ADR-0006: WhalePHP `v1.0.0` — `WPHP03` ASCII-Armored Format, `whalephp` Zend Extension, `WPHPBC03` Semantic Stripping & Repository Reorganization

- **Status:** Accepted & Implemented (`v1.0.0`)
- **Date:** 2026-12-06
- **Related:** [ADR-0003](ADR-0003-first-party-native-php-engine-and-rust-core.md), [ADR-0004](ADR-0004-native-php-bytecode-and-multilang-codegen.md), [ADR-0005](ADR-0005-anti-ai-bytecode-hardening-and-catastrophe-isolation.md), [WHALEPHP-FORMAT-SPEC.md](../02-encryption/WHALEPHP-FORMAT-SPEC.md)

---

## 1. Context

Through `v0.9.0`, the repository achieved a verified first-party binary PHP bytecode engine (`WPHP02`/`WPHPBC02`) across PHP 8.1–8.5, but carried three major sources of technical and operational debt:

1. **Raw Binary Disk Artifacts (`__halt_compiler();` + binary `WPHP01`):** Raw binary bytes inside `.php` files risk corruption under FTP ASCII transfers, Git CRLF normalization, cPanel file editors, and NUL-byte WAF/scanner heuristics, and stored plaintext relative file paths inside the header.
2. **Legacy Third-Party Vendor Plumbing (`internal/vendoradapter/`):** ~140 KB of unused PHPcube V2 and ionCube Encoder 15 stub code remained in the repository, creating confusion between WhalePHP's 100% first-party engine and third-party commercial encoders.
3. **Fragmented Documentation (`24` Overlapping Directories):** Legacy `00-PROJECT-OVERVIEW/`, `01-DESIGN/`, `01-PHASE-M01-*`..`05-PHASE-M05-*`, `02-INFRASTRUCTURE/`, `06-SECURITY/`, and `07-REFERENCES/` duplicated content alongside the newer numbered architecture and security docs.

---

## 2. Decisions

### Decision 1 — Default `WPHP03` ASCII-Armored Format (`/* WHALEPHP:B64:... WHALEPHP:END */`)
- Every protected PHP file now emits a clean commercial guard stub checking `extension_loaded('whalephp')` followed by a 7-bit printable ASCII armored comment block (`/* WHALEPHP:B64:<jose>\n   <claims>\n   <76-col base64(signed_frame)>\n   WHALEPHP:END */`).
- Constant-time verification (`CRYPTO_memcmp`) binds both Base64URL JOSE and Claims headers to the Ed25519-signed binary frame so even a 1-character header edit fails closed before decryption.
- `FLAG_OPAQUE_PATH_HASH` binds `sha256:<hex>` of the normalized relative path into HKDF-SHA256 and AES-256-GCM AAD — eliminating plaintext disk filenames from protected artifacts.
- Legacy `WPHP02` and `WPHP01` binary frames remain 100% readable by `whalephp.so` for backward compatibility.

### Decision 2 — Canonical Zend Extension Name `whalephp`, `WPHPBC03` Local-Var Alpha-Renaming, CKL Revocation & PIE
- Register the C Zend extension module as **`whalephp`** (`whalephp_php8.x.so` / `whalephp.so` / `php_whalephp.dll`), exposing `whalephp_info()`, `whalephp_abi()`, `whalephp_version()`, and `whalephp_compile_bytecode($input, $isFile, $stripSemantics)` plus `whalephp.*` INI directives, while preserving backward-compatible `wallphp_loader_*` and `wallphp.*` aliases.
- Upgrade the Zend AST codec to **`WPHPBC03`**, performing deterministic, read-only, scope-safe local-variable alpha-renaming (`$secretRate` -> `$_w0`) during serialization with zero AST mutation, pinning PHP 8 named-argument parameters, superglobals, `$this`, closure `use (...)` captures, and `static` locals, and automatically bailing out per-scope on `$$var`, `global`, `include`/`require`/`eval`, arrow functions, or `compact`/`extract`/`get_defined_vars`/`parse_str`.
- Add fail-closed Certificate/Key Revocation List (CKL) enforcement via `whalephp.revoked_keys`, `WHALEPHP_REVOKED_KEYS`, and `revoked.<key_id>=1` in `whalephp.key_file` checked BEFORE decryption.
- Call `zend_add_system_entropy("whalephp", "format", "WPHP03-1.0.0", 12)` in `PHP_MINIT` for `opcache.file_cache` isolation (especially PHP 8.5 built-in OPcache) and add `native/wallphp-zend-ext/composer.json` (`type: "php-ext"`) for PHP Installer for Extensions (PIE).

### Decision 3 — Delete `internal/vendoradapter/` & Consolidate `docs/` into 7 Canonical Directories
- Remove `internal/vendoradapter/` (140 KB) and extract `CompatibilityStatus` into `internal/runtimephp/status.go`.
- Restrict `internal/protection` to 100% first-party engines: `whalephp-native` (alias `wallphp-native`) and `sealed-envelope` (zero-extension shared-host fallback).
- Add `internal/aipolicy/regulations.go` (`AuditRegulations`) and `wallphp-cli audit-regulations` to programmatically enforce `REG-01`..`REG-12`.
- Reorganize `docs/` from 24 overlapping folders into **7 canonical directories**:
  1. `docs/01-architecture/`
  2. `docs/02-encryption/`
  3. `docs/03-security/`
  4. `docs/04-platforms/`
  5. `docs/05-testing/`
  6. `docs/06-roadmap/`
  7. `docs/07-decisions/`

---

## 3. Consequences

- **Positive:** Cleaner architecture, 100% first-party product focus, pure 7-bit ASCII transport-safe encrypted PHP files matching commercial expectations, real anti-AI local-variable stripping (`WPHPBC03`), instant CKL tenant key revocation, OPcache file-cache safety across PHP 8.1–8.5, and zero duplicate documentation trees.
- **Trade-offs:** Standard Base64 armoring increases protected PHP file size by ~33% (well within the 22 MiB loader cap). Users still requiring third-party PHPcube or ionCube encoders should use those vendors' official tools directly outside WhalePHP.
- **Honest Boundary (`REG-12`):** Technical defenses raise static, dynamic, cryptographic, and AI-reconstruction cost dramatically, but cannot mathematically stop a privileged `root` administrator inspecting live server RAM.
