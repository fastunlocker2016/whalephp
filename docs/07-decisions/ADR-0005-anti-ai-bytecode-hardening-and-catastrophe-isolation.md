# ADR-0005: Phase 10 Anti-AI Bytecode Hardening (`WPHP03`), Opaque Metadata, Key Revocation & Crown-Jewel Split Execution

- **Status:** Proposed (Phase 10 `v0.10.0` Engineering Design)
- **Date:** 2026-12-06
- **Deciders:** WALLPHP Architecture & Security Engineering
- **Supersedes / Extends:** Extends [ADR-0003](ADR-0003-first-party-native-php-engine-and-rust-core.md) and [ADR-0004](ADR-0004-native-php-bytecode-and-multilang-codegen.md) without breaking `WPHP01`/`WPHP02` backward compatibility.

---

## Context

In `v0.9.0`, WALLPHP delivered automated first-party binary PHP bytecode protection (`WPHP02` / `WPHPBC02`) verified live across PHP 8.1–8.5 with zero PHP source text, zero comments, zero docblocks, zero userland `eval()`, AES-256-GCM + Ed25519 + HKDF-SHA256, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, multi-key rotation, and 10+ runtime anti-introspection blocks.

A live Principal Security Engineer audit of `WPHP02` artifacts (`docs/02-encryption/ENCRYPTION-DEMO-BEFORE-AFTER.md`) identified four high-impact hardening opportunities to further resist **AI-assisted reverse engineering** and **eliminate catastrophic multi-tenant key compromise**:

1. **In-RAM AST Local/Private Symbol Semantics:** Even with PHP source and docblocks removed in `WPHPBC02`, local variable names (`$unitPriceCents`, `$discountBps`) and `private` methods/constants remain intact in the AST/opcodes. If a privileged `root` attacker dumps opcodes from memory and feeds them to an LLM, descriptive identifiers accelerate semantic reconstruction.
2. **Cleartext `relPath` in Disk AAD Headers:** `WPHP02` stores `relPath` (e.g., `src/SecretLicenseEngine.php`) in the unencrypted authenticated header, exposing class/file structure on disk before decryption.
3. **Emergency Symmetric Key Revocation (`CKL`):** `wallphp.key_file` supports multi-key zero-downtime rotation, but operators also need an explicit fail-closed **Compromised Key List (`wallphp.revoked_keys`)** to immediately block compromised `key_id`s across PHP-FPM/CLI pools during an incident (NIST SP 800-57 §9.5.4).
4. **Catastrophe-Proof Tier-0 Crown-Jewel Isolation & Forensic Attribution:** Irreplaceable trade-secret algorithms require a formal **Tier-0 Server-Side Split-Execution** boundary, and commercial tenant builds need authenticated non-PII `tenant_fingerprint` watermarking plus automated compliance verification against `REG-01`–`REG-12`.

---

## Decision

We adopt **Phase 10 (`v0.10.0`)** under strict compliance with `AGENTS.md` and `.agents/rules/security.md` (**zero custom ciphers, zero third-party Rust crates, full backward compatibility with `WPHP01` and `WPHP02`**):

1. **`WPHP03` Container Extensions (Additive Flags — Same Vetted OpenSSL 3 Crypto):**
   - `FLAG_OPAQUE_PATH_HASH (1 << 5)`: Replaces cleartext `rel_path` in the wire header with a 32-byte `SHA-256(normalized_rel_path)` digest bound into HKDF salt, AES-256-GCM AAD, and Ed25519 signature.
   - `FLAG_SEMANTIC_STRIPPED (1 << 6)`: Indicates the inner `WPHPBC03` binary AST underwent deterministic anti-AI local/private symbol alpha-renaming.
   - `FLAG_TENANT_WATERMARK (1 << 7)`: Binds a 16-byte authenticated non-PII `tenant_fingerprint = HMAC-SHA256(audit_key, license_id || release_id)[0..16]` into the signed AAD header for leak attribution.
   - Reserve header version/capability bits for future **NIST FIPS 204 (ML-DSA) + Ed25519 hybrid signatures** per NIST SP 800-57 Rev. 6 IPD (Dec 2025).
2. **`WPHPBC03` Scope-Safe AST Alpha-Renaming Pass (Inside `native/wallphp-zend-ext/wallphp_bytecode.c`):**
   - Deterministically renames non-superglobal, non-parameter local variables (`$x` -> `$_w0`, `$_w1`, ...) within each function/method body (skipping functions containing dynamic `$$var`, `compact()`, `extract()`, `get_defined_vars()`, or `eval()` to preserve 100% runtime correctness).
   - Preserves public class/method/property names, constructor promoted parameter names (Laravel DI & PHP 8 named arguments), and PHP 8 `#[Attribute]` metadata.
3. **Compromised Key List (`wallphp.revoked_keys`) in `wallphp_loader`:**
   - Comma-separated INI directive or `revoked.<key_id>=1` entries inside `wallphp.key_file` that cause `wallphp_loader` to reject any artifact signed under a revoked `key_id` **before decryption** (fail-closed, < 15-minute incident containment).
4. **Tier-0 Split-Execution SDK & `REG-01`–`REG-12` Compliance Auditor (`internal/aipolicy` + `wallphp-cli audit-regulations`):**
   - Formalize a Go/PHP `Tier0ComputeClient` contract (HTTPS/mTLS + Ed25519 signed request/response envelopes) so customers can keep Tier-0 crown-jewel algorithms strictly server-side.
   - Add automated static verification for `REG-01`–`REG-12` (`docs/03-security/ANTI-AI-AND-ANTI-RE-REGULATIONS.md`), including IETF AIPREF `draft-ietf-aipref-vocab-08` & `draft-ietf-aipref-attach-05` `Content-Usage:` validation in both HTTP headers and `robots.txt`.

---

## Consequences

### Positive
- Eliminates filename metadata exposure on disk (`WPHP03` opaque SHA-256 path binding) and removes local semantic variable cues that LLMs exploit in opcode dumps (`WPHPBC03`), without introducing any custom cryptography.
- Caps worst-case key compromise to a single tenant and single cryptoperiod, with sub-15-minute revocation via `wallphp.revoked_keys`.
- Preserves 100% backward compatibility with `WPHP01` and `WPHP02` frames inside the same `wallphp_loader.so` binary.
- Preserves 100% PHP runtime correctness by skipping alpha-renaming in scopes using dynamic variable indirection (`$$`, `compact`, `extract`, `get_defined_vars`).

### Trade-offs & Honest Limits
- Alpha-renamed local variables make stack-trace variable inspection harder for the owner's own support engineers unless they retain a private build-time symbol map outside customer deployments.
- **Honest Boundary (`REG-12`):** Even `WPHP03`/`WPHPBC03` raises reverse-engineering and AI-decompilation cost substantially, but **cannot** mathematically prevent a privileged `root` host administrator from observing executed instructions or business outputs on a customer server. Only **Tier-0 Server-Side Split Execution** guarantees zero customer-host code exposure.
