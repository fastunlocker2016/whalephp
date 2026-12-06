# WALLPHP Security & Anti-Leak Policy

WALLPHP is designed for **production-grade PHP intellectual-property protection, supply-chain integrity, and local-first privacy**. This document defines our security guarantees, honest threat boundaries, production anti-leak operating controls, and vulnerability disclosure process.

---

## 1. Critical Source-Code Confidentiality Architecture (Private Source vs. Public Distribution)

> **Important Repository Visibility Advisory:**
> Never store proprietary production application source code, private signing keys, or internal commercial engine source in a **Public** GitHub repository.

For production deployments, separate your repositories cleanly:

1. **Private Source Repository (`Private` visibility on GitHub):**
   - Contains proprietary application source, custom business logic, and internal release tooling.
   - Protected by branch protection on `main`, mandatory code review (`CODEOWNERS`), signed commits/tags, `.githooks/pre-commit`, and automated CI + secret scanning (`.github/workflows/security-scan.yml`).
2. **Public or Customer Distribution Channel (GitHub Releases / Customer Portal):**
   - Publishes **only** compiled, SHA-256-checksummed, Ed25519-signed distribution artifacts:
     - Protected PHP application builds (`WPHP03` ASCII-armored `WPHPBC03` bytecode `.php` files + `manifest.sig` + AI opt-out directives)
     - Native PHP Zend loader binaries (`whalephp_php8.x.so` matched to exact PHP ABI)
     - Desktop installers (`WALLPHP-Setup-Windows-amd64.exe`) and `SHA256SUMS.txt` + `build-provenance.json`
   - **Zero** plaintext proprietary PHP source, **zero** Ed25519 signing seeds, and **zero** `.env` or vault files are ever included in distribution artifacts.

---

## 2. Production Anti-Leak Defense-in-Depth Controls

| Layer | Control | Implementation |
| --- | --- | --- |
| **Developer Workstation** | Local pre-commit leak prevention | `.githooks/pre-commit` (`make install-hooks`) blocks `.env`, `.pem`/`.key`, `.keyring`, native binaries, and leaked API/WALLPHP/WHALEPHP hex secrets before commit. |
| **CI & Supply Chain** | Automated security, ELF lockdown & vulnerability gates | `.github/workflows/security-scan.yml` and `ci.yml` enforce tracked-file secret/hygiene audit, `govulncheck`, `npm audit --omit=dev --audit-level=high`, Rust `clippy -D warnings`, `make check-exports` (1 ELF symbol `get_module` ONLY across PHP 8.1–8.5), `AN-001`..`AN-007`, and `REG-01`..`REG-12`. |
| **Build Pipeline** | `WPHPBC04` String-Vault bytecode + isolated build | `whalephp_builder_php8.x.so` strips comments/docblocks, alpha-renames local variables (`$_w0`, ...), applies keyed HKDF/SHA-256-CTR string-literal vaulting, and optionally strips `final class` private symbols before sealing into 7-bit ASCII `WPHP04` with opaque `sha256:<hex>` path hashes; originals stay strictly read-only. |
| **Artifact Cryptography** | Vetted primitives (zero custom ciphers) | Per-file HKDF-SHA256 keys from 256-bit master key + 96-bit CSPRNG nonce, AES-256-GCM authenticated encryption binding `product_id`/`sha256(rel_path)`/`allowed_domain`/expiry/flags in AAD, constant-time JOSE/Claims binding, and RFC 8032 Ed25519 signature verified **before** decryption. |
| **Artifact Integrity Audit** | Anti-nulling, secret-leak & regulation scan (`AN-001`..`AN-007`, `REG-01`..`REG-12`) | Rejects NUL bytes, `eval(base64_decode(...))` stubs, nulled bypass markers, runtime hook tamper calls, exposed `.map`/debug calls, and leaked private keys or live tokens. |
| **Production PHP Server** | Runtime-only 1-symbol `whalephp.so` + pre-decrypt guard + `.whalelic` & signed CRL | Production `whalephp.so` (`-DWHALEPHP_RUNTIME_ONLY=1`) drops all serializer code, exports ONLY `get_module`, captures SAPI host/IP immutably at `RINIT`, enforces pre-decrypt hostile-runtime blocks (`xdebug`, `vld`, `uopz`, `runkit7`, `pcov`, `phpdbg`, unknown `zend_extensions`, `LD_PRELOAD`, Frida/Valgrind/ltrace, `TracerPid`), verifies `.whalelic` + Ed25519 signed CRL + HMAC clock watermark **before** decryption, compiles in RAM with zero `eval()`, scrubs memory with `OPENSSL_cleanse`, isolates OPcache via `WPHP04-2.0.0` entropy, and optionally scrubs AST line numbers (`whalephp.scrub_debug_info=1`). |
| **Zero-Downtime Key Rotation** | Multi-key `0600` server keyring | `whalephp.key_file` outside webroot (`chmod 0600`, owned by PHP-FPM service user) supports simultaneous `key.<key_id>.master` / `key.<key_id>.public` and `revoked.<key_id>=1` entries so keys can be rotated or revoked without downtime. |

---

## 3. Production Server Key & Runtime License Management Rules

1. **Keep signing private keys offline / on the build server only.** The production PHP server NEVER receives the Ed25519 signing seed — only the Ed25519 **public key**, the AES-256 decryption master key, the signed customer `.whalelic`, and the signed `revocations.sig.json` CRL.
2. **Store keys and license files outside the webroot with `0600`/`0640` permissions:**
   ```ini
   ; /etc/php/8.3/fpm/conf.d/99-whalephp.ini
   extension=/usr/lib/php/whalephp/whalephp_php8.3.so
   whalephp.key_file=/etc/whalephp/production.keyring
   whalephp.license_file=/etc/whalephp/customer.whalelic
   whalephp.revocation_file=/etc/whalephp/revocations.sig.json
   whalephp.require_signed_crl=1
   whalephp.watermark_file=/var/lib/whalephp/clock.watermark
   whalephp.strict_runtime=1
   whalephp.disable_core_dumps=1
   whalephp.hide_error_paths=1
   whalephp.scrub_debug_info=1
   ```
   ```bash
   sudo chown root:www-data /etc/whalephp/production.keyring
   sudo chmod 0640 /etc/whalephp/production.keyring
   ```
   Example `/etc/whalephp/production.keyring` supporting zero-downtime key rotation & revocation:
   ```ini
   # Active production key (2027 Q1)
   key.prod-2027-q1.master=<64-hex-chars>
   key.prod-2027-q1.public=<64-hex-chars>

   # Previous key retained during rolling deploy window (2026 Q4)
   key.prod-2026-q4.master=<64-hex-chars>
   key.prod-2026-q4.public=<64-hex-chars>

   # Emergency revoked key (rejected before decryption)
   # revoked.compromised-key-2026-q3=1
   ```
3. **Never pass secrets in command-line arguments (`argv`)**, commit them to git, store them in SQLite, or place them inside `public/` or `storage/`.

---

## 4. Honest Security Boundaries

WhalePHP **never** claims "100% security", "impossible to reverse engineer", or "100% undetectable".

- **What WhalePHP prevents:** Casual and commercial source theft, file copying/relocation, unauthorized domain reuse, expired-license execution, silent binary or ASCII-armor tampering, web-root source leaks, crash core-dump leaks, accidental secret/source-map commits, AI-assisted semantic reconstruction from comments/local variable names, and inspection via standard PHP debug/opcode extensions (`xdebug`, `vld`, `uopz`, `runkit7`, `pcov`, `phpdbg`, non-root `ptrace`).
- **Inherent physical limit:** Because PHP executes decrypted opcodes on the target server CPU, a **privileged `root` / kernel administrator** with full control over the host OS and hypervisor can always inspect process memory or patch the PHP runtime binary itself. If an algorithm must remain completely hidden from an untrusted host administrator, run that logic behind an authenticated remote SaaS API you control.

---

## 5. Supported Versions

| Version | Security Support |
| --- | --- |
| `1.0.x` (current) | Active security patches, `WPHP03`/`WPHPBC03` hardening, and PHP 8.1–8.5 ABI updates |
| `< 1.0.0` | Upgrade to `1.0.x` (`whalephp` preserves backward-compatible loading of `WPHP02`/`WPHP01` artifacts) |

---

## 6. Reporting a Vulnerability

**Do NOT open a public GitHub issue for security vulnerabilities.**

1. Use **GitHub Private Vulnerability Reporting** (`Security -> Advisories -> Report a vulnerability`) on this repository, or contact the repository owner privately.
2. Include the WALLPHP version (`wallphp-cli version --json`), OS/PHP ABI (`php -v` and `php -i | grep "PHP API"`), minimal reproduction steps, and impact assessment.
3. Never include real customer source code, production keys, or live credentials in a vulnerability report.
4. Maintainers aim to acknowledge valid reports within **48 hours** and coordinate a patched SemVer release before public disclosure.
