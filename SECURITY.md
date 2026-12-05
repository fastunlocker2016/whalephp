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
     - Protected PHP application builds (`WPHP01` encrypted `.php` files + `manifest.sig` + AI opt-out directives)
     - Native PHP Zend loader binaries (`wallphp_loader_php8.x.so` matched to exact PHP ABI)
     - Desktop installers (`WALLPHP-Setup-Windows-amd64.exe`) and `SHA256SUMS.txt` + `build-provenance.json`
   - **Zero** plaintext proprietary PHP source, **zero** Ed25519 signing seeds, and **zero** `.env` or vault files are ever included in distribution artifacts.

---

## 2. Production Anti-Leak Defense-in-Depth Controls

| Layer | Control | Implementation |
| --- | --- | --- |
| **Developer Workstation** | Local pre-commit leak prevention | `.githooks/pre-commit` (`make install-hooks`) blocks `.env`, `.pem`/`.key`, `.keyring`, native binaries, and leaked API/WALLPHP hex secrets before commit. |
| **CI & Supply Chain** | Automated security & vulnerability gates | `.github/workflows/security-scan.yml` runs tracked-file secret/hygiene audit, `govulncheck`, `npm audit --omit=dev --audit-level=high`, Rust `clippy -D warnings`, and `AN-001`..`AN-007` static checks. |
| **Build Pipeline** | Comment & docblock stripping + isolated build | `wallphp-encoder encrypt --strip-comments` strips developer comments and `/** ... */` docblocks (preserving PHP 8 `#[Attribute]` and line numbers) before sealing into `WPHP01` in isolated output directories; originals stay strictly read-only. |
| **Artifact Cryptography** | Vetted primitives (zero custom ciphers) | Per-file HKDF-SHA256 keys from 256-bit master key + 96-bit CSPRNG nonce, AES-256-GCM authenticated encryption binding `product_id`/`rel_path`/`allowed_domain`/expiry/flags in AAD, wrapped in an RFC 8032 Ed25519 signature verified **before** decryption. |
| **Artifact Integrity Audit** | Anti-nulling & secret-leak scan (`AN-001`..`AN-007`) | Rejects NUL bytes, `eval(base64_decode(...))` stubs, nulled bypass markers, runtime hook tamper calls, exposed `.map`/debug calls, and leaked private keys or live tokens. |
| **Production PHP Server** | Native Zend compilation + OS hardening | `wallphp_loader.so` hooks `zend_compile_file()` directly into Zend opcodes in RAM with **zero userland `eval()`**, **zero temp files**, immediate `OPENSSL_cleanse` memory zeroization, OS core-dump disable (`prctl(PR_SET_DUMPABLE, 0)` + `RLIMIT_CORE=0`), hostile extension/debugger rejection (`xdebug`, `vld`, `uopz`, `runkit7`, `pcov`, `zend_test`, `spx`, `xhprof`, `phpdbg`, Linux `TracerPid`), and optional `wallphp.hide_error_paths=1`. |
| **Zero-Downtime Key Rotation** | Multi-key `0600` server keyring | `wallphp.key_file` outside webroot (`chmod 0600`, owned by PHP-FPM service user) supports simultaneous `key.<key_id>.master` / `key.<key_id>.public` entries so keys can be rotated across releases without downtime. |

---

## 3. Production Server Key Management Rules

1. **Keep signing private keys offline / on the build server only.** The production PHP server NEVER receives the Ed25519 signing seed — only the Ed25519 **public key** and the AES-256 decryption master key.
2. **Store keys outside the webroot with `0600` permissions:**
   ```ini
   ; /etc/php/8.3/fpm/conf.d/99-wallphp.ini
   extension=/usr/lib/php/wallphp/wallphp_loader_php8.3.so
   wallphp.key_file=/etc/wallphp/production.keyring
   wallphp.strict_runtime=1
   wallphp.disable_core_dumps=1
   wallphp.hide_error_paths=1
   ```
   ```bash
   sudo chown root:www-data /etc/wallphp/production.keyring
   sudo chmod 0640 /etc/wallphp/production.keyring
   ```
   Example `/etc/wallphp/production.keyring` supporting zero-downtime key rotation:
   ```ini
   # Active production key (2027 Q1)
   key.prod-2027-q1.master=<64-hex-chars>
   key.prod-2027-q1.public=<64-hex-chars>

   # Previous key retained during rolling deploy window (2026 Q4)
   key.prod-2026-q4.master=<64-hex-chars>
   key.prod-2026-q4.public=<64-hex-chars>
   ```
3. **Never pass secrets in command-line arguments (`argv`)**, commit them to git, store them in SQLite, or place them inside `public/` or `storage/`.

---

## 4. Honest Security Boundaries

WALLPHP **never** claims "100% security", "impossible to reverse engineer", or "100% undetectable".

- **What WALLPHP prevents:** Casual and commercial source theft, file copying/relocation, unauthorized domain reuse, expired-license execution, silent binary tampering, web-root source leaks, crash core-dump leaks, accidental secret/source-map commits, and inspection via standard PHP debug/opcode extensions (`xdebug`, `vld`, `uopz`, `runkit7`, `pcov`, `phpdbg`, non-root `ptrace`).
- **Inherent physical limit:** Because PHP executes decrypted opcodes on the target server CPU, a **privileged `root` / kernel administrator** with full control over the host OS and hypervisor can always inspect process memory or patch the PHP runtime binary itself. If an algorithm must remain completely hidden from an untrusted host administrator, run that logic behind an authenticated remote SaaS API you control.

---

## 5. Supported Versions

| Version | Security Support |
| --- | --- |
| `0.8.x` (current) | Active security patches and PHP 8.1–8.5 ABI updates |
| `< 0.8.0` | Upgrade to `0.8.x` |

---

## 6. Reporting a Vulnerability

**Do NOT open a public GitHub issue for security vulnerabilities.**

1. Use **GitHub Private Vulnerability Reporting** (`Security -> Advisories -> Report a vulnerability`) on this repository, or contact the repository owner privately.
2. Include the WALLPHP version (`wallphp-cli version --json`), OS/PHP ABI (`php -v` and `php -i | grep "PHP API"`), minimal reproduction steps, and impact assessment.
3. Never include real customer source code, production keys, or live credentials in a vulnerability report.
4. Maintainers aim to acknowledge valid reports within **48 hours** and coordinate a patched SemVer release before public disclosure.
