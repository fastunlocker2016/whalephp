# WALLPHP — Security Engineering Requirements (`v0.8.0`)

> **Authoritative Policies:** [`SECURITY.md`](../../SECURITY.md) | [`docs/05-security/THREAT-MODEL.md`](../05-security/THREAT-MODEL.md) | [`docs/05-security/AI-PROTECTION-AND-ANTI-NULLING.md`](../05-security/AI-PROTECTION-AND-ANTI-NULLING.md)

## 1. Threat Model & Repository Confidentiality

WALLPHP protects proprietary PHP source code, build workspaces, cryptographic vaults, signed license entitlements, and supply-chain integrity.

- **Private Source vs. Public Distribution:** Proprietary application and commercial source repositories MUST remain **Private** on GitHub; only compiled, checksummed, Ed25519-signed release artifacts should be distributed publicly or to customers (`SECURITY.md`).
- **Pre-Commit & CI Leak Prevention:** `.githooks/pre-commit` (`make install-hooks`) and `.github/workflows/security-scan.yml` block `.env`, private keys, `.keyring`, `WALLPHP_NATIVE_KEY`/`WALLPHP_ENVELOPE_KEY`, live cloud/payment tokens, SQLite files, and compiled binaries from entering git history.

## 2. Filesystem, Archive & Process Isolation

- Treat all imported PHP files, ZIP archives, Composer metadata, and child-process output as untrusted input.
- Enforce canonical root confinement; reject `../` traversal, absolute/UNC/drive paths, symlink escapes, duplicate/case-folded collisions, compression bombs, and special files (verified via Go fuzzing: `FuzzSafeArchiveExtract`, `FuzzValidateRelativePath`).
- Never overwrite original source files; stage imports and protected outputs into isolated directories (`~/.wallphp/{imports,encrypted,exports}`).
- Invoke `wallphp-encoder` and PHP runtimes strictly with explicit argument arrays (zero shell interpolation), cleaned environments, timeouts, and bounded stdout/stderr capture. Pass cryptographic keys exclusively via environment variables or `0600` key files — never via `argv`.

## 3. Production Anti-Leak Engine Controls (`WPHP01` + `wallphp_loader` v0.8.0)

- **Vetted Cryptography Only:** AES-256-GCM + RFC 8032 Ed25519 verify-before-decrypt + RFC 5869 HKDF-SHA256 via system OpenSSL 3 `libcrypto` (zero custom ciphers).
- **Comment & Docblock Stripping:** `--strip-comments` strips `//`, `#`, `/* ... */`, and `/** ... */` docblocks inside PHP tags before sealing while preserving PHP 8 `#[Attribute]` metadata, strings, heredocs/nowdocs, and line numbers.
- **In-RAM Zend Compilation & Scrubbing:** `wallphp_loader.so` compiles directly into Zend opcodes via `zend_compile_string()` with **zero userland `eval()`**, **zero temp files**, and immediate `OPENSSL_cleanse` zeroization of keys and decrypted buffers.
- **OS Kernel Core-Dump Disable:** `wallphp.disable_core_dumps=1` (default ON) invokes `prctl(PR_SET_DUMPABLE, 0)` (Linux) and `setrlimit(RLIMIT_CORE, {0, 0})` (POSIX) in `PHP_MINIT`.
- **Anti-Introspection & Path Redaction:** Under `wallphp.strict_runtime=1`, blocks `xdebug`, `vld`, `uopz`, `runkit7`, `spx`, `xhprof`, `tideways_xhprof`, `pcov`, `zend_test`, `phpdbg` SAPI, and Linux `TracerPid`. Optional `wallphp.hide_error_paths=1` redacts server paths in `E_COMPILE_ERROR` messages.
- **Zero-Downtime Key Rotation:** `wallphp.key_file` (`chmod 0600`, stored outside webroot) supports multiple `key.<key_id>.master` / `key.<key_id>.public` pairs simultaneously.

## 4. Anti-Nulling, Secret-Leak Audit & Supply Chain

- Every protected build is signed with an Ed25519 `manifest.sig` and audited against static rules **`AN-001`–`AN-007`** (NUL bytes, `eval(base64_decode(...))` stubs, nulled bypass markers, runtime hook tamper calls, missing AI opt-out directives, exposed `.map`/debug calls, and leaked private keys or live API tokens).
- Production frontend bundles disable source maps (`sourcemap: false` verified in CI and `security-scan.yml`).
- Automated CI runs `govulncheck`, `npm audit --omit=dev --audit-level=high`, Rust `clippy -D warnings`, and Go `-race` tests.

## 5. Honest Security Limitations

No software can guarantee that PHP code executing on a server is impossible to inspect by a sufficiently privileged `root` or hypervisor administrator. WALLPHP raises reverse-engineering cost substantially without ever promising "100% unbreakable" protection. Keep ultra-sensitive secrets or proprietary algorithms behind an authenticated server-side API you control.