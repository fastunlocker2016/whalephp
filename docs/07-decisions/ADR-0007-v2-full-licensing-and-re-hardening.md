# ADR-0007: WhalePHP `v2.0.0` Full Commercial Licensing, Runtime/Builder Loader Split, `WPHP04` Hardening & MySQL 8.x Owner Authority

- **Status:** Accepted (User-Finalized Plan, 2026-12-06)
- **Date:** 2026-12-06
- **Supersedes / Extends:** [ADR-0002](ADR-0002-payments-plugins-ai-policy.md), [ADR-0003](ADR-0003-first-party-native-php-engine-and-rust-core.md), [ADR-0005](ADR-0005-anti-ai-bytecode-hardening-and-catastrophe-isolation.md), [ADR-0006](ADR-0006-whalephp-v1-armored-wphp03-and-repo-reorg.md)

## Context

A red-team security and reverse-engineering audit of WhalePHP `v1.0.0` (`commit 3f61ef9`) identified ten concrete gaps preventing full commercial licensed operation:

1. `bin/native/whalephp_php8.3.so` exported **1,846 dynamic ELF symbols** (`nm -D`), including `wallphp_native_open_payload`, `wallphp_bc_serialize_ast`, `aes_256_gcm_decrypt`, and Rust `gimli`/`rustc_demangle` tables — enabling `dlopen()` + `dlsym()` offline decryption-oracle attacks.
2. Build-time AST serialization (`whalephp_compile_bytecode`) shipped inside the same production runtime `.so` deployed to customer servers.
3. `wallphp_loader.c` executed `wallphp_detect_hostile_runtime()` *after* decryption, relied on mutable userland `$_SERVER['HTTP_HOST']` (trivially spoofable in an unprotected entrypoint), performed a TOCTOU double-open file read, and did not inspect Zend's `zend_extensions` list, `LD_PRELOAD`/`LD_AUDIT`, or `/proc/self/maps`.
4. Production PHP servers lacked a separate Ed25519-signed runtime license certificate (`.whalelic`), an Ed25519-signed revocation list (`revocations.sig.json`), and a monotonic anti-clock-rollback watermark.
5. Desktop (`internal/app`) and CLI (`cmd/wallphp-cli`) stored verified `.walllic` state only in volatile RAM, did not persist licenses or watermarks to SQLite, did not verify `DeviceIDHash`, and did not gate production features.
6. Owner API (`cmd/wallphp-api`) wired ephemeral in-memory stores instead of a durable MySQL 8.x repository layer matching `migrations/mysql/001_initial_owner_schema.sql`.

## Decisions

### Decision 1 — Split Production Runtime Loader vs. Build-Only Extension & Lock ELF Exports to 1 Symbol
- Compile customer-deployable `whalephp_php8.x.so` with `-DWHALEPHP_RUNTIME_ONLY=1`, `-fvisibility=hidden`, `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, `-Wl,--version-script=whalephp.map`, `-Wl,--exclude-libs,ALL`, `-Wl,-z,relro,-z,now`, and Rust `[profile.release]` (`panic = "abort"`, `lto = "fat"`, `codegen-units = 1`, `strip = "symbols"`).
- Export **exactly one** dynamic ELF symbol (`get_module`), enforced automatically in CI.
- Compile a separate workstation/CI-only `whalephp_builder_php8.x.so` containing `whalephp_compile_bytecode()` so AST serialization code never ships to customer production servers.
- Run hostile-runtime detection (10 PHP modules + `zend_extensions` allowlist + `phpdbg` + `LD_PRELOAD`/`LD_AUDIT` + Linux `TracerPid` & `/proc/self/maps`) **BEFORE** key loading and decryption, use a single `open()` + `fstat(S_ISREG)` atomic read, and read immutable SAPI request headers / admin INI rather than mutable `$_SERVER['HTTP_HOST']`.

### Decision 2 — Hybrid Ed25519 `.whalelic` Runtime Licenses + Signed CRL + Monotonic Watermark
- Introduce Ed25519-signed customer application runtime licenses (`.whalelic`, domain `"whalephp-runtime-license-v1\n"`) verified inside `native/wallphp-crypto-rs/src/license.rs` and enforced inside `whalephp.so` BEFORE decryption, binding `product_id`, `key_id`, `allowed_domains`, `allowed_server_ips`, optional `machine_fingerprint_sha256`, `min/max_php_id`, `not_before`/`expires_at`, `features[]`, and optional AES-256-GCM wrapped master key.
- Introduce Ed25519-signed Certificate/Key Revocation Lists (`revocations.sig.json`, domain `"whalephp-crl-v1\n"`) and optional HMAC-protected monotonic clock-rollback watermarks (`whalephp.watermark_file`).
- Expose read-only native C PHP functions (`whalephp_license_status()`, `whalephp_license_has_feature()`, `whalephp_license_require()`) directly from `whalephp.so` so applications enforce feature entitlements in native C rather than patchable userland PHP.

### Decision 3 — `WPHP04` / `WPHPBC04` Hardened Bytecode (Zero External Rust Crates Preserved)
- Add `WPHPBC04` supporting a per-file HKDF/SHA-256-CTR keyed **string-literal vault** (`FLAG_STRING_VAULT = 1 << 8`), opt-in `final class` **private-symbol alpha-renaming** (`FLAG_PRIVATE_SYMBOLS_STRIPPED = 1 << 9`), `FLAG_LICENSE_REQUIRED = 1 << 10`, optional `whalephp.scrub_debug_info=1`, and OPcache `zend_add_system_entropy("whalephp", "format", "WPHP04-2.0.0", 12)`.
- Maintain 100% backward-compatible runtime loading of `WPHP03`, `WPHP02`, and `WPHP01`.

### Decision 4 — Workstation & CLI Limited Evaluation Mode + Persistent SQLite License Gate
- Desktop (`cmd/wallphp`) and CLI (`cmd/wallphp-cli`) enforce **Limited Evaluation Mode** via `internal/licensing/gate.go` persisted in SQLite (`003_license_state.sql`):
  - **Evaluation / Unlicensed:** Read-only inspection, PHP ABI probes, AI/REG audits, dry-run plans, and watermarked 7-day sample demos remain free.
  - **Pro / Enterprise (`.walllic`):** Verified Ed25519 `.walllic` bound to salted `DeviceIDHash`, bounded offline grace, monotonic clock watermark, and signed CRL unlocks production `WPHP03`/`WPHP04` encryption, multi-file auto-encrypt, 4-language Code Studio export, and `.whalelic` / CRL minting.

### Decision 5 — Production MySQL 8.x Driver & Owner API Storage (`internal/storage/mysql`)
- Add the standard, widely audited pure-Go MySQL driver (`github.com/go-sql-driver/mysql`) to `go.mod` to implement `licensing.Store` and `billing.EventStore` against MySQL 8.x (`migrations/mysql/001_initial_owner_schema.sql` + `002_revocations_and_app_licenses.sql`) with `SELECT ... FOR UPDATE` atomic seat-quota locking and `(provider, provider_event_id)` webhook deduplication.
- Fail closed on `cmd/wallphp-api` startup when `WALLPHP_MYSQL_DSN` is absent unless `WALLPHP_DEV_MEMORY_STORE=true` or `WALLPHP_DEV_EPHEMERAL_KEYS=true` is explicitly set for local development.
- Define a pluggable `licensing.CryptoSigner` interface so production deployments can back Ed25519 signing with AWS KMS, HashiCorp Vault, or offline HSMs without storing private keys in MySQL, git, or desktop builds.

## Honest Security Boundary (`REG-12`)

WhalePHP `v2.0.0` closes static symbol oracle attacks, pre-decrypt debugger leaks, userland `HTTP_HOST` spoofing, unsigned revocation bypasses, clock rollbacks, unlicensed workstation bypasses, and ephemeral API state. It still acknowledges that no client-side PHP loader can mathematically stop a privileged `root` host administrator inspecting live CPU/RAM execution; irreplaceable Tier-0 formulas belong behind an authenticated remote service boundary.
