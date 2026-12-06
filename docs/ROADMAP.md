# WALLPHP — Development Roadmap Summary (`v0.9.0`)

> **Canonical detailed roadmap:** [`docs/08-roadmap/ROADMAP.md`](08-roadmap/ROADMAP.md)  
> **Architecture baselines:** [`ADR-0003`](11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md) | [`ADR-0004`](11-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md)

WALLPHP is built as a **100% first-party, independent proprietary platform** for automated native binary PHP bytecode protection (`WPHP02`/`WPHPBC02` Rust cryptographic core + C PHP Zend extension `wallphp_loader`), modular **4-language code generation** (**Laravel 13**, **Pure Modern PHP**, **Go**, **Rust**), AI opt-out & anti-nulling governance, and Merchant-of-Record licensing.

| Phase | Milestone | Main Output | Current Status |
|---|---|---|---|
| **0** | Product, architecture & security baseline | Specs, UX design system, SQLite + MySQL schema, threat model, AI policy, MoR billing design | **Completed** (PR #3) |
| **1** | Desktop & Owner API foundation | Go 1.26 / Wails v2 / Svelte 5 app, safe scanner, pure-Go SQLite, CLI, Owner API, `AN-001`–`AN-006` | **Completed** (PR #4) |
| **2–3** | Hardened archives & portable fallback | Fuzzed ZIP engine, isolated builds, `WALLPHP-ENV-V1` shared-host fallback, Protection Studio | **Completed** (PR #5) |
| **4** | Laravel 13 Code Studio | Laravel 13 generator, Laravel Security Guard (`LSG-001`–`LSG-012`), live Artisan/HTTP smoke lab | **Completed** (PR #6) |
| **5** | Auto-Bootstrapper & Windows Installer | SHA-256 toolchain bootstrapper (`PHP`/`Go`/`Rust`/`Node`/`Composer`) + NSIS Auto-Installer | **Completed** (PR #6) |
| **6** | First-Party Native PHP Engine (`ADR-0003`) | Rust `wallphp-crypto-rs` (`WPHP01`) + C Zend `wallphp_loader.so`, verified across Linux PHP 8.1–8.5 | **Completed** (PR #6) |
| **7** | Multi-File Import & 1-Click Auto-Encrypt | Drag-and-drop multi-file/folder/ZIP import, auto-managed `~/.wallphp/` vault, bundled `wallphp-encoder.exe` | **Completed** (PR #6) |
| **8** | Production Anti-Leak Engine, VCS & GitHub Ops | Comment/docblock stripping, zero-downtime key rotation, OS core-dump disable, `AN-007`, SemVer `VERSION`, pre-commit hooks, `security-scan.yml` & `release.yml` | **Completed** (PR #6, `v0.8.0`) |
| **9** | **Native Binary PHP Bytecode (`WPHP02`) & 4-Language Code Studio (`ADR-0004`)** | **Zero-source `WPHPBC02` Zend AST-bytecode compiler/loader (PHP 8.1–8.5), unified `Laravel 13` / `Pure PHP` / `Go` / `Rust` Code Studio + live compiler gates, 11 doc fixes** | **Active** (PR #6, `v0.9.0`) |
| **10** | Windows Native PHP DLL, ARM64 & Signed Releases | Windows PHP SDK VC16/VC17 `php_wallphp.dll` CI matrix, Linux ARM64/Alpine loaders, KMS/HSM Owner API, code-signed installers | **Next** |
| **11** | Independent Audit & Ecosystem | Third-party cryptographic & C Zend audit, continuous `cargo-fuzz`, optional `wazero` Wasm plugins | **Planned** |

## Non-Negotiable Delivery Rules

- Zero third-party PHPcube or ionCube licenses required; WALLPHP owns its native bytecode compiler, encoder, and Zend loader end-to-end (`ADR-0003`, `ADR-0004`).
- Every compatibility claim requires reproducible CI or environment evidence (`Verified` vs. `Planned` / `Unknown`).
- Keep Go as the primary application core, Rust for memory-safe native cryptography (`wallphp-crypto-rs`), and narrow C strictly for the PHP Zend ABI (`wallphp_loader`).
- Never commit secrets, `.env` files, private keys, or compiled binaries to git (enforced by `.githooks/pre-commit`, `ci.yml`, and `security-scan.yml`).
- Never promise "100% unbreakable security" against a privileged root host administrator.