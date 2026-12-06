# WALLPHP Artifact, Binary, and PHP Zend Extension Layout

## Application Binaries Are Not PHP Extensions
WALLPHP desktop (`wallphp.exe` / `wallphp`), CLI (`wallphp-cli`), and Owner API (`wallphp-api`) are compiled **Go** applications, while `wallphp-encoder` is a **Rust** CLI binary. A PHP Zend runtime loader is a separate **native C ABI shared module** (`wallphp_loader.so` on Linux, `php_wallphp.dll` on Windows) linked statically against `libwallphp_crypto.a` / `wallphp_crypto.lib` and compiled against the exact PHP minor version's `ZEND_MODULE_API_NO`.

See [ADR-0003](../11-decisions/ADR-0003-first-party-native-php-engine-and-rust-core.md) and [ADR-0004](../11-decisions/ADR-0004-native-php-bytecode-and-multilang-codegen.md).

## Actual Repository Source Tree
```text
whalephp/
├── AGENTS.md
├── VERSION                                 # Authoritative SemVer version (0.9.0)
├── SECURITY.md / CHANGELOG.md / CONTRIBUTING.md / PRIVACY.md
├── .agents/
│   ├── rules/{architecture,security,testing}.md
│   ├── skills/wallphp-*/SKILL.md
│   └── environment.json
├── .githooks/pre-commit                    # Local anti-leak & forbidden binary hook
├── cmd/
│   ├── wallphp/                            # Wails v2 desktop GUI (-tags desktop,production)
│   ├── wallphp-cli/                        # Headless CLI & loopback JSON-RPC preview server
│   └── wallphp-api/                        # Go Owner API (MySQL 8.x + MoR + Ed25519 authority)
├── frontend/
│   └── src/{components,lib,styles,views}/  # Svelte 5 + TypeScript + Vite 8 (10 views)
├── internal/
│   ├── aipolicy/                           # Static AI opt-out pack, Ed25519 manifests, AN-001..AN-007
│   ├── app/                                # DesktopApp use-case bindings (41 RPC methods) & Auto-Encrypt
│   ├── archive/                            # Hardened ZIP engine (FuzzSafeArchiveExtract)
│   ├── billing/                            # PaymentProvider + Paddle/Polar/Stripe MoR adapters
│   ├── bootstrap/                          # SHA-256 verified runtime/compiler bootstrapper
│   ├── clock/                              # Deterministic clock & CSPRNG ID generator
│   ├── codegen/                            # 4-Language Code Studio (Laravel 13, PHP, Go, Rust) & LSG-001..LSG-012
│   ├── config/                             # Typed config & resource limit defaults
│   ├── jobs/                               # Persistent cancellable job state machine
│   ├── licensing/                          # Offline/online Ed25519 entitlement verifier
│   ├── nativeengine/                       # First-party WPHP02/WPHP01 orchestrator & live PHP server demo
│   ├── plugins/                            # Tier-1 adapter registry (planned Tier-2 wazero Wasm)
│   ├── privacy/                            # GDPR/CCPA policy summary & secret redaction
│   ├── project/                            # Read-only project registry & stack detector
│   ├── protection/                         # Isolated protection builder, DefaultLaravelPolicy, WALLPHP-ENV-V1
│   ├── report/                             # Deterministic JSON/Markdown report writer + SHA-256 check
│   ├── runtimephp/                         # PHP CLI vs Web/FPM ABI & introspection inspector
│   ├── scanner/                            # Root-confined read-only filesystem scanner
│   ├── skills/                             # Tier-1 Ed25519-signed Skill Pack verifier
│   ├── storage/{sqlite,mysql}/             # pure-Go modernc.org/sqlite + MySQL 8.x schemas & repos
│   ├── vendoradapter/                      # Optional legacy external adapter contracts (not required)
│   └── version/                            # SemVer ldflags metadata
├── native/
│   ├── wallphp-crypto-rs/                  # Zero-external-crate Rust WPHP02/WPHP01 crypto core + wallphp-encoder
│   └── wallphp-zend-ext/                   # Narrow C PHP Zend extension (wallphp_loader.c, wallphp_bytecode.c, config.m4, config.w32)
├── packaging/
│   └── windows/wallphp-installer.nsi       # NSIS 3 per-user Windows Auto-Installer
├── policies/ai-directives/                 # Canonical static AI opt-out templates
├── scripts/                                # Hook installer & build helper scripts
├── docs/                                   # Canonical architecture, security, UX, roadmap & ADRs
└── .github/workflows/                      # ci.yml, security-scan.yml, release.yml
```

## Release & Managed Runtime Layout
```text
dist/
├── desktop/{windows-amd64/WALLPHP-Setup-Windows-amd64.exe,linux-amd64/wallphp}
├── cli/{linux-amd64/wallphp-cli,windows-amd64/wallphp-cli.exe}
├── api/{linux-amd64/wallphp-api,windows-amd64/wallphp-api.exe}
├── native/
│   ├── wallphp-encoder                     # Linux x86_64 Rust encoder
│   ├── wallphp-encoder.exe                 # Windows x64 Rust encoder
│   └── wallphp_loader_php{8.1,8.2,8.3,8.4,8.5}.so  # Per-minor ABI Linux x86_64 NTS Zend loaders
└── checksums.sha256
```

On developer workstations, automated imports and encrypted outputs live strictly outside source trees inside `~/.wallphp/{imports,encrypted,exports,vault}` with `0700`/`0600` permissions on `vault/`.

## PHP Extension ABI Dimensions & `WPHPBC02` Bytecode Binding
Every compiled `wallphp_loader` module and every `WPHP02` (`WPHPBC02`) bytecode payload records and enforces:
- Exact PHP minor version & `ZEND_MODULE_API_NO`:
  - PHP 8.1 → `20210902`
  - PHP 8.2 → `20220829`
  - PHP 8.3 → `20230831`
  - PHP 8.4 → `20240924`
  - PHP 8.5 → `20250925`
- CPU architecture (`x86_64` / `aarch64`), thread safety (`NTS` / `ZTS`), build mode (`Release` / `Debug`), OS ABI (`glibc` / `musl` on Linux; MSVC toolset on Windows), and SAPI (`cli`, `cli-server`, `fpm-fcgi`, `apache2handler`).

## Production `php.ini` Configuration Example (Linux)
```ini
extension=/absolute/path/to/wallphp_loader_php8.3.so
wallphp.key_file=/etc/wallphp/runtime-keyring.env
wallphp.strict_runtime=1
wallphp.disable_core_dumps=1
wallphp.hide_error_paths=1
```
Store `runtime-keyring.env` with `chmod 0600` strictly **outside** webroot. Check CLI and PHP-FPM/Apache `php.ini` separately; never modify production INI or restart services without operator approval.

## Distribution Hygiene
- **Never commit** compiled `.so`, `.dll`, `.exe`, `.a`, `.lib`, `.sqlite`, `.env`, or private keys to Git (enforced by `.gitignore`, `.githooks/pre-commit`, `ci.yml`, and `security-scan.yml`).
- Never bundle or redistribute third-party vendor loaders without verified redistribution rights.
- Record SHA-256 checksums, source commit SHA, PHP/API fingerprint, OS/arch/libc, and reproducible CI evidence in every release manifest.
