# WALLPHP — Secure Code Generation & Protection Platform

**Working name:** WALLPHP  
**Repository:** fastunlocker2016/whalephp (slug retained pending approval)  
**Tagline:** Generate. Protect. Validate. Deploy.

WALLPHP is the proposed evolution of WHALE PHP PROTECT into a multi-language application generation, PHP protection orchestration, licensing, and deployment-validation platform.

> **Status:** This repository currently contains the architecture and implementation specifications. It is not yet a production encoder, proprietary runtime loader, or guarantee of production-ready generated applications.

## Product pillars

1. **Code Studio:** generate editable Laravel/PHP, Go and Rust application projects.
2. **Protection Studio:** integrate official, licensed PHPcube and ionCube encoders.
3. **Build Engine:** process one file, selected files, directories and ZIP archives safely.
4. **Runtime & Extension Manager:** inspect PHP ABI and platform prerequisites; stage only vendor-authorized runtime files.
5. **Validation Lab:** test generated/protected applications on reproducible Ubuntu and Windows environments and hosting profiles.
6. **Owner Console:** manage customers, product plans, license keys, activations and audit records.

Code generation and source protection are separate pipelines. Generated Laravel, Go or Rust code is not automatically encrypted. PHP protection requires a compatible licensed runtime engine.

## Technology direction

| Layer | Baseline |
|---|---|
| Primary application language | Go |
| Desktop shell | Wails |
| UI | Svelte + TypeScript |
| Owner API | Go HTTP service |
| Desktop database | SQLite |
| Owner database | MySQL |
| PHP protection | Official PHPcube / ionCube adapters |
| Native PHP ABI work | C/C++ or Rust with narrow C ABI, only if justified |

Go executables are not PHP Zend extensions. A real PHP extension must match the exact PHP ABI, OS, architecture, thread-safety mode, compiler/runtime and libc combination.

## Documentation

- [Documentation index](docs/README.md)
- [Product charter](docs/00-product/PRODUCT-CHARTER.md)
- [System architecture](docs/01-architecture/SYSTEM-ARCHITECTURE.md)
- [Engine design](docs/01-architecture/ENGINE-DESIGN.md)
- [DLL and extension layout](docs/01-architecture/ARTIFACT-AND-EXTENSION-LAYOUT.md)
- [Code generation](docs/02-code-generation/CODE-GENERATION.md)
- [Protection pipeline](docs/03-protection/PROTECTION-PIPELINE.md)
- [Compatibility matrix](docs/04-platforms/COMPATIBILITY-MATRIX.md)
- [Threat model](docs/05-security/THREAT-MODEL.md)
- [Test strategy](docs/06-testing/TEST-STRATEGY.md)
- [Phase 1 implementation blueprint](docs/07-implementation/PHASE-1-IMPLEMENTATION-BLUEPRINT.md)
- [Roadmap](docs/08-roadmap/ROADMAP.md)
- [Antigravity instructions](AGENTS.md)

## Non-negotiable engineering rules

- No universal 100% compatibility or unbreakable-protection claim.
- Never redistribute PHPcube/ionCube binaries unless the vendor license permits it.
- Never upload source code remotely by default.
- Never overwrite source during a protection build.
- Never label generated code production-ready until it passes required gates.
- Never store signing private keys in desktop clients or public repositories.

## Current delivery status

The Phase 1 implementation blueprint is documented, but the desktop application, scanner, database and UI are not yet implemented. Roadmap items remain planned until code is merged and CI/test evidence exists.
