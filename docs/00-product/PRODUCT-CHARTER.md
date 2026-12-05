# WALLPHP Product Charter

## Working identity
**WALLPHP — Secure Code Generation & Protection Platform**  
Tagline: **Generate. Protect. Validate. Deploy.**

WALLPHP is a working title, not a confirmed trademark or available domain. Keep the repository slug whalephp until the owner approves a rename after availability checks.

## Vision
A professional desktop workspace to generate maintainable application source, protect proprietary PHP code with licensed vendor engines, validate deployment compatibility and manage customer licensing.

## Product pillars

### Code Studio
Generate complete editable projects from explicit requirements and approved templates:
- PHP: official Laravel application skeleton and supported starter kits.
- Go: idiomatic HTTP API/service templates.
- Rust: idiomatic service templates, for example Axum-based.
Output includes source, configuration examples, migrations, tests, CI, deployment files, documentation and dependency inventory.

### Protection Studio
Integrate official licensed PHPcube and ionCube tools. Support single files, file lists, directories and ZIP input. Provide dry-run, preflight, manifests and reports. Preserve originals. Keep vendor capabilities separate.

### Runtime & Extension Manager
Inspect PHP CLI and web SAPI separately. Identify PHP version, module API, architecture, NTS/ZTS, debug mode, compiler runtime and libc. Detect installed extensions and vendor loaders. Never modify production PHP configuration without approval and rollback guidance.

### Validation Lab
Test generated source before protection; test protected output with exact vendor loader/runtime; maintain compatibility evidence; validate Ubuntu and Windows independently; add cPanel/Hostinger profiles based on actual capabilities.

### Owner Console
Manage customers, roles, products, license lifecycle, activations, entitlements and audit records.

## Non-goals
- Reimplement PHPcube or ionCube.
- Build a proprietary PHP VM or Zend fork in MVP.
- Decode third-party protected files or bypass vendor licensing.
- Claim all generated applications are production-ready without tests.
- Claim every hosting provider supports custom native extensions.

## Success measures
Reproducible project scaffolding; source unchanged during protection; safe file/folder/ZIP processing; clear prerequisites; reproducible compatibility evidence; deployment packages containing only required licensed components.