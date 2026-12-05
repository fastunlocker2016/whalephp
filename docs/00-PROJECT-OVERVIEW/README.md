# 00 — Project Overview

## Product

WHALE PHP PROTECT is a Windows desktop application that orchestrates officially licensed PHP protection engines, inspects PHP projects, validates target runtimes and manages WHALE customer entitlements.

## Product goals

- Provide a safe, repeatable workflow for protecting PHP projects.
- Integrate official PHPcube and ionCube tools through documented interfaces.
- Track PHP source, encoder and runtime-loader compatibility separately.
- Target Linux x86_64 deployments.
- Support PHP 8.0 through 8.6 as explicit test targets and detect future PHP releases.
- Provide reproducible reports and evidence for every supported combination.
- Keep WHALE owner licensing separate from vendor encoder licensing.

## Non-goals

- Reimplementing PHPcube or ionCube.
- Creating a custom PHP runtime or proprietary loader.
- Circumventing vendor licensing or redistribution restrictions.
- Claiming protection is impossible to reverse or inspect.
- Claiming a PHP version is supported before validation.

## Architecture baseline

| Layer | Technology | Responsibility |
|---|---|---|
| Desktop | C# WPF / supported .NET LTS | UI and workflow |
| Native core | Rust | Scanning, manifests, process orchestration |
| Interop | Minimal C ABI / C17 only if needed | Narrow native boundary |
| Local data | SQLite | Project and build metadata |
| Owner API | PHP + MySQL | WHALE accounts and licenses |
| Runtime target | Linux x86_64 | Customer deployment validation |

## User workflow

1. Import a PHP project.
2. Inspect source and Composer requirements.
3. Select PHP target and protection engine.
4. Review vendor capability and prerequisite status.
5. Run a dry-run or authorized vendor build.
6. Validate output in a clean Linux runtime.
7. Review/export the report and deployment instructions.

## Project-wide definition of done

A feature is complete only when implementation, tests, security review where applicable, documentation and reproducible evidence are present. Vendor-dependent behavior must use official licensed software.
