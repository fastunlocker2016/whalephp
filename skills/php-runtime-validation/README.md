# PHP Runtime Validation Declarative Skill Pack (`pack.php-runtime-validation`)

## Overview
Provides declarative PHP ABI fingerprinting checklists, CLI vs Web/FPM SAPI separation rules, and read-only vendor preflight criteria for licensed PHPcube V2 and ionCube Encoder 15 deployments.

## Declared Capabilities
- `php:inspect` — Read-only allowlisted PHP binary inspection rules (`-v`, `-m`, `--ini` via argument arrays).
- `vendor:preflight` — Read-only Phase 1 preflight contracts using canonical compatibility status vocabulary (`Verified`, `Vendor-stated`, `Planned`, `Blocked`, `Unsupported`, `Unknown`).
- `report:export` — Structured ABI compatibility reports.

## Compatibility Honesty Invariants
- Never assume PHP CLI matches Web/FPM/Apache SAPI configuration or loaded extensions.
- Match exact PHP minor version, `ZEND_MODULE_API_NO`, OS, CPU architecture, NTS/ZTS, debug mode, compiler runtime (MSVC on Windows), and libc (`glibc` vs `musl` on Linux).
- Never extrapolate a passing Ubuntu test to Windows or vice versa.
- Mark shared-hosting targets `Blocked` when required Zend extensions are absent and cannot be installed.
