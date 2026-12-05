# WALLPHP Test Strategy

## Test pyramid
Unit tests; component tests with fake vendor executables; integration with licensed CLI/PHP/MySQL; E2E UI; exact compatibility tests; security fuzzing and audits.

## Laravel/PHP generation
Composer validation and lockfile reproducibility; PHP syntax; framework boot; route/config cache; migrations up/down; factories/seeders; auth/policies; queue/events/notifications/scheduler; PHPUnit/Pest; Pint; PHPStan/Larastan where configured; dependency audit; secret scan; clean Ubuntu deployment smoke test.

## Go generation
gofmt, go vet, go test ./..., race detector for concurrent code, API contract/database migration tests, govulncheck or equivalent, Windows/Ubuntu cross-build and smoke tests.

## Rust generation
cargo fmt --check, cargo clippy -- -D warnings, cargo test, dependency audit, integration and target build tests.

## Protection pipeline
Test single file, multi-file, manifest, folder and ZIP; malformed PHP; exclusions; source hashes unchanged; output manifest; cancellation/timeouts/crashes; disk/permission failures; invalid/expired vendor license; missing encoder/loader; unsupported PHP; CLI/FPM mismatch.

## Archive/filesystem security
Test ../, absolute, drive and UNC paths; symlink escapes; duplicate/case-fold/Unicode collisions; compression bombs; huge entry counts; nested archives; long paths; encrypted archives; malformed ZIP metadata; Windows reserved names/ADS; Linux symlink/hardlink behavior. Fuzz archive parser and path canonicalization.

## Native extension tests (only if later approved)
Build exact PHP API/minor, NTS/ZTS, debug/release, architecture, libc/compiler matrix. Test load/unload, startup/shutdown, CLI/FPM, multiple workers, sanitizers, fuzzing, malformed payloads, signature failure, expiry, tampering and ABI mismatch fail-closed behavior.

## Platform evidence
Record OS image/release, PHP build/API/SAPI, NTS/ZTS/debug, architecture, libc/toolset, encoder/loader versions, required extensions, test commit/suite, pass/fail and artifact hashes.

## UI tests
First-run, keyboard navigation/focus, scaling, themes, empty/loading/offline/warning/blocked/failed/cancelled/success states, progress/cancellation, contrast and visual regression.

## Release gates
Formatting/lint, unit/integration/E2E, dependency/license scans, SBOM, secret scan, signed artifacts, installer/upgrade/rollback, backup/restore and human review. Never report tests passed unless actually run.