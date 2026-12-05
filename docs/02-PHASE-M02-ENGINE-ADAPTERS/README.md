# 02 — Phase M02: Engine Adapters

**Status:** Planned  
**Depends on:** M01  
**Goal:** Add a common, testable integration boundary for official PHPcube and ionCube encoders.

## Scope

- Define a vendor-neutral engine adapter contract.
- Implement PHPcube adapter using documented official interfaces.
- Implement ionCube adapter using documented official CLI options.
- Detect executable, version, license/prerequisite status and environment.
- Maintain a capability registry with source URL and checked date.
- Validate command arguments and capture bounded output.
- Use child processes with argument arrays, timeouts and cancellation.

## Adapter contract

Each adapter reports:
- Engine identifier and installed version.
- License/prerequisite state without exposing credentials.
- Supported source syntax versions.
- Supported encoded target PHP versions.
- Required runtime loader and platform details.
- Supported documented options.
- Capability evidence and last-checked timestamp.

## Test strategy

- Fake encoder processes in CI test argument handling, exit codes, timeout and cancellation.
- Real integration tests run only where the official encoder is installed and validly licensed.
- Never bundle or redistribute vendor binaries/loaders without permission.
- Never chain encoded outputs between vendors unless both vendors explicitly document support.

## Acceptance criteria

- Both adapters implement the same contract.
- Missing tools and invalid license states produce clear errors.
- Unsupported and unknown combinations are not advertised as supported.
- Logs are bounded and secrets are redacted.
- Integration tests identify exact encoder versions.

## Exit gate

Both adapters pass contract tests and have documented, evidence-backed capability records. A detected executable alone does not mean an engine is compatible.
