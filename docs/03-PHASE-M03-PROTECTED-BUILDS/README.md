# 03 — Phase M03: First Protected Builds

**Status:** Planned  
**Depends on:** M01 and M02  
**Goal:** Produce and validate the first real protected artifacts using official licensed engines.

## Scope

- Separate PHPcube and ionCube build profiles.
- Always build from the original project in an isolated workspace.
- Validate selected engine, target PHP, encoder version and loader requirements before build.
- Capture exit status, bounded logs, duration and output manifest.
- Run protected synthetic fixtures in clean Linux x86_64 environments.
- Generate deployment instructions and build reports.

## Build isolation

- Source directory is read-only to the build workflow.
- Output and temporary workspaces are separate from source.
- Use safe argument arrays, timeouts, cancellation and bounded logs.
- Reject output paths that resolve outside the configured build root.
- Clean temporary data after completion and recover safely after interruption.

## Acceptance criteria

- A synthetic sample is encoded by an official licensed encoder.
- Output executes with the matching official loader on the exact tested PHP target.
- Original source files remain unchanged.
- Build report records source/output hashes, engine and encoder versions, PHP target, loader and Linux environment.
- No vendor loader is redistributed unless permitted by vendor terms.

## Exit gate

At least one engine/target combination passes a reproducible clean-runtime test. Only that exact combination may be marked Supported.
