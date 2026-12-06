---
name: wallphp-release-gate
description: Execute WALLPHP pre-merge and release-candidate quality, security, accessibility, cross-platform CI, and evidence verification gates without skipping checks or overclaiming readiness.
---

# WALLPHP Release & Quality Verification Gate

Use this skill before opening a pull request, closing a roadmap phase, or cutting any release candidate in WALLPHP (`whalephp`).

## Authoritative References
- `AGENTS.md` and `.agents/rules/testing.md`
- `docs/05-testing/TEST-STRATEGY.md`
- `docs/06-roadmap/ENGINEERING-PLAN.md`
- `docs/01-architecture/UI-UX.md` and `docs/01-architecture/DESIGN-SYSTEM.md`

## Mandatory Honesty Rule
- Report **exact commands, tool versions, and pass/fail outputs**.
- **Never** claim a test passed if it was not executed in this environment.
- **Never** extrapolate a green Ubuntu run as evidence for Windows (or vice versa).
- **Never** label generated code or builds as "100% production-ready", "100% compatible", or "100% secure".

## Gate Checklist

### 1. Go Core & Owner API Gates (when `go.mod` exists)
- Formatting: `gofmt -l .` returns zero files.
- Static analysis: `go vet ./...` exits `0`.
- Tests + Race detector: `go test -race -count=1 ./...` exits `0`.
- Security & vulnerabilities: `govulncheck ./...` reports no unresolved critical/high issues.
- Negative & fuzzing coverage:
  - Archive/scanner: traversal, symlink escape, bombs, collisions, resource caps + `go test -fuzz`.
  - Process adapters: timeout, cancellation, non-zero exit, malformed/truncated output, secret redaction.
  - Billing/licensing: invalid signature, replay, duplicate webhook, revocation, offline expiry.

### 2. Frontend & Accessibility Gates (when `frontend/package.json` exists)
- Committed lockfile verified via `npm --prefix frontend ci`.
- Type check, lint, unit/component tests, and production build all exit `0`.
- UI verification across both **Dark Neutral** and **Crisp Daylight** themes:
  - WCAG 2.1 AA contrast (`>= 4.5:1` text, `>= 3.0:1` UI controls/focus rings).
  - Complete keyboard-only flow, visible `2px` `:focus-visible` rings, `prefers-reduced-motion` support.
  - All 6 operational states tested (Empty, Loading, Success, Warning, Blocked/Error, Offline) + destructive confirmations.
  - Zero forbidden clichés (no purple-on-dark, neon glows, pulsing badges, gradient headlines, grid/mesh backgrounds, over-nested cards).

### 3. Language-Native Code Generation Gates (Phase 2+)
- **Laravel/PHP:** Composer validate, PHP syntax, framework boot, migrations up/down, feature tests, Pint, PHPStan/Larastan, dependency audit, Ubuntu deployment smoke test.
- **Go:** `gofmt`, `go vet`, `go test -race`, `govulncheck`, independent Ubuntu & Windows build checks.
- **Rust:** `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, dependency audit.

### 4. Config, Policy & Skill Integrity Gates (All Phases)
- Validate JSON syntax: `jq . .agents/environment.json policies/ai-directives/well-known/ai.json policies/ai-directives/well-known/tdmrep.json`.
- Validate all `.agents/skills/*/SKILL.md` frontmatter (`name` matches folder name, non-empty `description`, `< 300` lines).
- Confirm `.agents/environment.json` `install` command runs idempotently twice in a row.
- Verify all markdown links in `README.md` and `docs/README.md` resolve to existing files.

### 5. Security & Release Blockers (Hard Stop)
Block merge or release immediately if ANY of the following exist:
- Unresolved critical/high CVE or missing SBOM/dependency inventory for a release artifact.
- Exposed private signing keys, real API tokens, customer source, or committed vendor `.dll`/`.so`/encoder binaries.
- Unvalidated archive extraction, shell command interpolation, or unexpected source modification.
- Unsigned release artifact or unverified PHP extension ABI packaging.
- Independent Ubuntu (`-tags webkit2_41`) and Windows (`WebView2`) CI evidence missing for desktop releases.
