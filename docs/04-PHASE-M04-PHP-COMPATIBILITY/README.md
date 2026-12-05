# 04 — Phase M04: PHP Compatibility Matrix

**Status:** Planned  
**Depends on:** M01, M02 and M03  
**Goal:** Expand and maintain evidence-based compatibility across PHP 8.0–8.6 and future releases.

## Target versions

PHP 8.0, 8.1, 8.2, 8.3, 8.4, 8.5 and 8.6 are explicit test targets. PHP 8.7+ is detected as a future target and remains Unknown until validated.

## Compatibility dimensions

1. Project/source syntax and runtime compatibility.
2. Encoder ability to process source syntax and generate for the target.
3. Matching vendor loader ability to execute the protected output on the exact PHP build and Linux environment.

Do not collapse these into a single version flag.

## Required evidence

Record exact PHP version/build, OS and architecture, SAPI, encoder version, loader version, required extensions, vendor source URL, test timestamp and test result.

## State values

- Supported: vendor documentation confirms capability and WHALE runtime tests pass.
- Vendor-supported, not WHALE-tested: vendor documentation confirms it; WHALE test pending.
- Experimental: test-only, not production approved.
- Unsupported: vendor documentation or reproducible tests show it cannot work.
- Unknown: insufficient evidence.

## Acceptance criteria

- All PHP 8.0–8.6 targets can be selected and reported.
- EOL targets show clear warnings.
- PHP 8.7+ is detected but never presumed supported.
- Matrix tests run in clean Linux images.
- CI records exact versions and evidence.
- A new PHP minor version remains Unknown until validated.

## Exit gate

Every Supported cell has current vendor evidence and a passing reproducible protected-runtime test. See [MVP-PLAN.md](MVP-PLAN.md) for the detailed test matrix and definition of done for PHP 8.6.
