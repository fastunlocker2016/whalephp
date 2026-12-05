---
trigger: always_on
description: WALLPHP testing and verification requirements.
---

# Testing Requirements

- Every feature has unit tests and negative tests.
- Archive/filesystem code requires fuzzing and resource-limit tests.
- Process adapters require timeout, cancellation, malformed output, exit code and output truncation tests.
- PHP compatibility is tested against exact PHP API/minor, OS, architecture, NTS/ZTS, compiler and libc.
- Ubuntu and Windows tests are independent evidence.
- Laravel generation must pass Composer validation, syntax, framework boot, migrations, feature tests, static analysis, dependency audit and deployment smoke tests.
- Go/Rust projects must pass native format, build, test, lint and dependency security gates.
- UI changes require keyboard, accessibility, loading/error state and visual review.
- Report exact commands, versions and results. Never claim tests passed if they were not run.