---
trigger: always_on
description: Secure filesystem, archive, process and licensing engineering rules.
---

# Security Invariants

- Treat source files, archives, generated files and tool output as untrusted.
- Preserve source; build into isolated output directories.
- Reject ZIP traversal, absolute paths, symlink escapes, duplicate paths, oversized entries and excessive compression ratios.
- Invoke allowlisted vendor tools with argument arrays, never shell interpolation.
- Bound process time, output, concurrency and resource use.
- Do not redistribute proprietary vendor binaries/loaders without permission.
- Do not reverse engineer or bypass vendor protection.
- Use vetted authenticated encryption and signature formats; no custom cryptography.
- Keep signing private keys server-side/offline.
- Minimize plaintext lifetime and avoid secret telemetry.
- Protection raises attack cost; it cannot stop a privileged host administrator inspecting runtime execution.