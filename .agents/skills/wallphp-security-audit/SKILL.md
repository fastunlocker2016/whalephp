---
name: wallphp-security-audit
description: Audit WALLPHP code, archives, process invocations, cryptography, AI opt-out static directives, anti-nulling verification, and local-first privacy controls against AGENTS.md and .agents/rules/security.md invariants.
---

# WALLPHP Security, AI-Policy & Privacy Audit

Use this skill when reviewing or implementing filesystem scanning, ZIP handling, external process invocation, cryptography, AI opt-out policies, anti-nulling verification, diagnostics, or privacy flows.

## Authoritative References
- `AGENTS.md` and `.agents/rules/security.md`
- `docs/05-security/THREAT-MODEL.md`
- `docs/05-security/AI-PROTECTION-AND-ANTI-NULLING.md`
- `docs/05-security/PRIVACY-POLICY.md` and `PRIVACY.md`
- `policies/ai-directives/`

## Mandatory Audit Checks

### 1. Untrusted Filesystem & Archive Safety
- Treat source files, ZIP entries, Composer metadata, and process output as hostile input.
- Verify root path is resolved once and containment is enforced for every visited entry.
- Confirm symlinks, hardlinks, and Windows reparse points are **not** followed by default.
- Confirm ZIP handling rejects: `../` traversal, absolute paths, Windows drive/UNC paths, reserved device names/ADS, duplicate or case-folded/Unicode path collisions, unsupported special files, encrypted archives (unless approved flow), excessive nesting depth, entry count limits, per-file/total size caps, and decompression bombs.
- Confirm source directories stay strictly read-only; all reports, extractions, and protected outputs go to a fresh isolated workspace.

### 2. Safe Process Execution
- Confirm **zero shell interpolation** (`sh -c`, `cmd /c` with user strings). All subprocesses must use allowlisted executables and explicit argument arrays (`exec.CommandContext`).
- Verify fixed working directory, cleaned environment variables, bounded stdout/stderr capture, wall-clock timeout, process-tree cancellation, and secret redaction on diagnostics.
- Confirm PHP, Composer scripts, and project hooks are never executed during read-only inspection.

### 3. Cryptography & Secret Hygiene
- Verify only vetted standard libraries (`crypto/ed25519`, `crypto/sha256`, `crypto/hmac`) are used; reject any custom cipher or homegrown signature scheme.
- Verify Ed25519 private signing keys **never** exist in the repository, desktop binaries, SQLite, or frontend bundles; desktop clients verify via pinned public keys (`kid`) only.
- Scan diffs for real tokens, API keys, passwords, customer source, or vendor encoder/loader binaries.
- Ensure routine logs and crash/diagnostic bundles never contain secrets, plaintext protected code, or unredacted vendor license keys.

### 4. AI Policy & Anti-Nulling Controls
- Verify static AI opt-out pack accuracy:
  - `robots.txt`: includes Oct 30, 2026 unified IETF `User-agent: __usage_ai-training` (`draft-kelley-aipref-training-preference-signal`) plus explicit Disallow rules for named AI crawlers.
  - HTTP headers: `Content-Usage: train-ai=n, ai-use=n` (`draft-ietf-aipref-vocab-08` / `draft-ietf-aipref-attach-05`) and `X-Robots-Tag: noai, noimageai, noindex`.
  - Well-known files: `/.well-known/ai.txt`, `/.well-known/ai.json` (`draft-car-ai-txt-wellknown-00`), and `/.well-known/tdmrep.json` (W3C TDM Reservation Protocol).
  - IDE ignore templates: `.aiignore`, `.cursorignore`, `.claudeignore`, `.copilotignore`, `.geminiignore`, `.codeiumignore`.
- Verify Anti-Nulling controls fail closed: Ed25519 `manifest.sig` verification, per-file SHA-256 check, rejection of unsigned/stripped/extra/mismatched files, static detection of null-byte payloads and suspicious `eval`/`base64_decode`/`gzinflate` injection stubs, and zero-AI-egress desktop defaults.
- **Honesty Check (Hard Blocker):** Reject any text claiming "100% security", "100% undetectable by AI", "impossible to decode", or "no admin can inspect execution". Static directives govern compliant AI systems; technical protection raises attack cost but cannot stop a privileged host administrator. Never implement third-party encoder decoding or license bypass.

### 5. Local-First Privacy & Regulatory Boundary
- Verify zero automatic cloud upload, zero silent AI transmission, and strict air-gapped offline support.
- Confirm privacy docs/UI align with GDPR Art. 6/13/15–22, 2026 CCPA/CPRA (zero sale/sharing, zero AI/ADMT profiling), and PCI-DSS SAQ-A (zero card data in WALLPHP).

## Verification Commands
Run and report exact outputs:
- `go test -race ./internal/scanner/... ./internal/archive/... ./internal/antinulling/...`
- `go test -fuzz=Fuzz -fuzztime=15s ./internal/archive/...` (when package exists)
- `jq . policies/ai-directives/well-known/ai.json policies/ai-directives/well-known/tdmrep.json .agents/environment.json`
