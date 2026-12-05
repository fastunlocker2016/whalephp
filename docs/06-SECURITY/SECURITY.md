# WHALE PHP PROTECT — Security Requirements

## Threat model

Protect customer project integrity, build workspaces, local records, owner license data, signing keys, and the desktop-to-server trust boundary. Assume project files and metadata may be malicious, vendor tools may fail, and a local administrator can inspect their own machine.

## Project scanning and builds

- Use bounded file reads, recursion depth, archive expansion, and log capture.
- Canonicalize and validate paths; reject traversal outside the selected workspace.
- Handle symlinks and Windows reparse points explicitly.
- Never execute customer project code during scanning.
- Keep source read-only and use a separate workspace for each build.
- Invoke vendor encoders as child processes with argument arrays, never shell-concatenated strings.
- Apply timeouts, cancellation, exit-code checks, and bounded output.
- Validate encoder output paths.

## Go application

- Prefer standard-library functionality where practical.
- Keep dependencies small and reviewed.
- Validate API and IPC inputs.
- Use context cancellation and bounded resource use for long-running operations.
- Avoid unsafe code. Any optional Rust, C, or C# component needs a documented reason and narrow interface.

## Secrets and cryptography

- Use vetted cryptographic libraries; never design custom cryptography.
- Use Ed25519 signatures for WHALE-issued licenses and release manifests.
- Keep signing private keys out of desktop clients and source control.
- Protect local credentials using platform secure storage where available.
- Use TLS for network communication.
- Redact passwords, tokens, private keys, and license secrets from logs.

## Database and API

- Use parameterized SQL and versioned migrations.
- Enforce authorization server-side for every owner operation.
- Hash passwords using a current, purpose-built password hashing algorithm.
- Apply rate limits and safe session/token handling.
- Back up MySQL and test restore procedures.
- Keep desktop SQLite data local; do not store unnecessary customer secrets.

## Build integrity

- Generate SHA-256 manifests for source inputs and output artifacts.
- Record engine, encoder, PHP, loader, OS, and architecture versions.
- Verify release/update signatures before applying updates.
- Keep per-build workspaces isolated and clean up safely after interruption.

## Testing

- Unit and integration tests for malformed inputs and failure paths.
- Fuzz parsers and metadata readers.
- Test traversal, symlinks, oversized files, interrupted processes, and log redaction.
- Audit dependencies and run vulnerability checks.
- Test owner API authorization, SQL access, license signatures, expiry, and revocation.

## Security limitations

No software can guarantee PHP source or runtime behavior is impossible to inspect on a server controlled by a sufficiently privileged administrator. WHALE must not promise “100% unbreakable” protection.