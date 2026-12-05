# WHALE PHP PROTECT — Security Requirements

## Threat model

Protect project integrity, customer license data, build workspaces, owner signing keys and the desktop-to-server trust boundary. Assume project files and metadata may be malicious, encoder output may fail, and the local machine may be controlled by an administrator.

## Native core

- Prefer safe Rust and minimize reviewed unsafe code.
- Bound file sizes, archive expansion, recursion depth and log capture.
- Reject path traversal and validate canonical paths.
- Treat symlinks and reparse points explicitly.
- Run encoders as child processes with argument arrays, not shell concatenation.
- Apply timeouts, cancellation and restricted temporary directories.
- Never execute project code during scanning.

## Secrets and cryptography

- Use vetted cryptographic libraries; never design custom crypto.
- Use Ed25519 signatures for WHALE-issued licenses and release manifests.
- Keep signing private keys out of desktop clients and source control.
- Use TLS for network communication and platform-protected local storage where appropriate.
- Redact passwords, tokens, private keys and license secrets from logs.

## Build integrity

- Generate SHA-256 manifests for source inputs and outputs.
- Keep source read-only during builds.
- Use separate per-build workspaces.
- Record engine, encoder, PHP and loader versions.
- Verify release/update signatures before applying updates.

## Testing

- Unit and integration tests for malformed inputs and failure paths.
- Fuzz parsers, metadata readers and manifest code.
- Test path traversal, symlinks, oversized files and interrupted processes.
- Audit dependencies and run vulnerability checks.
- Test owner API authorization and license-signature validation.

## Security limitations

No software can guarantee PHP source or runtime behavior is impossible to inspect on a server controlled by a sufficiently privileged administrator. WHALE must not promise “100% unbreakable” protection.
