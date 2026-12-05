# 05 — Phase M05: Owner Licensing and Release

**Status:** Planned  
**Depends on:** M01–M04  
**Goal:** Deliver WHALE's owner-controlled entitlement system and a secure release process.

## Owner backend

- PHP API and MySQL database.
- Owner and customer roles with server-side authorization.
- License issue, renew, suspend, revoke and activation workflows.
- Product entitlements, expiry and optional deployment/domain binding.
- Audit events for sensitive owner actions.
- Rate limits, input validation, CSRF protection where browser sessions are used, and secure password hashing.

## License integrity

- Sign WHALE license documents using Ed25519 from a vetted library.
- Keep signing private keys server-side or in protected offline key storage.
- Ship only public verification keys in the desktop client.
- Support key identifiers and a documented key-rotation process.
- Explain that offline licenses cannot be revoked immediately while a client remains disconnected.
- WHALE entitlements do not replace PHPcube or ionCube vendor licenses.

## Release

- Windows x64 installer.
- Authenticode signing when a certificate is available.
- Signed update manifests and integrity checks.
- Dependency inventory and vulnerability review.
- Backup/recovery procedure and release checklist.

## Acceptance criteria

- Owner authorization is enforced server-side.
- License signatures verify in the desktop client.
- Private signing keys and customer secrets are absent from Git history and logs.
- Expiry, activation limits and revocation are tested.
- Update integrity is verified before installation.
- Release artifacts and compatibility matrix are versioned.

## Exit gate

A release candidate passes licensing, security, installation, upgrade and recovery tests.
