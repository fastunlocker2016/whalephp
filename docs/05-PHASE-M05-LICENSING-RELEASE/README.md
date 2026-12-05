# 05 — Phase M05: Owner Licensing and Release

**Status:** Planned  
**Depends on:** M01–M04  
**Goal:** Deliver WHALE owner-controlled licensing through a small Go API and straightforward MySQL schema.

## Service design

- Implement the owner API in Go.
- Expose a versioned HTTPS JSON API.
- Keep the API as one deployable service for the MVP; do not split it into microservices.
- Use MySQL for customer, product, license, activation, and audit data.
- Keep authorization and entitlement decisions on the server.
- Use explicit SQL migrations and parameterized queries.
- Validate requests, apply rate limits, and redact structured logs.

## Core owner workflows

- Owner sign-in and role-based authorization.
- Create and manage customers.
- Create, issue, renew, suspend, and revoke licenses.
- Activate/deactivate a device or deployment within policy.
- Review license status, expiry, and audit history.
- View product entitlements and activation limits.

## License integrity

- Sign WHALE license documents using Ed25519 from a vetted Go cryptographic library.
- Keep private signing keys server-side or in protected offline storage.
- Ship only public verification keys in the desktop client.
- Include key identifiers and a documented key-rotation process.
- Offline licenses cannot be revoked immediately while a client remains disconnected.
- WHALE entitlements do not replace PHPcube or ionCube vendor licenses.

## Release

- Windows x64 installer.
- Authenticode signing when a certificate is available.
- Signed update manifests and integrity checks.
- Dependency inventory and vulnerability review.
- Database backup/restore procedure and release checklist.

## Acceptance criteria

- Owner authorization is enforced server-side.
- License signatures verify in the desktop client.
- Private signing keys and customer secrets are absent from Git history and logs.
- Expiry, activation limits, suspension, and revocation are tested.
- API failure and offline behavior are clear in the desktop UI.
- Update integrity is verified before installation.
- Release artifacts and compatibility matrix are versioned.

## Exit gate

A release candidate passes licensing, authorization, security, installation, upgrade, and recovery tests.