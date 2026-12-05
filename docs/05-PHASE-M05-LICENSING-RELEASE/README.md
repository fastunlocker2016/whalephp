# 05 — Phase M05: Owner Licensing, SemVer Versioning & Release Engineering (`v0.8.0`)

**Status:** Core Owner API, MoR Billing, SemVer `VERSION`, & Automated GitHub Release Workflow Completed (`v0.8.0`); Authenticode Code-Signing & Production KMS/HSM Rollout in Phase 9  
**Canonical Specs:** [`docs/01-architecture/PAYMENT-AND-BILLING-SYSTEM.md`](../01-architecture/PAYMENT-AND-BILLING-SYSTEM.md) | [`SECURITY.md`](../../SECURITY.md) | [`CONTRIBUTING.md`](../../CONTRIBUTING.md)

## Implemented Service & Licensing Architecture

- **Single Modular Go Owner API (`cmd/wallphp-api`, `internal/ownerapi`):**
  - Exposes versioned HTTPS JSON endpoints (`/healthz` with `version` + `commit`, `/v1/keys/public`, `/v1/webhooks/{paddle,polar,stripe}`, `/v1/licenses/{activate,verify}`, `/v1/admin/licenses`, `/v1/admin/licenses/revoke`) plus mandatory static AI opt-out endpoints (`/robots.txt`, `/.well-known/{ai.txt,ai.json,tdmrep.json}`).
  - Fail-closed startup: refuses to launch without `WALLPHP_ED25519_PRIVATE_KEY_B64`, `WALLPHP_KEY_PEPPER`, and `WALLPHP_DEVICE_SALT` unless explicit `WALLPHP_DEV_EPHEMERAL_KEYS=true` is set for local dev.
  - Constant-time admin Bearer authentication, per-IP rate limiting, bounded request bodies, and idempotent MySQL webhook ingestion (`migrations/mysql/001_initial.sql`).
- **Offline-Verifiable Ed25519 Licensing (`internal/licensing`):**
  - Private Ed25519 signing keys stay strictly server-side or offline; desktop clients verify via pinned public keys (`kid`) only.
  - Merchant-of-Record checkout/portals only (Paddle Billing, Polar.sh, Stripe — PCI-DSS SAQ-A; zero card data touches WALLPHP).

## SemVer Release Automation (`.github/workflows/release.yml`)

- Single authoritative [`VERSION`](../../VERSION) file (`0.8.0`) enforced by `TestVersionMatchesRootVERSIONFile` and `.github/workflows/security-scan.yml`.
- Pushing an annotated SemVer tag `vX.Y.Z` automatically validates tag == `VERSION`, injects exact `Version`/`Commit`/`BuildDate` via Go `-ldflags` and NSIS `/DAPP_VERSION`, builds Windows Auto-Installer (with bundled `wallphp-encoder.exe` + `libcrypto-3-x64.dll`), Windows/Ubuntu Desktop/CLI/API, and Linux PHP 8.1–8.5 `wallphp_loader_php8.x.so`, and publishes consolidated `SHA256SUMS.txt` + `build-provenance.json` on GitHub Releases.