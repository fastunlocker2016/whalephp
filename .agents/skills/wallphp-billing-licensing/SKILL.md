---
name: wallphp-billing-licensing
description: Implement and review WALLPHP Merchant of Record (Paddle Billing, Polar.sh, Stripe) billing adapters, idempotent MySQL webhook ingestion, PCI-DSS SAQ-A hosted checkout separation, and Ed25519-signed license entitlements.
---

# WALLPHP MoR Billing & Licensing Architecture

Use this skill when designing, implementing, or reviewing `cmd/wallphp-api`, `internal/billing`, `internal/licensing`, MySQL billing/license schemas, or the Desktop Billing & Licensing view.

## Authoritative References
- `docs/01-architecture/PAYMENT-AND-BILLING-SYSTEM.md`
- `docs/02-INFRASTRUCTURE/DATABASE.md`
- `docs/11-decisions/ADR-0002-payments-plugins-ai-policy.md`
- `docs/05-security/PRIVACY-POLICY.md`

## Mandatory Market & Architecture Rules (December 2026 Baseline)

1. **Exclude Lemon Squeezy for New Integrations:**
   - Lemon Squeezy closed new store sign-ups on November 16, 2026 and ends payment processing on March 31, 2027.
   - Do not add Lemon Squeezy SDKs, checkout links, or webhook handlers for new WALLPHP billing flows.

2. **Provider-Agnostic `PaymentProvider` Adapter Interface:**
   - Isolate every billing vendor behind a fail-closed Go interface in `internal/billing` (`Name`, `CreateCheckoutSession`, `CreatePortalSession`, `VerifyAndParseWebhook`, `FetchSubscriptionState`).
   - **Primary B2B / Desktop MoR — Paddle Billing:** Official Go SDK (`github.com/PaddleHQ/paddle-go-sdk`), handles global VAT/GST/Sales Tax. Verify `Paddle-Signature` (`ts=...;h1=...`) using constant-time HMAC-SHA256 over `ts + ":" + rawBody` with a strict replay window (default 5 seconds).
   - **Secondary Developer / GitHub-Native MoR — Polar.sh:** Global MoR (100+ markets), built-in License Keys benefit (activation limits, usage quotas, rotation). Verify Standard Webhooks signatures over raw request body + timestamp tolerance.
   - **Enterprise / Direct PSP Option — Stripe:** Stripe Billing / Stripe Managed Payments / Stripe Tax adapter with `Stripe-Signature` verification.

3. **PCI-DSS SAQ-A Isolation (Zero Card Data):**
   - Use **hosted checkout pages and hosted customer portals only**, opened in the user's system browser.
   - WALLPHP desktop, Owner API, SQLite, MySQL, and logs must **never** collect, proxy, or store PANs, CVVs, or raw payment credentials.

4. **Owner API Single Authority & Idempotent Webhooks:**
   - `cmd/wallphp-api` backed by `MySQL 8.x` (`users`, `products`, `plans`, `orders`, `subscriptions`, `payment_events`, `licenses`, `activations`, `audit_logs`, `signing_keys`) is the single license authority.
   - Always verify raw-body webhook signatures **before** parsing business logic.
   - Record every provider event ID in `payment_events` with a unique `(provider, provider_event_id)` constraint inside a DB transaction so duplicate or replayed deliveries are safely idempotent.
   - Automatically grant/renew licenses on settled payment and suspend/revoke entitlements on refund, dispute, or chargeback; write immutable entries to `audit_logs`.

5. **Ed25519 Signed Entitlements & Key Custody:**
   - Sign license entitlements (`.walllic` / JSON payload) with Ed25519 using server-side HSM/KMS or offline keys; include Key ID (`kid`), plan tier, seat cap, issued/expiry UTC timestamps, and offline grace window.
   - Never store Ed25519 private keys in MySQL, git, or desktop binaries.
   - Desktop `internal/licensing` verifies signatures offline/online with pinned public keys and binds activations using a salted device hash (minimized PII).

6. **Three-Way License Separation:**
   Never conflate these three independent licenses in code, DB, or UI:
   - **WALLPHP License** (authorizes WALLPHP desktop features).
   - **Vendor Encoder License** (commercial PHPcube or ionCube license).
   - **Customer Application License** (optional owner-issued entitlement for end-customers' protected PHP apps).

## Required Tests Before Merge
- Invalid signature, tampered body, and stale timestamp (replay) rejection tests per provider.
- Duplicate webhook delivery idempotency test against MySQL unique constraint.
- Full lifecycle test: purchase -> grant -> activation -> renewal -> refund/chargeback -> revocation -> offline grace expiration -> key rotation (`kid`).
