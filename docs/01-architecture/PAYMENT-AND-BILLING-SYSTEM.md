# WALLPHP Payment and Billing System Architecture

**Status:** Proposed canonical specification  
**Last updated:** 2026-12-05  
**Scope:** Merchant of Record (MoR) and Payment Service Provider (PSP) billing integration, webhook verification, idempotent persistence, and Ed25519 license entitlement issuance in the Go Owner API (`cmd/wallphp-api`).

---

## 1. Architectural Principles and Boundaries

1. **Provider-agnostic billing behind a Go interface:** No desktop screen, license token, or entitlement check may depend directly on a single payment vendor's schema or lifecycle. All billing providers plug into `internal/billing` behind a single `PaymentProvider` interface.
2. **Hosted checkout and portals only (PCI-DSS SAQ-A):** WALLPHP desktop and the Go Owner API never collect, transmit, process, or store raw payment card numbers (PAN), CVV/CVC values, or bank account credentials. Every payment entry and card update happens on vendor-hosted checkout or customer billing portals.
3. **Go Owner API is the sole license authority:** Payment providers own tax compliance, invoicing, payment collection, refunds, and chargebacks. The Go Owner API (`cmd/wallphp-api`) backed by MySQL owns customer entitlements, activation counts, revocation state, and **Ed25519-signed license documents**.
4. **Strict separation from commercial PHP encoder licenses:** A WALLPHP subscription or license entitles the customer to WALLPHP desktop and platform features only. It never replaces, bundles without vendor permission, or bypasses official PHPcube or ionCube vendor licenses.
5. **Fail-closed webhook processing:** Unsigned, expired, replayed, or malformed webhook deliveries are rejected before touching entitlement state. Every verified event is recorded idempotently in MySQL `payment_events`.
6. **Honest offline enforcement limits:** Offline-verified Ed25519 license documents allow bounded disconnected desktop operation, but **offline licenses cannot be revoked immediately while a client remains disconnected** until the next online check-in or offline grace expiry.

---

## 2. Verified December 2026 Market Reality and Provider Selection

Provider choice must account for verified platform lifecycle changes as of December 2026:

### 2.1 Why Lemon Squeezy Is Excluded

- **Official wind-down:** Following its acquisition by Stripe, **Lemon Squeezy is officially winding down**. New store sign-ups closed on **November 16, 2026**, and payment processing ends on **March 31, 2027**.
- **Migration gap:** Stripe directs eligible Lemon Squeezy stores across **37 countries** to **Stripe Managed Payments**. However, as of December 2026, Stripe Managed Payments **lacks built-in license keys and PayPal support**, and leaves merchants outside the 37 eligible countries seeking an alternative Merchant of Record.
- **Architectural consequence:** WALLPHP **excludes Lemon Squeezy** for all new integrations and adopts a **provider-agnostic `PaymentProvider` adapter interface** so future vendor deprecations, pricing changes, or geographic tax shifts never require rewriting license issuance or desktop verification.

### 2.2 Selected Provider Tiers

Pricing figures below reflect published vendor schedules as of December 2026 (Vendor-stated; re-verify vendor pricing tables prior to production launch).

| Role | Provider | Model | Published Pricing (Dec 2026, Vendor-stated) | Key Capabilities | Webhook Verification |
|---|---|---|---|---|---|
| **Primary B2B / Desktop MoR** | **Paddle Billing** | Merchant of Record | **5% + \$0.50** per transaction (no payout fee in most countries) | Official Go SDK (`github.com/PaddleHQ/paddle-go-sdk`), seat-based & subscription billing, global VAT/GST/Sales Tax calculation and remittance, B2B invoicing, chargeback handling | `Paddle-Signature` header (`ts=...;h1=...`) HMAC-SHA256 over `ts + ":" + rawBody` with **5-second replay window** |
| **Secondary Developer / GitHub-Native MoR** | **Polar.sh** | Merchant of Record | Starter: Free + **5.00% + \$0.50**; Pro: **\$20/mo** + **3.80% + \$0.40**; Growth: **\$100/mo** + **3.60% + \$0.35**; Scale: **\$400/mo** + **3.40% + \$0.30**; **+1.5%** international cards | MoR across **100+ markets** (EU OSS VAT, UK VAT, US Sales Tax), GitHub-native developer UX, built-in **License Keys** benefit (activation limits, usage quotas, rotation) | **Standard Webhooks** signed payloads (`webhook-id`, `webhook-timestamp`, `webhook-signature` HMAC-SHA256 + timestamp window) |
| **Enterprise / Direct PSP Option** | **Stripe Billing + Stripe Managed Payments / Stripe Tax** | Direct PSP or MoR (37 eligible countries) | Contract / standard Stripe Billing + Tax or Managed Payments schedule | Enterprise invoicing, ACH/SEPA/wire, custom procurement contracts, optional Stripe Managed Payments where eligible (note: lacks built-in license keys and PayPal) | `Stripe-Signature` header (`t=...,v1=...`) HMAC-SHA256 with replay tolerance |
| **Excluded (Retiring)** | **Lemon Squeezy** | Retiring MoR | Excluded — sign-ups closed **2026-11-16**; processing ends **2027-03-31** | Do not implement new adapters | N/A |

### 2.3 Polar.sh Built-in License Keys vs WALLPHP License Authority

Polar.sh provides a built-in License Keys benefit supporting activation limits, usage quotas, and rotation. In WALLPHP:

- Polar License Keys may be displayed in the Polar customer portal as an optional customer reference or purchase token for initial claim/linking.
- **WALLPHP's Go Owner API (`cmd/wallphp-api`) remains the single canonical authority** for issuing **Ed25519-signed license entitlements** persisted in MySQL (`licenses` and `activations`).
- This guarantees that a customer moving from Polar.sh to Paddle Billing or Stripe Enterprise retains identical desktop cryptographic verification behavior and offline grace semantics without changing desktop client code.

---

## 3. End-to-End Purchase, Webhook, and Verification Sequence

```mermaid
sequenceDiagram
  autonumber
  actor Buyer as Customer / Developer
  participant App as WALLPHP Desktop (Wails + Go)
  participant API as Go Owner API (cmd/wallphp-api)
  participant MoR as MoR Provider (Paddle / Polar / Stripe)
  participant DB as Owner MySQL 8.x
  participant KMS as Ed25519 Signing Key Custody (KMS/HSM)

  Buyer->>App: Clicks Upgrade or Manage Billing
  App->>API: POST /v1/billing/checkout-sessions (authenticated)
  API->>MoR: Create hosted checkout session (plan_id, user_id metadata)
  MoR-->>API: Hosted checkout URL
  API-->>App: Return hosted checkout URL
  App->>Buyer: Open OS default browser to hosted checkout

  Buyer->>MoR: Completes payment and tax info (PCI-DSS SAQ-A)
  MoR-->>Buyer: Hosted receipt and return redirect

  MoR->>API: POST /v1/webhooks/{provider} (signed raw payload)
  API->>API: Check max body size, HMAC signature, replay window
  API->>DB: BEGIN TX and INSERT INTO payment_events (unique provider_event_id)
  alt Duplicate provider_event_id
    DB-->>API: Unique constraint hit (already processed)
    API-->>MoR: 200 OK (idempotent no-op)
  else New verified event
    API->>DB: Upsert orders / subscriptions and update licenses status
    API->>DB: INSERT INTO audit_logs
    API->>DB: COMMIT TX
    API-->>MoR: 200 OK
  end

  App->>API: POST /v1/licenses/activate (license claim + salted device_id_hash)
  API->>DB: Verify active license and lock activation quota
  API->>KMS: Sign canonical entitlement payload (Ed25519, key_id)
  KMS-->>API: Ed25519 signature
  API->>DB: Record activation and audit log
  API-->>App: Signed entitlement JSON + signature + key_id

  App->>App: Verify Ed25519 signature with pinned public key
  App->>App: Cache signed entitlement in OS credential store
  Note over App: Offline use valid until signed exp / offline_grace_hours
```

---

## 4. Go Adapter Contract (`internal/billing`)

All provider-specific HTTP clients, webhook parsers, and pricing identifiers are isolated behind Go interfaces inside `internal/billing` and `internal/billing/<provider>/`.

```go
package billing

import (
	"context"
	"net/http"
	"time"
)

// ProviderName identifies an allowlisted billing backend.
type ProviderName string

const (
	ProviderPaddle ProviderName = "paddle"
	ProviderPolar  ProviderName = "polar"
	ProviderStripe ProviderName = "stripe"
)

// NormalizedEventType represents provider-independent billing transitions.
type NormalizedEventType string

const (
	EventOrderPaid             NormalizedEventType = "order.paid"
	EventOrderRefunded         NormalizedEventType = "order.refunded"
	EventOrderDisputed         NormalizedEventType = "order.disputed"
	EventSubscriptionActivated NormalizedEventType = "subscription.activated"
	EventSubscriptionRenewed   NormalizedEventType = "subscription.renewed"
	EventSubscriptionPastDue   NormalizedEventType = "subscription.past_due"
	EventSubscriptionPaused    NormalizedEventType = "subscription.paused"
	EventSubscriptionCanceled  NormalizedEventType = "subscription.canceled"
)

// CheckoutRequest describes a hosted checkout session to create.
type CheckoutRequest struct {
	UserID         string
	CustomerEmail  string
	PlanCode       string
	Quantity       int
	SuccessURL     string
	CancelURL      string
	IdempotencyKey string
}

// CheckoutSession contains only the vendor-hosted URL and session reference.
type CheckoutSession struct {
	Provider          ProviderName
	ProviderSessionID string
	HostedURL         string
	ExpiresAt         time.Time
}

// PortalSession contains a short-lived vendor-hosted billing portal URL.
type PortalSession struct {
	Provider  ProviderName
	HostedURL string
	ExpiresAt time.Time
}

// NormalizedEvent is produced only after cryptographic webhook verification succeeds.
type NormalizedEvent struct {
	Provider               ProviderName
	ProviderEventID        string
	RawEventType           string
	NormalizedType         NormalizedEventType
	OccurredAt             time.Time
	ProviderCustomerID     string
	ProviderOrderID        string
	ProviderSubscriptionID string
	PlanCode               string
	UserID                 string // From verified checkout custom metadata
	Quantity               int
	Currency               string
	AmountMinor            int64
	TaxMinor               int64
	CurrentPeriodStart     *time.Time
	CurrentPeriodEnd       *time.Time
	CancelAtPeriodEnd      bool
	PayloadSHA256          string
	RedactedPayloadJSON    []byte
}

// PaymentProvider is implemented by Paddle, Polar, and Stripe adapters.
type PaymentProvider interface {
	Name() ProviderName
	CreateCheckoutSession(ctx context.Context, req CheckoutRequest) (CheckoutSession, error)
	CreatePortalSession(ctx context.Context, providerCustomerID string, returnURL string) (PortalSession, error)
	VerifyAndParseWebhook(ctx context.Context, headers http.Header, rawBody []byte, now time.Time) (NormalizedEvent, error)
	FetchSubscriptionState(ctx context.Context, providerSubscriptionID string) (NormalizedEvent, error)
}
```

### 4.1 Provider-Specific Adapter Requirements

1. **Paddle Billing adapter (`internal/billing/paddle`):**
   - Uses official Go SDK `github.com/PaddleHQ/paddle-go-sdk` with pinned `go.mod`/`go.sum` version and bounded `http.Client` timeouts.
   - Verifies `Paddle-Signature` header (`ts=<unix>;h1=<hex>`) against the exact unmodified raw request bytes (`ts + ":" + string(rawBody)`) using constant-time HMAC-SHA256 comparison (`hmac.Equal`).
   - Enforces a strict **5-second replay tolerance** (`abs(now - ts) <= 5s`, configurable only for documented clock-skew tests and never disabled in production).
   - Maps `transaction.completed`, `subscription.activated`, `subscription.updated`, `subscription.past_due`, `subscription.paused`, `subscription.canceled`, and `adjustment.created` (refunds/chargebacks) to `NormalizedEvent`.
2. **Polar.sh adapter (`internal/billing/polar`):**
   - Implements Standard Webhooks verification (`webhook-id`, `webhook-timestamp`, `webhook-signature` with `v1,<base64>` HMAC-SHA256 over `<id>.<timestamp>.<rawBody>`) using constant-time verification and replay-window enforcement (default 300s or stricter configurable policy).
   - Maps `order.paid`, `order.refunded`, `subscription.active`, `subscription.updated`, `subscription.revoked`, and `subscription.canceled` to `NormalizedEvent`.
   - Optionally stores Polar's external license key identifier as a non-authoritative cross-reference while issuing WALLPHP Ed25519 entitlements from MySQL.
3. **Stripe adapter (`internal/billing/stripe`):**
   - Supports Stripe Billing + Stripe Tax and Stripe Managed Payments (for eligible regions) via Stripe's official Go SDK.
   - Verifies `Stripe-Signature` (`t=...,v1=...`) with constant-time HMAC-SHA256 and replay window.
   - Maps `checkout.session.completed`, `invoice.paid`, `invoice.payment_failed`, `customer.subscription.updated`, `customer.subscription.deleted`, `charge.refunded`, and `charge.dispute.created` to `NormalizedEvent`.

---

## 5. Webhook Processing, Idempotency, and Entitlement State Machine

### 5.1 Ingress Security Controls

- **Separate route per provider:** `POST /v1/webhooks/paddle`, `POST /v1/webhooks/polar`, `POST /v1/webhooks/stripe`. Never trust a provider name inside an unverified JSON body.
- **Bounded request body:** Enforce `http.MaxBytesReader` (default **1 MiB**) before reading raw bytes into memory.
- **Signature before JSON decoding:** Always validate the HMAC signature and timestamp window on raw bytes before unmarshaling JSON.
- **Redacted storage:** Strip any sensitive customer PII not needed for auditing before persisting `payload_redacted_json` in `payment_events`, and never log webhook signing secrets or raw signatures.
- **Fast acknowledgement:** Perform only local MySQL transactional updates inside the webhook handler so response latency stays well within provider retry timeouts. Never block a webhook response on email delivery or outbound vendor calls.

### 5.2 Idempotency and Out-of-Order Protection

1. `payment_events` enforces `UNIQUE (provider, provider_event_id)`.
2. Inside a single MySQL transaction:
   - Attempt to insert `(provider, provider_event_id, event_type, signature_verified, payload_sha256, payload_redacted_json, processing_status='received', received_at)`.
   - If MySQL returns a duplicate-key conflict on `(provider, provider_event_id)`, roll back and return `200 OK` without mutating state.
   - Guard against out-of-order webhook delivery by comparing `occurred_at` / subscription period bounds against the locked `orders` or `subscriptions` row (`SELECT ... FOR UPDATE`) before applying downgrades or stale period updates.
   - Update `orders`, `subscriptions`, `licenses`, and append to `audit_logs`.
   - Mark `payment_events.processing_status = 'processed'` and `processed_at = UTC_TIMESTAMP()`.
   - Commit the transaction.

### 5.3 Entitlement Lifecycle Transitions

| Normalized Event | Order / Subscription Update | License Action | Audit Action |
|---|---|---|---|
| `order.paid` (one-time) | Mark `orders.status = 'paid'` | Create or activate `licenses` row (`status = 'active'`) | `license.granted` |
| `subscription.activated` | Upsert `subscriptions.status = 'active'` | Issue/activate `licenses` row bound to `subscription_id`, `expires_at = current_period_end + grace` | `license.granted` |
| `subscription.renewed` | Advance `current_period_start/end`, clear `grace_until` | Extend `licenses.expires_at`, restore `'active'` if `'past_due'` | `license.renewed` |
| `subscription.past_due` | Set `subscriptions.status = 'past_due'`, set bounded `grace_until` (e.g., 7 days) | Set `licenses.status = 'past_due'`; desktop displays renewal banner | `license.past_due` |
| `subscription.paused` | Set `subscriptions.status = 'paused'` | Set `licenses.status = 'suspended'` | `license.suspended` |
| `subscription.canceled` | Set `cancel_at_period_end` or `status = 'canceled'` | Keep active until `current_period_end` if paid through period; otherwise set `'expired'` | `license.canceled` |
| `order.refunded` (full) | Set `orders.status = 'refunded'`, `refunded_at` | Immediately set `licenses.status = 'revoked'`, `revocation_reason = 'refund'` | `license.revoked` |
| `order.disputed` (chargeback) | Set `orders.status = 'disputed'` | Immediately set `licenses.status = 'suspended'` (or `'revoked'` on lost dispute) | `license.chargeback_suspended` |

### 5.4 Reconciliation Job

Webhooks can be delayed or dropped during network incidents. A scheduled Owner API maintenance worker (`internal/billing/reconciler`) periodically checks:

- `payment_events` rows stuck in `processing_status = 'failed'` for safe retry with exponential backoff.
- Active or `past_due` subscriptions whose `current_period_end` passed without a renewal or cancellation webhook, calling `PaymentProvider.FetchSubscriptionState` to reconcile authoritative provider state into MySQL.

---

## 6. Ed25519 Signed Entitlement Format and Desktop Verification

### 6.1 Signed Entitlement Envelope

When a desktop client activates or refreshes a license via `POST /v1/licenses/activate` or `POST /v1/licenses/refresh`, the Go Owner API signs a canonical JSON entitlement document using Ed25519 (`crypto/ed25519` or KMS/HSM Ed25519 signing API):

```json
{
  "schema_version": 1,
  "key_id": "wallphp_lic_ed25519_2026q4",
  "payload": {
    "license_id": "0194b1a0-7c2d-7e31-a011-000000000001",
    "product_code": "wallphp-desktop",
    "plan_code": "pro-annual",
    "status": "active",
    "seats": 1,
    "max_activations": 2,
    "device_id_hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "features": [
      "project.inspect",
      "ai.policy.guard",
      "vendor.preflight",
      "package.sign"
    ],
    "issued_at": "2026-12-05T05:00:00Z",
    "expires_at": "2027-12-05T05:00:00Z",
    "refresh_after": "2026-12-12T05:00:00Z",
    "offline_grace_until": "2026-12-19T05:00:00Z"
  },
  "signature_b64": "EXAMPLE_BASE64_ED25519_SIGNATURE_PLACEHOLDER"
}
```

### 6.2 Desktop Verification Rules (Fail-Closed)

1. Desktop ships **only Ed25519 public keys** indexed by `key_id` (compiled into `internal/licensing/keyring.go` with key-rotation overlap). Private keys never exist in desktop builds, Git, or MySQL.
2. Verification steps on startup and before gated operations:
   - Parse envelope with strict schema validation (reject unknown critical fields or oversized payloads).
   - Resolve `key_id` against pinned trusted public keys (reject unknown or revoked `key_id`).
   - Verify `ed25519.Verify(pubKey, canonicalPayloadBytes, signatureBytes)` over the exact canonicalized bytes.
   - Verify `device_id_hash` matches the local machine's salted device fingerprint hash.
   - Check `now <= expires_at` and `now <= offline_grace_until` (using monotonic + wall clock skew guards).
3. **Online refresh:** When network connectivity is available and `now >= refresh_after`, desktop contacts `POST /v1/licenses/refresh` over HTTPS to receive an updated signed token or immediate revocation/suspension notice.
4. **Offline behavior:** While offline and within `offline_grace_until`, the client continues operating with a visible non-blocking status indicator showing offline verification age. Once `offline_grace_until` expires without refresh, paid features downgrade cleanly to read-only inspection mode (never deleting or modifying user project files).
5. **Explicit security limit:** A privileged local administrator controlling the desktop host can always inspect memory or patch a local binary. Ed25519 signatures prevent casual license forgery and tampering, and provide cryptographic provenance for signed artifacts, but are not claimed to be unbreakable against local reverse engineering.

---

## 7. Security, Privacy, and Testing Gates

### 7.1 Privacy and Data Minimization

- Payment card data, billing addresses, VAT IDs, and tax invoices remain with the Merchant of Record (Paddle Billing, Polar.sh, or Stripe).
- Owner MySQL stores only customer email, account/role state, plan/order/subscription metadata, provider reference IDs, hashed license keys, salted `device_id_hash`, and redacted audit/payment event logs.
- Desktop never transmits customer source code, project file paths, or build outputs to the Owner API or any billing provider. See [Privacy Policy](../05-security/PRIVACY-POLICY.md) and [Database Design](../02-INFRASTRUCTURE/DATABASE.md).

### 7.2 Mandatory Automated Tests

Every billing adapter and entitlement workflow must ship with deterministic unit and integration tests covering:

- **Signature verification negative tests:** invalid HMAC, missing signature header, modified 1-byte body, wrong secret, and expired timestamp beyond replay window (including Paddle's 5-second window).
- **Idempotency tests:** delivering the exact same `provider_event_id` 2+ times mutates state exactly once and returns `200 OK`.
- **Out-of-order delivery tests:** receiving an older `subscription.updated` after a newer `subscription.canceled` or `order.refunded` must not resurrect a revoked license.
- **Refund and chargeback tests:** full refund and dispute events revoke/suspend entitlements and write an `audit_logs` record inside the same DB transaction.
- **Activation quota concurrency tests:** concurrent activation requests exceeding `max_activations` fail cleanly without race conditions (`SELECT ... FOR UPDATE`).
- **Ed25519 key rotation tests:** desktop verifies tokens signed by both current and retiring `key_id` during rotation overlap and rejects revoked/unknown `key_id`.
- **Redaction tests:** verify structured logs and `payment_events.payload_redacted_json` never leak webhook secrets, `Authorization` headers, raw signatures, or raw license keys.

---

## 8. Related Documents

- [System Architecture](SYSTEM-ARCHITECTURE.md)
- [Database Design](../02-INFRASTRUCTURE/DATABASE.md)
- [Infrastructure Architecture](../02-INFRASTRUCTURE/INFRASTRUCTURE.md)
- [Phase M05: Owner Licensing and Release](../05-PHASE-M05-LICENSING-RELEASE/README.md)
- [Privacy Policy](../05-security/PRIVACY-POLICY.md)
- [ADR-0002: Payments, Plugins, Tooling, and AI-Policy Decisions](../11-decisions/ADR-0002-payments-plugins-ai-policy.md)
