# Payment Merchant of Record Integration Skill Pack (`pack.payment-mor-integration`)

## Overview
Defines declarative billing provider contracts, webhook verification rules, idempotent MySQL persistence guidelines, and PCI-DSS SAQ-A boundaries for the WALLPHP Owner API (`cmd/wallphp-api`).

## Host & Capability Boundary
- **Runtime Host:** `owner-api` ONLY. Unconditionally denied on WALLPHP Desktop.
- **Capabilities:** `crypto:verify` (HMAC-SHA256 / Standard Webhooks verification, Ed25519 entitlement signing verification) and `payment:webhook` (server-side ingestion).

## Provider Strategy (2026 Baseline)
- **Primary MoR:** Paddle Billing (`Paddle-Signature` HMAC-SHA256 with timestamp tolerance).
- **Secondary MoR:** Polar.sh (Standard Webhooks verification).
- **Optional Direct/Enterprise:** Stripe (Stripe Billing / Stripe Tax / Stripe Managed Payments).
- **Legacy Notice:** Lemon Squeezy is explicitly excluded from new integrations (March 2027 sunset trajectory).

## PCI-DSS SAQ-A Invariant
WALLPHP never touches, processes, transmits, or stores raw payment card numbers (PAN) or CVV data. All payment entry remains on hosted checkout and customer portals operated by the Merchant of Record.
