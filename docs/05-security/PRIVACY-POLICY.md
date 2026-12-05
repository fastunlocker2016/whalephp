# WALLPHP Privacy Policy

**Effective date:** December 5, 2026  
**Policy version:** 1.0  
**Document status:** Canonical privacy specification (operator legal entity details and counsel sign-off required prior to commercial launch)  
**Quick summary:** [PRIVACY.md](../../PRIVACY.md) | **Security context:** [Threat Model](THREAT-MODEL.md) | [AI Protection & Anti-Nulling](AI-PROTECTION-AND-ANTI-NULLING.md)

---

## 1. Scope and Data Controller Identity

This Privacy Policy explains how **WALLPHP** ("we", "us", "our") handles information across:
- The **WALLPHP Desktop Application** (local Go + Wails + Svelte workstation software);
- The optional **WALLPHP Owner API & License Service** (`cmd/wallphp-api`); and
- Official WALLPHP documentation, software release distribution, and support channels.

**Data Controller Details (Populate Before Commercial Operation):**
- **Legal Entity:** `[Operator Legal Entity Name]`
- **Registered Address:** `[Operator Registered Mailing Address]`
- **Privacy & Data Protection Contact / DPO:** `privacy@example.com` (replace with verified production privacy address)
- **EU / UK Representative (if applicable under GDPR Art. 27):** `[EU/UK Representative Name & Address]`

---

## 2. Core Architectural Commitment: Local-First & Zero-AI-Training

WALLPHP is engineered on a **local-first, data-minimized architecture**:

### 2.1 What Stays Exclusively on Your Machine (Zero Automatic Upload)
By default, WALLPHP processes all project work locally in your isolated workstation environment and local SQLite database. The following data **never leaves your machine automatically**:
- Application source code (PHP, Laravel, Go, Rust, HTML, JavaScript/TypeScript, configuration files);
- Local filesystem paths, directory trees, file inventories, and Composer/Go/Cargo dependency graphs;
- Static scan findings, anti-nulling scanner reports, dry-run plans, and build diagnostics;
- Build workspaces, protected artifacts, signed manifests, and deployment packages;
- Local vendor encoder installations (PHPcube, ionCube) and vendor license files;
- Local application preferences stored in SQLite.

### 2.2 Zero Silent Telemetry & Zero AI Model Training
- WALLPHP **does not** silently collect source code, project names, secrets, private keys, or customer files.
- WALLPHP **never** transmits your source code, prompts, scan reports, or workspace metadata to third-party AI providers or foundation-model training pipelines.
- If any optional AI-assisted workflow is ever introduced in a future version, it will be **disabled by default**, require explicit affirmative opt-in consent, clearly disclose the exact data to be transmitted before submission, and respect workspace ignore rules (`.aiignore`).

---

## 3. Personal Data We Process (When Optional Online Services Are Used)

If you use WALLPHP solely in local/offline mode without connecting to the Owner API, **no personal data is transmitted to WALLPHP servers**.

When you purchase a commercial license, activate the software against the optional **Owner API (`cmd/wallphp-api`)**, or contact support, we collect only the minimum data necessary:

| Category | Specific Data Elements | Storage Location | Purpose |
|---|---|---|---|
| **Account & Contact Identifiers** | Email address, internal account ID, organization name (if provided) | Owner API MySQL | License issuance, account management, security & renewal notices |
| **License & Entitlement Metadata** | Plan/product tier, license status (`active`, `grace`, `suspended`, `revoked`, `expired`), issuance/expiry timestamps, Ed25519 entitlement `kid` | Owner API MySQL | Provisioning, verifying, and revoking signed entitlements |
| **Minimized Cryptographic Identifiers** | **Hashed license key** (one-way keyed/salted hash; plaintext key is never logged or stored after issuance) and **salted device fingerprint hash** (irreversible per-installation machine hash for activation seat enforcement) | Owner API MySQL | License validation, seat-limit enforcement, and abuse prevention without collecting raw hardware serials or user file paths |
| **Billing Reconciliation Metadata** | Order ID, subscription ID, payment provider identifier (`paddle`, `polar`, or `stripe`), payment/refund/chargeback state, country/tax region code | Owner API MySQL | Idempotent webhook fulfillment, refund/chargeback license updates, statutory accounting |
| **API Security & Audit Logs** | Request timestamp, endpoint path, HTTP status code, rate-limiting IP address (short retention), activation/revocation audit event | Owner API logs / MySQL `audit_logs` | Abuse prevention, rate limiting, fraud/tamper investigation, security incident response |
| **Support & Disclosure Correspondence** | Email address and message contents voluntarily sent to support or security contacts | Support channel | Responding to technical support, privacy rights, or vulnerability reports |

### Data We Explicitly Do NOT Collect
WALLPHP **never** collects or stores:
- Raw payment card numbers (PAN), CVV/CVC codes, expiration dates, or bank account credentials;
- Customer source code, plaintext protected PHP files, or end-user data from applications you build;
- Private cryptographic signing keys belonging to your organization or your vendor encoder credentials;
- Government IDs, biometric data, health data, precise GPS geolocation, or cross-site behavioral advertising profiles.

---

## 4. Merchant of Record & Payment Processor Boundary (PCI-DSS)

WALLPHP uses hosted checkout and customer billing portals operated by third-party **Merchant of Record (MoR)** and payment infrastructure partners (see [Payment & Billing System](../01-architecture/PAYMENT-AND-BILLING-SYSTEM.md)):

- **Paddle Billing** (primary B2B/desktop Merchant of Record);
- **Polar.sh** (secondary developer/GitHub-native Merchant of Record);
- **Stripe** (optional enterprise billing / Stripe Tax / Stripe Managed Payments adapter).

**How this protects your payment privacy:**
1. **PCI-DSS SAQ-A Boundary:** All payment entry occurs directly on the hosted checkout or billing portal operated by Paddle, Polar.sh, or Stripe. WALLPHP servers and desktop binaries **never touch, process, transmit, or store raw payment card numbers or CVV data**.
2. **Independent Tax & Billing Collection:** When acting as Merchant of Record, Paddle or Polar.sh directly collects your payment details, billing address, VAT/GST/Sales Tax identification numbers, and fraud-screening signals as an independent data controller to issue compliant tax invoices and remit global sales taxes.
3. **Minimal Webhook Handoff:** WALLPHP receives only cryptographically verified webhook events (e.g., order paid, subscription renewed, refunded, or charged back) containing fulfillment identifiers and purchaser email so our Owner API can automatically issue, renew, suspend, or revoke your Ed25519-signed license entitlement.

Please review the applicable payment partner's privacy notice presented at checkout before submitting payment information.

---

## 5. GDPR Lawful Bases (Article 6) and Transparency Disclosures (Article 13)

For individuals in the European Economic Area (EEA), the United Kingdom (UK GDPR), and Switzerland (FADP), we process personal data strictly under the lawful bases defined in **Article 6(1) of the GDPR**:

| Processing Activity | Data Categories | Lawful Basis (GDPR Art. 6(1)) |
|---|---|---|
| Issuing, activating, verifying, and managing WALLPHP licenses and Ed25519 entitlements | Email, license status, hashed license key, salted device hash | **Art. 6(1)(b) — Performance of a contract** |
| Processing payment/refund/chargeback webhooks and maintaining statutory financial/tax reconciliation records | Order/subscription IDs, payment status, email, tax region | **Art. 6(1)(b) — Contract** and **Art. 6(1)(c) — Legal obligation** |
| Securing the Owner API against abuse, credential stuffing, webhook replay, and license fraud | Minimal API security logs, rate-limiting IP, audit timestamps | **Art. 6(1)(f) — Legitimate interests** (ensuring service integrity and security, balanced via strict minimization and short log retention) |
| Responding to voluntary support inquiries or vulnerability disclosures | Contact email and correspondence | **Art. 6(1)(b) — Contract** or **Art. 6(1)(f) — Legitimate interests** |
| Any optional crash/diagnostic report or future opt-in AI integration (disabled by default) | Only explicitly consented payload shown to user beforehand | **Art. 6(1)(a) — Explicit, freely given, revocable Consent** |

### GDPR Article 13 Additional Transparency Information
- **Contractual / Statutory Requirement:** Providing a valid email address and completing checkout via our payment partner is contractually necessary to issue and administer a paid commercial license. Local-only features of the desktop application do not require submitting personal data to WALLPHP servers unless a feature is license-gated.
- **No Automated Profiling (Art. 22):** We do **not** subject you to automated individual decision-making or profiling that produces legal or similarly significant effects under GDPR Article 22. Deterministic license state transitions triggered by verified payment webhooks (e.g., automatic license suspension upon a payment chargeback or full refund) are direct contractual fulfillment actions, and you may request human review at any time via our privacy/support contact.
- **Right to Lodge a Complaint:** You have the right to lodge a complaint with your local EU/EEA Data Protection Supervisory Authority, the UK Information Commissioner's Office (ICO), or the Swiss Federal Data Protection and Information Commissioner (FDPIC).

---

## 6. GDPR Data Subject Rights (Articles 15–22)

Subject to applicable law, individuals in the EEA, UK, and Switzerland have the following rights regarding personal data controlled by WALLPHP:

1. **Right of Access (Art. 15):** Obtain confirmation of whether we process your personal data and receive a copy of that data along with processing details.
2. **Right to Rectification (Art. 16):** Request correction of inaccurate or incomplete personal data (such as updating your license contact email).
3. **Right to Erasure / "Right to Be Forgotten" (Art. 17):** Request deletion of your personal data when it is no longer necessary, consent is withdrawn, or you validly object—subject to mandatory statutory retention exceptions (e.g., tax/accounting audit records under Art. 17(3)(b) or legal claims under Art. 17(3)(e)).
4. **Right to Restriction of Processing (Art. 18):** Request temporary restriction of processing while accuracy or objection claims are verified.
5. **Notification Obligation (Art. 19):** Where we rectify, erase, or restrict personal data, we communicate that action to relevant recipients/subprocessors unless impossible or disproportionate.
6. **Right to Data Portability (Art. 20):** Receive personal data you provided to us on the basis of contract or consent in a structured, commonly used, machine-readable format (JSON or CSV).
7. **Right to Object (Art. 21):** Object at any time to processing based on legitimate interests (Art. 6(1)(f)); we will cease processing unless compelling legitimate grounds override your interests or processing is required for legal claims.
8. **Rights Related to Automated Decision-Making & Profiling (Art. 22):** Right not to be subject to solely automated decisions with legal or similarly significant effects (as stated in Section 5, WALLPHP performs no such profiling).
9. **Right to Withdraw Consent (Art. 7(3)):** Where any optional feature relies on consent, you may withdraw consent at any time without affecting the lawfulness of prior processing.

**How to Exercise Your Rights:** Email `privacy@example.com` (operator production privacy contact) from the email associated with your license, or include verifiable order/license reference details. We verify identity proportionally without demanding excessive new data and respond within **one (1) month** (extendable by up to two additional months for complex requests per GDPR Art. 12(3), with written notice).

---

## 7. 2026 California Privacy Disclosures (CCPA / CPRA)

This section provides disclosures required under the California Consumer Privacy Act of 2018, as amended by the California Privacy Rights Act (Cal. Civ. Code § 1798.100 et seq.), including the **2026 California Privacy Protection Agency (CPPA) regulations** governing Automated Decision-Making Technology (ADMT), risk assessments, and cybersecurity audits.

### 7.1 Categories of Personal Information Collected (Preceding 12 Months)
- **Identifiers:** Contact email address, internal account ID, salted/irreversible device hash, transient IP address in short-term API security logs.
- **Commercial Information:** License plan tier, license activation status, non-card order/subscription fulfillment metadata received from our MoR/payment partner.
- **Internet or Other Electronic Network Activity:** Minimal Owner API request timestamps, endpoint status codes, and abuse-prevention rate-limit logs.
- **Sensitive Personal Information:** **None** collected or stored by WALLPHP directly (payment card credentials are collected exclusively by the Merchant of Record/payment partner under PCI-DSS).

### 7.2 Mandatory Confirmations (Zero Sale, Zero Sharing, Zero AI Training / ADMT)
- **Zero Sale of Personal Information:** WALLPHP **does not sell** personal information (and has not sold personal information in the preceding 12 months), including personal information of minors under 16.
- **Zero Sharing for Cross-Context Behavioral Advertising:** WALLPHP **does not share** personal information for cross-context behavioral advertising or third-party ad targeting. We honor browser **Global Privacy Control (GPC / `Sec-GPC: 1`)** signals across any web portal we operate.
- **Zero Automated AI Training:** WALLPHP **does not** use personal information, customer source code, or workspace artifacts to train artificial intelligence or machine learning models.
- **Zero ADMT Profiling:** WALLPHP **does not** deploy Automated Decision-Making Technology (ADMT) to evaluate, profile, or make significant decisions concerning consumers (such as employment, financial, housing, behavioral, or eligibility profiling) as regulated under the 2026 CPPA ADMT framework.

### 7.3 California Consumer Rights
California residents have the right to:
- **Right to Know / Access** the categories and specific pieces of personal information collected, sources, business purposes, and third-party disclosures;
- **Right to Delete** personal information collected from you, subject to statutory exceptions (such as security/fraud prevention and legal tax obligations);
- **Right to Correct** inaccurate personal information;
- **Right to Opt-Out of Sale or Sharing** (confirmed: no sale or sharing occurs);
- **Right to Limit Use and Disclosure of Sensitive Personal Information** (confirmed: none collected by WALLPHP);
- **Right to Non-Discrimination** (Cal. Civ. Code § 1798.125): We will never deny software access, charge different prices, or degrade service quality for exercising your privacy rights.

**Submitting a Request & Authorized Agents:** Submit verifiable requests to `privacy@example.com` (operator production contact). You may designate an authorized agent with signed written permission and identity verification. We acknowledge receipt within 10 business days and fulfill verified requests within **45 calendar days** (extendable once by an additional 45 days with notice where reasonably necessary).

---

## 8. Data Retention Schedule

We retain personal data only for as long as necessary for the stated purpose or as required by law:

| Data Category | Retention Period | Deletion / Anonymization Rule |
|---|---|---|
| Local desktop SQLite database, scan reports, manifests, and build artifacts | User-controlled (indefinite on local machine) | Permanently removed when deleted by the user; WALLPHP holds no server copy |
| Active license records & email contact (Owner MySQL) | Duration of active license + **90 days** grace/support window after expiration | Anonymized or deleted upon expiration of grace period or verified erasure request |
| Salted device activation hashes | Duration of active seat binding + up to **90 days** after deactivation or license termination | Hard-deleted from `activations` table after retention window |
| Payment webhook reconciliation & billing/tax audit records | **7 years** (or statutory tax/accounting period required in operator's jurisdiction) | Strictly limited to non-card fulfillment/accounting metadata; card/tax documents governed by MoR retention |
| Owner API security, rate-limit, and webhook audit logs | **30 to 90 days** rolling window | Automatically purged/rotated; secrets, raw license keys, and source code are never logged |
| Support & vulnerability disclosure records | Up to **24 months** following ticket resolution | Deleted sooner upon verified erasure request unless needed for active security/legal claims |

---

## 9. Subprocessor Categories and Vendor Governance

WALLPHP minimizes external processors. Where optional Owner API and commercial licensing services are operated, personal data may be processed only by vetted subprocessors within the following categories under written Data Processing Agreements (DPAs):

1. **Merchant of Record & Payment Providers:** Paddle Billing, Polar.sh, and/or Stripe (acting as independent Merchant of Record / controller for checkout, card processing, and tax remittance, and transmitting fulfillment webhooks to WALLPHP).
2. **Cloud Infrastructure & Database Hosting:** Managed server hosting and encrypted MySQL backup storage hosting the WALLPHP Owner API (`cmd/wallphp-api`).
3. **Transactional Email Delivery:** Authenticated email transport solely for license delivery, password/account verification, security advisories, and privacy-rights correspondence (no marketing ad networks).
4. **Signed Release & Checksum Distribution:** Static CDN/artifact hosting serving signed WALLPHP desktop binaries and manifests (processes standard transient HTTP connection metadata only; receives zero customer source code).

Before commercial launch, operators publish a concrete subprocessor list with entity names, processing regions, and advance change-notification terms for B2B/enterprise customers.

---

## 10. International Data Transfers

Where personal data of EEA, UK, or Swiss residents is transferred to countries without an adequacy decision from the European Commission, UK Secretary of State, or Swiss Federal Council, transfers are safeguarded through:
- Participation in the **EU-U.S. Data Privacy Framework (DPF)** (and UK/Swiss extensions) where the recipient is actively certified; and/or
- Execution of the **European Commission Standard Contractual Clauses (SCCs — Decision (EU) 2021/914)**, the **UK International Data Transfer Addendum (IDTA)**, and applicable **Swiss FADP clauses**;
- **Transfer Impact Assessments (TIAs)** combined with technical supplementary measures: local-first architecture (source code never transferred), TLS 1.2+/1.3 encryption in transit, encryption at rest for backups, irreversible hashing for license keys and device identifiers, and strict data minimization.

---

## 11. Security Safeguards and Breach Notification

### 11.1 Technical and Organizational Measures (GDPR Art. 32)
WALLPHP implements layered security aligned with [Threat Model](THREAT-MODEL.md) and [AI Protection & Anti-Nulling](AI-PROTECTION-AND-ANTI-NULLING.md):
- Local-first desktop architecture keeping source files isolated from network services;
- Server-side/offline custody (HSM/KMS) for Ed25519 private signing keys—never stored in desktop clients or MySQL tables;
- One-way salted/keyed hashing for license keys and device identifiers;
- Cryptographic webhook signature verification with replay protection (e.g., `Paddle-Signature` HMAC-SHA256, Standard Webhooks) and idempotent `payment_events` processing;
- TLS encryption in transit, encrypted MySQL backups with verified restore drills, parameterized database queries, structured secret-redacted logging, and strict least privilege;
- Strict HTTP AI opt-out headers (`Content-Usage: train-ai=n, ai-use=n`, `X-Robots-Tag: noai, noimageai, noindex`) on Owner API responses.

No security system can promise 100% immunity against all threats; we commit to transparent risk disclosure and rapid incident response.

### 11.2 Personal Data Breach Notification (GDPR Art. 33–34 & US State Laws)
In the event of a confirmed personal data breach affecting data controlled by WALLPHP:
- **Regulatory Notification:** We notify the competent supervisory authority without undue delay and, where feasible, within **72 hours** of becoming aware of the breach under GDPR Article 33 (unless the breach is unlikely to result in a risk to individuals' rights and freedoms).
- **Data Subject Notification:** Where a breach is likely to result in a high risk to individuals' rights and freedoms (GDPR Art. 34) or triggers notification under California Civil Code § 1798.82 or other applicable state/national breach statutes, we notify affected users without undue delay with clear details of affected categories, mitigation actions, and support contacts.
- **Incident Integrity:** Forensic audit logs are preserved strictly for investigation without collecting customer source code.

---

## 12. Children's Privacy

WALLPHP is a professional software engineering and release-management tool intended for adult developers and organizations. We do not knowingly collect personal data from individuals under the age of **16** (or the applicable age of digital consent in your jurisdiction). If we learn that personal data from a minor was inadvertently collected, we will promptly delete it.

---

## 13. Policy Updates and Contact

We version this Privacy Policy directly in the WALLPHP repository. For material changes affecting how personal data is processed, we will update the effective date, publish a clear changelog, and notify active license holders via email prior to the changes taking effect.

For privacy inquiries, GDPR/CCPA rights requests, or DPA requests, contact:
- **Email:** `privacy@example.com` *(operator to replace with verified production address before launch)*
- **Security disclosures:** `security@example.com` *(operator to replace with verified production address before launch)*
