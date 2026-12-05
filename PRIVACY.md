# WALLPHP Privacy Summary

**Full legal policy:** [WALLPHP Privacy Policy (GDPR & 2026 CCPA/CPRA)](docs/05-security/PRIVACY-POLICY.md)  
**AI & anti-nulling specification:** [AI Protection & Anti-Nulling](docs/05-security/AI-PROTECTION-AND-ANTI-NULLING.md)  
**Security architecture:** [Threat Model](docs/05-security/THREAT-MODEL.md) | **Repo AI ignore policy:** [.aiignore](.aiignore)

---

## Privacy at a Glance

WALLPHP is built around a **local-first, zero-AI-egress** architecture so your source code stays under your control.

### 1. What Stays on Your Machine (Default)
- **Source code** (PHP, Laravel, Go, Rust, templates, configuration)
- **Project paths, file inventories, scan reports, and dry-run plans**
- **Build workspaces, protected artifacts, signed manifests, and local SQLite metadata**
- **Vendor encoder binaries and vendor licenses** (PHPcube, ionCube)

WALLPHP **never** uploads your source code, project structure, or build artifacts automatically, and **never** transmits workspace data to AI providers or model-training pipelines.

### 2. Optional Owner API & Licensing Data (Minimized)
If you connect to the optional WALLPHP Owner API (`cmd/wallphp-api`) to activate or verify a commercial license, only minimal licensing metadata is processed:
- Contact email address
- License status and plan tier
- One-way hashed license key (never logged in plaintext)
- Salted, irreversible device hash (for seat activation without collecting raw hardware serials or file paths)
- Minimal security/audit timestamps and short-term rate-limit logs

### 3. Payment & Tax Boundary (Merchant of Record / PCI-DSS)
Commercial checkout, VAT/GST/Sales Tax handling, and card processing are delegated to hosted portals operated by **Merchant of Record / payment partners** (**Paddle Billing**, **Polar.sh**, or optional **Stripe**).
- **WALLPHP never collects, touches, or stores raw payment card numbers (PAN), CVVs, or bank details.**
- WALLPHP receives only verified webhook fulfillment metadata (order/subscription ID, status, email, tax region) to grant, renew, suspend, or revoke Ed25519-signed license entitlements.

### 4. Your Rights & Commitments (GDPR & 2026 CCPA/CPRA)
- **Zero sale and zero sharing** of personal information for cross-context behavioral advertising.
- **Zero automated AI training** and **zero ADMT profiling** (aligned with 2026 California CPPA regulations and GDPR Art. 22).
- **Full GDPR rights (Art. 15–22)** and **California privacy rights**: access, rectification/correction, erasure/deletion, restriction, portability, objection, and non-discrimination.
- **72-hour breach notification commitment** under GDPR Art. 33–34 and applicable breach statutes.

For full lawful bases (GDPR Art. 6), Article 13 disclosures, retention schedules, subprocessor categories, international transfer safeguards, and how to submit a privacy request, read the complete [WALLPHP Privacy Policy](docs/05-security/PRIVACY-POLICY.md).
