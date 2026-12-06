package privacy

// PolicySection represents a structured human-readable privacy policy section.
type PolicySection struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	LegalBasis string   `json:"legal_basis,omitempty"`
	Summary    string   `json:"summary"`
	Details    []string `json:"details"`
}

// PolicyDocument holds the formal WALLPHP Privacy Policy metadata and full sections
// aligned with docs/03-security/PRIVACY-POLICY.md (GDPR Art. 6, 13, 15-22, 32-34 & 2026 CCPA/CPRA).
type PolicyDocument struct {
	Version                 string          `json:"version"`
	EffectiveDate           string          `json:"effective_date"`
	Title                   string          `json:"title"`
	LocalFirstDefault       bool            `json:"local_first_default"`
	ZeroAITraining          bool            `json:"zero_ai_training"`
	ZeroSaleOrSharing       bool            `json:"zero_sale_or_sharing"`
	ZeroADMTProfiling       bool            `json:"zero_admt_profiling"`
	PCIDSSBoundary          string          `json:"pci_dss_boundary"`
	Frameworks              []string        `json:"frameworks"`
	GDPRArticles            []string        `json:"gdpr_articles"`
	CCPACPRADisclosures     []string        `json:"ccpa_cpra_disclosures"`
	ContactEmailPlaceholder string          `json:"contact_email_placeholder"`
	Sections                []PolicySection `json:"sections"`
}

// CurrentPolicy returns the canonical v1.0 WALLPHP Privacy Policy document.
func CurrentPolicy() PolicyDocument {
	return PolicyDocument{
		Version:           "1.0",
		EffectiveDate:     "2026-12-05",
		Title:             "WALLPHP Privacy Policy (GDPR & 2026 CCPA/CPRA)",
		LocalFirstDefault: true,
		ZeroAITraining:    true,
		ZeroSaleOrSharing: true,
		ZeroADMTProfiling: true,
		PCIDSSBoundary:    "PCI-DSS SAQ-A via Merchant of Record hosted checkout (Paddle Billing, Polar.sh, optional Stripe); WALLPHP never touches or stores raw PAN/CVV data.",
		Frameworks: []string{
			"GDPR (EU/EEA, UK GDPR, Swiss FADP)",
			"CCPA / CPRA (including 2026 CPPA ADMT, Risk Assessment & Cybersecurity Audit regulations)",
			"PCI-DSS SAQ-A Payment Boundary",
		},
		GDPRArticles: []string{
			"Art. 6",
			"Art. 13",
			"Art. 15",
			"Art. 16",
			"Art. 17",
			"Art. 18",
			"Art. 19",
			"Art. 20",
			"Art. 21",
			"Art. 22",
			"Art. 32",
			"Art. 33",
			"Art. 34",
		},
		CCPACPRADisclosures: []string{
			"Zero sale of personal information (including minors under 16)",
			"Zero sharing for cross-context behavioral advertising; Global Privacy Control (Sec-GPC: 1) honored",
			"Zero automated AI model training on personal data or customer source code",
			"Zero Automated Decision-Making Technology (ADMT) consumer profiling under 2026 CPPA rules",
			"Zero Sensitive Personal Information collected directly by WALLPHP",
			"Right to Know, Delete, Correct, Opt-Out, Limit SPI, and Non-Discrimination (45-day fulfillment)",
		},
		ContactEmailPlaceholder: "privacy@example.com",
		Sections: []PolicySection{
			{
				ID:      "scope-and-controller",
				Title:   "1. Scope and Data Controller Identity",
				Summary: "Covers the WALLPHP local desktop application, optional Owner API & License Service (cmd/wallphp-api), and official documentation/support channels.",
				Details: []string{
					"Operator legal entity name, registered mailing address, DPO/privacy contact (privacy@example.com placeholder), and EU/UK Art. 27 representative details must be populated prior to commercial operation.",
					"Using WALLPHP solely in local/offline desktop mode transmits zero personal data to WALLPHP servers.",
				},
			},
			{
				ID:      "local-first-zero-ai",
				Title:   "2. Core Architectural Commitment: Local-First & Zero-AI-Training",
				Summary: "All project source code, filesystem inventories, scan findings, build workspaces, manifests, and vendor installations stay strictly on your local machine by default.",
				Details: []string{
					"Zero automatic upload of PHP/Laravel/Go/Rust source code, directory paths, Composer/Cargo metadata, static scan reports, or local SQLite preferences.",
					"Zero silent telemetry and zero transmission of workspace contents to third-party AI providers or model training pipelines.",
					"Any future optional AI-assisted workflow must remain disabled by default, require explicit opt-in consent, preview exact data before transmission, and honor .aiignore rules.",
				},
			},
			{
				ID:      "optional-online-data",
				Title:   "3. Minimized Personal Data Processed (Optional Owner API Only)",
				Summary: "When you purchase a commercial license or explicitly enable Owner API license sync, WALLPHP processes only minimized licensing and billing reconciliation metadata.",
				Details: []string{
					"Account & contact identifiers: email address, internal account ID, optional organization name.",
					"License & entitlement metadata: plan tier, status (active, grace, suspended, revoked, expired), timestamps, Ed25519 entitlement key ID (kid).",
					"Minimized cryptographic identifiers: one-way salted/keyed license key hash and irreversible salted device fingerprint hash (never raw hardware serials or file paths).",
					"Billing reconciliation metadata: provider identifier (paddle, polar, stripe), order/subscription IDs, payment/refund/chargeback state, tax region code.",
					"API security & audit logs: timestamp, endpoint path, HTTP status code, short-retention rate-limiting IP, activation/revocation audit event.",
					"Explicitly NEVER collected: raw payment card numbers (PAN), CVV/CVC, bank credentials, customer source code, private signing keys, government IDs, biometrics, or GPS location.",
				},
			},
			{
				ID:      "mor-payment-boundary",
				Title:   "4. Merchant of Record & Payment Processor Boundary (PCI-DSS SAQ-A)",
				Summary: "Payment collection, invoicing, and global sales tax/VAT remittance occur exclusively on hosted checkouts operated by Paddle Billing (primary), Polar.sh (secondary), or optional Stripe.",
				Details: []string{
					"WALLPHP servers and desktop binaries never touch, process, transmit, or store raw payment card numbers or CVV data.",
					"Paddle Billing and Polar.sh act as independent Merchants of Record / controllers for checkout, VAT/GST/sales tax invoicing, and fraud screening.",
					"WALLPHP receives only cryptographically verified webhook fulfillment events to issue, renew, suspend, or revoke Ed25519-signed license entitlements.",
				},
			},
			{
				ID:         "gdpr-lawful-bases",
				Title:      "5. GDPR Lawful Bases (Art. 6) and Transparency Disclosures (Art. 13)",
				LegalBasis: "GDPR Art. 6(1)(a), 6(1)(b), 6(1)(c), 6(1)(f); Art. 13; Art. 22",
				Summary:    "Personal data for EEA, UK, and Swiss individuals is processed strictly under documented GDPR Art. 6(1) lawful bases with zero automated profiling.",
				Details: []string{
					"Art. 6(1)(b) Performance of a contract: issuing, activating, verifying, and administering commercial licenses and Ed25519 entitlements.",
					"Art. 6(1)(b) & 6(1)(c) Contract and Legal obligation: processing payment/refund/chargeback webhooks and maintaining statutory tax/accounting reconciliation records.",
					"Art. 6(1)(f) Legitimate interests: securing the Owner API against abuse, replay attacks, and license fraud with strict minimization and short log retention.",
					"Art. 6(1)(a) Explicit, freely given, revocable consent: any future opt-in diagnostics or optional integrations (disabled by default).",
					"Art. 13 & Art. 22 transparency: no automated profiling or decision-making producing legal effects; users may request human review of deterministic billing-webhook license transitions and may lodge complaints with EEA/UK ICO/Swiss FDPIC supervisory authorities.",
				},
			},
			{
				ID:         "gdpr-data-subject-rights",
				Title:      "6. GDPR Data Subject Rights (Articles 15–22)",
				LegalBasis: "GDPR Art. 7(3), Art. 12(3), Art. 15–22",
				Summary:    "EEA, UK, and Swiss individuals may exercise full access, rectification, erasure, restriction, portability, objection, and consent-withdrawal rights within one (1) month.",
				Details: []string{
					"Art. 15 Right of Access, Art. 16 Rectification, Art. 17 Erasure (subject to statutory tax/legal exceptions), Art. 18 Restriction, Art. 19 Notification Obligation.",
					"Art. 20 Data Portability (structured JSON or CSV export), Art. 21 Right to Object to Art. 6(1)(f) processing, Art. 22 Automated Decision-Making rights, Art. 7(3) Right to Withdraw Consent.",
					"Proportionate identity verification; responses within 1 month (extendable by up to 2 months for complex requests under Art. 12(3) with notice).",
				},
			},
			{
				ID:         "ccpa-cpra-2026",
				Title:      "7. 2026 California Privacy Disclosures (CCPA / CPRA)",
				LegalBasis: "Cal. Civ. Code § 1798.100 et seq. & 2026 CPPA Regulations",
				Summary:    "Confirms zero sale, zero sharing, zero AI training, zero ADMT profiling, GPC signal compliance, and full California consumer rights.",
				Details: []string{
					"Categories collected in preceding 12 months (only if optional Owner API used): Identifiers (email, account ID, salted device hash, transient rate-limit IP), Commercial Information (plan/order metadata), and minimal Owner API network logs. Sensitive Personal Information: None.",
					"WALLPHP does NOT sell personal information (including minors under 16) and does NOT share personal information for cross-context behavioral advertising. Honors Sec-GPC: 1.",
					"WALLPHP does NOT use personal information or source code for AI model training and does NOT deploy ADMT profiling regulated under 2026 CPPA rules.",
					"California rights: Know/Access, Delete, Correct, Opt-Out of Sale/Sharing, Limit Sensitive Personal Information, Non-Discrimination (Cal. Civ. Code § 1798.125). Acknowledged within 10 business days, fulfilled within 45 calendar days.",
				},
			},
			{
				ID:      "retention-and-transfers",
				Title:   "8. Data Retention, Subprocessors & International Transfers",
				Summary: "Minimized retention windows, strict subprocessor DPAs, and DPF/SCC/IDTA safeguards for cross-border transfers.",
				Details: []string{
					"Local desktop SQLite DB, scan reports, manifests, and artifacts: strictly user-controlled on local disk (WALLPHP holds no server copy).",
					"Active license records & email: active term + 90 days grace/support window; salted device hashes: active seat + up to 90 days after deactivation.",
					"Billing/tax reconciliation metadata: 7 years (or statutory period); API security/rate-limit logs: 30–90 days rolling; support tickets: up to 24 months.",
					"Subprocessor categories: Merchant of Record/payment providers (Paddle, Polar.sh, Stripe), encrypted cloud hosting/MySQL backups, transactional email, and signed release CDN.",
					"International transfers protected by EU-U.S. Data Privacy Framework (where certified), EU SCCs (Decision (EU) 2021/914), UK IDTA, Swiss FADP clauses, and Transfer Impact Assessments.",
				},
			},
			{
				ID:         "security-and-breach",
				Title:      "9. Security Safeguards & Breach Notification (GDPR Art. 32–34)",
				LegalBasis: "GDPR Art. 32, Art. 33, Art. 34; Cal. Civ. Code § 1798.82",
				Summary:    "Layered technical/organizational security measures, 72-hour regulatory breach notification, and honest risk transparency.",
				Details: []string{
					"Art. 32 safeguards: local-first isolation, server-side/offline HSM/KMS custody for Ed25519 private keys, salted hashing for license/device IDs, HMAC webhook verification with replay protection, TLS in transit, encrypted backups, and secret-redacted logging.",
					"Art. 33 regulatory notification without undue delay and where feasible within 72 hours of becoming aware of a confirmed personal data breach.",
					"Art. 34 & state-law data subject notification without undue delay for high-risk breaches, preserving forensic audit logs without collecting customer source code.",
					"Children's privacy: professional developer tool not directed to individuals under 16.",
				},
			},
		},
	}
}
