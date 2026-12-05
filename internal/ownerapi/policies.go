package ownerapi

import "net/http"

// Static AI opt-out and anti-scraping response headers applied to EVERY response.
const (
	HeaderContentUsage = "Content-Usage"
	ValueContentUsage  = "train-ai=n, ai-use=n"

	HeaderXRobotsTag = "X-Robots-Tag"
	ValueXRobotsTag  = "noai, noimageai, noindex"

	HeaderTDMReservation = "tdm-reservation"
	ValueTDMReservation  = "1"
)

const robotsTxtBody = `# WALLPHP Owner API — Static AI Opt-Out & Crawler Restriction Policy
# Compliance notice: voluntary/legal compliance signal for compliant AI systems;
# not a physical access control substitute for authentication.

# Unified IETF AIPREF AI-Training Opt-Out Signal (Oct 30, 2026)
User-agent: __usage_ai-training
Disallow: /

User-agent: GPTBot
Disallow: /

User-agent: OAI-SearchBot
Disallow: /

User-agent: ChatGPT-User
Disallow: /

User-agent: ClaudeBot
Disallow: /

User-agent: Claude-Web
Disallow: /

User-agent: anthropic-ai
Disallow: /

User-agent: Google-Extended
Disallow: /

User-agent: CCBot
Disallow: /

User-agent: Bytespider
Disallow: /

User-agent: PerplexityBot
Disallow: /

User-agent: Applebot-Extended
Disallow: /

User-agent: Meta-ExternalAgent
Disallow: /

User-agent: Amazonbot
Disallow: /

User-agent: Diffbot
Disallow: /

User-agent: cohere-ai
Disallow: /

User-agent: *
Disallow: /
`

const wellKnownAITxtBody = `# WALLPHP Owner API — /.well-known/ai.txt (draft-car-ai-txt-wellknown-00)
# Compliance notice: machine-readable opt-out declaration for compliant AI systems.

Spec-Version: 1.0
Effective-Date: 2026-12-05
Contact: mailto:security@wallphp.invalid
Policy-URL: https://wallphp.invalid/policies/ai-protection

Agent: *
Training: deny
Scraping: deny
Indexing: deny
Caching: deny
`

const wellKnownAIJSONBody = `{
  "spec_version": "1.0",
  "standard": "draft-car-ai-txt-wellknown-00",
  "effective_date": "2026-12-05",
  "contact": "mailto:security@wallphp.invalid",
  "policy_url": "https://wallphp.invalid/policies/ai-protection",
  "default_policy": {
    "agent": "*",
    "training": "deny",
    "scraping": "deny",
    "indexing": "deny",
    "caching": "deny"
  },
  "rules": [
    {
      "agent": "*",
      "path": "/",
      "training": "deny",
      "scraping": "deny",
      "indexing": "deny",
      "caching": "deny"
    }
  ],
  "aipref": {
    "vocab_draft": "draft-ietf-aipref-vocab-08",
    "attach_draft": "draft-ietf-aipref-attach-05",
    "robots_signal_draft": "draft-kelley-aipref-training-preference-signal",
    "robots_token": "__usage_ai-training",
    "http_headers": {
      "Content-Usage": "train-ai=n, ai-use=n",
      "X-Robots-Tag": "noai, noimageai, noindex"
    }
  },
  "tdm_reservation": {
    "protocol": "W3C TDM Reservation Protocol",
    "legal_basis": "EU Directive 2019/790 Art. 4(3)",
    "tdm-reservation": 1,
    "well_known_path": "/.well-known/tdmrep.json"
  },
  "compliance_notice": "Machine-readable opt-out policy directive for compliant AI systems. Not a physical access control or guarantee against non-compliant actors."
}
`

const wellKnownTDMRepJSONBody = `[
  {
    "location": "/v1/*",
    "tdm-reservation": 1,
    "tdm-policy": "https://wallphp.invalid/policies/ai-protection"
  },
  {
    "location": "/*",
    "tdm-reservation": 1,
    "tdm-policy": "https://wallphp.invalid/policies/ai-protection"
  }
]
`

// securityAndAIHeadersMiddleware attaches mandatory security hardening and AI
// opt-out headers to every HTTP response (including errors and rate-limit replies).
func securityAndAIHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set(HeaderContentUsage, ValueContentUsage)
		h.Set(HeaderXRobotsTag, ValueXRobotsTag)
		h.Set(HeaderTDMReservation, ValueTDMReservation)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}
