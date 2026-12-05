package privacy

import "regexp"

const redactedToken = "[REDACTED]"

var (
	// Multi-line PEM private keys (RSA, EC, OPENSSH, ED25519, PKCS#8).
	rePEMPrivateKey = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)

	// HTTP Authorization Bearer & Basic tokens.
	reBearerToken = regexp.MustCompile(`(?i)\b(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	reBasicAuth   = regexp.MustCompile(`(?i)\b(Basic\s+)[A-Za-z0-9+/=]{8,}`)

	// Prefixed API keys & webhook secrets (Stripe, Paddle, Polar, OpenAI-style sk-).
	rePrefixedKeys = regexp.MustCompile(`\b(?:sk_[A-Za-z0-9_-]{8,}|sk-[A-Za-z0-9_-]{16,}|pk_[A-Za-z0-9_-]{8,}|whsec_[A-Za-z0-9_-]{8,}|pdl_[A-Za-z0-9_-]{8,}|polar_[A-Za-z0-9_-]{8,})\b`)

	// URL-style DSN credentials: scheme://user:password@host
	reURLDSNPassword = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^:@\s/]+:)([^@\s/]+)(@)`)

	// Go MySQL driver DSN credentials: user:password@tcp(...) or user:password@unix(...)
	reMySQLDSNPassword = regexp.MustCompile(`\b([A-Za-z0-9_.-]+:)([^:@\s/]+)(@(?:tcp|unix)\()`)

	// Structured WALLPHP / commercial license keys (e.g. WALLPHP-ABCD-1234-EFGH-5678 or LIC-...).
	reStructuredLicenseKey = regexp.MustCompile(`\b(?:WALLPHP|WPHP|LIC)(?:-[A-Z0-9]{4,}){2,}\b`)

	// Explicit key/value license_key, password, secret, token assignments in logs or configs.
	reKVSecret = regexp.MustCompile(`(?i)\b(license[_-]?key|password|passwd|pwd|api[_-]?key|webhook[_-]?secret|client[_-]?secret|access[_-]?token)\s*([:=])\s*(?:"[^"]*"|'[^']*'|[^\s;,&]+)`)
)

// RedactSecrets scrubs Bearer/Basic tokens, PEM private keys, prefixed API/webhook keys
// (sk_, pk_, whsec_, pdl_, polar_), DSN passwords, and license keys from logs and diagnostics.
func RedactSecrets(input string) string {
	if input == "" {
		return ""
	}
	out := input
	out = rePEMPrivateKey.ReplaceAllString(out, "[REDACTED_PRIVATE_KEY]")
	out = reBearerToken.ReplaceAllString(out, "${1}"+redactedToken)
	out = reBasicAuth.ReplaceAllString(out, "${1}"+redactedToken)
	out = rePrefixedKeys.ReplaceAllString(out, redactedToken)
	out = reURLDSNPassword.ReplaceAllString(out, "${1}"+redactedToken+"${3}")
	out = reMySQLDSNPassword.ReplaceAllString(out, "${1}"+redactedToken+"${3}")
	out = reStructuredLicenseKey.ReplaceAllString(out, redactedToken)
	out = reKVSecret.ReplaceAllString(out, "${1}${2}"+redactedToken)
	return out
}
