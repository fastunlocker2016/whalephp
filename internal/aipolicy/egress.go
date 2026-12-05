package aipolicy

import (
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
)

var (
	// ErrEgressBlocked indicates that an outbound transfer violated local-first or zero-AI-egress policy.
	ErrEgressBlocked = errors.New("aipolicy: outbound egress blocked")
)

var defaultBlockedAIHosts = []string{
	"api.openai.com",
	"chatgpt.com",
	"api.anthropic.com",
	"claude.ai",
	"generativelanguage.googleapis.com",
	"aiplatform.googleapis.com",
	"api.cohere.com",
	"api.cohere.ai",
	"api.mistral.ai",
	"api.perplexity.ai",
	"api.deepseek.com",
	"api.groq.com",
	"api.together.xyz",
	"openrouter.ai",
	"api.x.ai",
	"api.fireworks.ai",
	"api.replicate.com",
	"huggingface.co",
	"api-inference.huggingface.co",
}

var defaultProtectedDirPrefixes = []string{
	"dist/",
	"build/",
	"out/",
	"protected/",
	"workspaces/",
	"manifests/",
	"licenses/",
	"keys/",
	"secrets/",
	"certs/",
	"loaders/",
	"vendor-bin/",
	"php-runtime/",
}

var defaultProtectedExactNames = map[string]struct{}{
	"manifest.json": {},
	"manifest.sig":  {},
	".env":          {},
}

var defaultProtectedSuffixes = []string{
	".php",
	".phtml",
	".inc",
	".wallphp",
	".phpcube",
	".encoded.php",
	".ic.php",
	".manifest.json",
	".manifest.sig",
	".sig",
	".sha256",
	".lic",
	".license",
	".entitlement",
	".entitlement.json",
	".pem",
	".key",
	".priv",
	".ed25519",
	".p12",
	".pfx",
	".jks",
	".so",
	".dll",
	".dylib",
	".db",
	".sqlite",
	".sqlite3",
	".sql",
	".dump",
}

// EgressRequest describes a candidate outbound network call evaluated by EgressGuard.
type EgressRequest struct {
	Endpoint        string   `json:"endpoint"`
	Purpose         string   `json:"purpose"`
	Paths           []string `json:"paths,omitempty"`
	ContainsSource  bool     `json:"contains_source"`
	ExplicitConsent bool     `json:"explicit_consent"`
}

// EgressDecision is the fail-closed evaluation output of EgressGuard.
type EgressDecision struct {
	Allowed bool   `json:"allowed"`
	Rule    string `json:"rule"`
	Reason  string `json:"reason"`
}

// EgressGuard enforces WALLPHP's local-first, zero-AI-egress security boundary.
type EgressGuard struct {
	LocalFirstOnly   bool
	BlockAIEgress    bool
	AllowlistedHosts []string
	BlockedAIHosts   []string
	ExtraIgnoreGlobs []string
}

// NewDefaultEgressGuard returns the secure fail-closed local-first guard.
func NewDefaultEgressGuard() *EgressGuard {
	blocked := make([]string, len(defaultBlockedAIHosts))
	copy(blocked, defaultBlockedAIHosts)
	return &EgressGuard{
		LocalFirstOnly: true,
		BlockAIEgress:  true,
		BlockedAIHosts: blocked,
	}
}

// HonestLimitsNotice returns the mandatory AGENTS.md threat-boundary honesty statement.
func HonestLimitsNotice() string {
	return "Static AI directives (robots.txt, /.well-known/ai.txt, /.well-known/ai.json, /.well-known/tdmrep.json, HTTP Content-Usage/X-Robots-Tag headers, and IDE ignore files) are machine-readable compliance and policy directives obeyed by compliant AI systems, crawlers, and IDEs. They are NOT physical or cryptographic guarantees against non-compliant scrapers or unauthorized actors. Technical anti-nulling, Ed25519 signed manifests, and licensed vendor encoders raise attack cost and detect tampering, but cannot stop a privileged host administrator controlling the OS, PHP runtime, or memory from observing local execution. WALLPHP never promises 100% security, 100% compatibility, or unbreakable protection."
}

// HonestLimitsNotice on EgressGuard exposes the same mandatory honesty boundary.
func (g *EgressGuard) HonestLimitsNotice() string {
	return HonestLimitsNotice()
}

// Check evaluates req fail-closed and blocks any attempt to transmit source code,
// protected/ignored paths, or payloads to AI endpoints or unallowlisted hosts.
func (g *EgressGuard) Check(req EgressRequest) (EgressDecision, error) {
	if g == nil {
		return deny("guard_uninitialized", "egress guard is not initialized; failing closed")
	}

	if req.ContainsSource {
		return deny("source_egress_prohibited", "transmitting application source code to external endpoints is prohibited")
	}

	for _, p := range req.Paths {
		if blocked, reason := g.isProtectedOrIgnoredPath(p); blocked {
			return deny("protected_path_blocked", reason)
		}
	}

	purposeLower := strings.ToLower(strings.TrimSpace(req.Purpose))
	if g.BlockAIEgress && isAIPurpose(purposeLower) {
		return deny("ai_egress_blocked", "outbound AI model, prompt, or training egress is blocked by policy")
	}

	parsed, err := url.Parse(strings.TrimSpace(req.Endpoint))
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" {
		return deny("invalid_endpoint", "outbound endpoint must be a valid URL with scheme and host")
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return deny("insecure_scheme", "outbound requests require HTTPS")
	}

	host := strings.ToLower(parsed.Hostname())
	if g.BlockAIEgress && g.isBlockedAIHost(host) {
		return deny("ai_endpoint_blocked", fmt.Sprintf("destination host %q is blocked by zero-AI-egress policy", host))
	}

	if g.LocalFirstOnly {
		return deny("local_first_only", "local-first mode blocks automatic outbound network requests")
	}

	if !req.ExplicitConsent {
		return deny("consent_required", "explicit user consent is required before external network transmission")
	}

	if !g.isAllowlistedHost(host) {
		return deny("host_not_allowlisted", fmt.Sprintf("destination host %q is not in the explicit allowlist", host))
	}

	return EgressDecision{
		Allowed: true,
		Rule:    "allowlisted_non_ai_metadata",
		Reason:  "request satisfies explicit consent, non-AI allowlist, and zero-source-egress policy",
	}, nil
}

func deny(rule, reason string) (EgressDecision, error) {
	return EgressDecision{
		Allowed: false,
		Rule:    rule,
		Reason:  reason,
	}, fmt.Errorf("%w (%s): %s", ErrEgressBlocked, rule, reason)
}

func isAIPurpose(purpose string) bool {
	if purpose == "" {
		return false
	}
	keywords := []string{"ai", "llm", "prompt", "training", "inference", "embedding", "completion", "model"}
	for _, kw := range keywords {
		if purpose == kw ||
			strings.HasPrefix(purpose, kw+"_") ||
			strings.HasPrefix(purpose, kw+"-") ||
			strings.HasSuffix(purpose, "_"+kw) ||
			strings.HasSuffix(purpose, "-"+kw) ||
			strings.Contains(purpose, "_"+kw+"_") ||
			strings.Contains(purpose, "-"+kw+"-") {
			return true
		}
	}
	return false
}

func (g *EgressGuard) isBlockedAIHost(host string) bool {
	for _, blocked := range g.BlockedAIHosts {
		b := strings.ToLower(strings.TrimSpace(blocked))
		if b == "" {
			continue
		}
		if host == b || strings.HasSuffix(host, "."+b) {
			return true
		}
	}
	// Guard common cloud AI inference endpoints.
	if strings.Contains(host, "bedrock-runtime.") && strings.HasSuffix(host, ".amazonaws.com") {
		return true
	}
	if strings.HasSuffix(host, ".openai.azure.com") {
		return true
	}
	return false
}

func (g *EgressGuard) isAllowlistedHost(host string) bool {
	for _, allowed := range g.AllowlistedHosts {
		if strings.EqualFold(strings.TrimSpace(allowed), host) {
			return true
		}
	}
	return false
}

func (g *EgressGuard) isProtectedOrIgnoredPath(rawPath string) (bool, string) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return true, "empty path entry rejected"
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return true, "path containing NUL byte rejected"
	}

	normalized := strings.ReplaceAll(trimmed, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return true, fmt.Sprintf("path traversal rejected: %q", rawPath)
		}
	}

	cleaned := strings.TrimPrefix(path.Clean(normalized), "/")
	lower := strings.ToLower(cleaned)
	base := path.Base(lower)

	if _, ok := defaultProtectedExactNames[base]; ok {
		return true, fmt.Sprintf("protected file %q cannot be transmitted externally", rawPath)
	}
	if strings.HasPrefix(base, ".env.") && base != ".env.example" {
		return true, fmt.Sprintf("environment secret file %q cannot be transmitted externally", rawPath)
	}
	for _, prefix := range defaultProtectedDirPrefixes {
		if strings.HasPrefix(lower, prefix) || strings.Contains(lower, "/"+prefix) {
			return true, fmt.Sprintf("protected directory path %q cannot be transmitted externally", rawPath)
		}
	}
	for _, suffix := range defaultProtectedSuffixes {
		if strings.HasSuffix(lower, suffix) {
			return true, fmt.Sprintf("protected or source file %q cannot be transmitted externally", rawPath)
		}
	}
	for _, glob := range g.ExtraIgnoreGlobs {
		gNorm := strings.ToLower(strings.TrimSpace(glob))
		if gNorm == "" || strings.HasPrefix(gNorm, "!") {
			continue
		}
		if strings.HasSuffix(gNorm, "/") {
			if strings.HasPrefix(lower, gNorm) || strings.Contains(lower, "/"+gNorm) {
				return true, fmt.Sprintf("path %q matched ignore directory %q", rawPath, glob)
			}
			continue
		}
		if ok, _ := path.Match(gNorm, base); ok {
			return true, fmt.Sprintf("path %q matched ignore pattern %q", rawPath, glob)
		}
		if ok, _ := path.Match(gNorm, lower); ok {
			return true, fmt.Sprintf("path %q matched ignore pattern %q", rawPath, glob)
		}
	}
	return false, ""
}
