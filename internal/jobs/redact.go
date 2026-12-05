package jobs

import (
	"regexp"
	"strings"
	"unicode"
)

const maxDiagnosticBytes = 512

var (
	rePEMBlock      = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
	reBearerToken   = regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._\-+/=]+`)
	rePrefixedToken = regexp.MustCompile(`\b(?:sk|pk|whsec|pdl|polar|ghp|gho|github_pat|glpat)_[A-Za-z0-9_\-]{6,}`)
	reURLCreds      = regexp.MustCompile(`://[^/\s:@]+:[^/\s@]+@`)
	reKeyValueSec   = regexp.MustCompile(`(?i)\b(password|passwd|secret|token|api[_-]?key|license[_-]?key)\s*([=:])\s*([^\s,;'"` + "`" + `]+)`)
)

// RedactDiagnostic strips common secret shapes and control characters and bounds length
// before persisting diagnostics to SQLite or surfacing them in job events.
func RedactDiagnostic(input string) string {
	if input == "" {
		return ""
	}
	s := rePEMBlock.ReplaceAllString(input, "[REDACTED_PEM]")
	s = reBearerToken.ReplaceAllString(s, "Bearer [REDACTED]")
	s = rePrefixedToken.ReplaceAllString(s, "[REDACTED_TOKEN]")
	s = reURLCreds.ReplaceAllString(s, "://[REDACTED]@")
	s = reKeyValueSec.ReplaceAllString(s, "${1}${2}[REDACTED]")

	var b strings.Builder
	b.Grow(min(len(s), maxDiagnosticBytes))
	for _, r := range s {
		if r == '\r' || r == '\n' || r == '\t' {
			r = ' '
		} else if r == '\x00' || unicode.IsControl(r) {
			continue
		}
		if b.Len()+len(string(r)) > maxDiagnosticBytes {
			break
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if len(s) > maxDiagnosticBytes && len(out) <= maxDiagnosticBytes {
		const suffix = "...[truncated]"
		if len(out)+len(suffix) > maxDiagnosticBytes {
			cut := maxDiagnosticBytes - len(suffix)
			if cut < 0 {
				cut = 0
			}
			out = strings.TrimSpace(out[:cut])
		}
		out += suffix
	}
	return out
}
