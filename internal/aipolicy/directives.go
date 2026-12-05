package aipolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

const (
	// IETFAIPREFToken is the October 30, 2026 unified IETF AIPREF robots.txt token
	// specified in draft-kelley-aipref-training-preference-signal.
	IETFAIPREFToken = "__usage_ai-training"

	// HeaderContentUsage is the IETF AIPREF HTTP header name.
	HeaderContentUsage = "Content-Usage"
	// ValueContentUsage denies AI training and general AI reuse.
	ValueContentUsage = "train-ai=n, ai-use=n"

	// HeaderXRobotsTag is the crawler opt-out HTTP header name.
	HeaderXRobotsTag = "X-Robots-Tag"
	// ValueXRobotsTag denies AI indexing, image AI use, and search indexing.
	ValueXRobotsTag = "noai, noimageai, noindex"

	// HeaderTDMReservation is the W3C TDM Reservation Protocol HTTP header name.
	HeaderTDMReservation = "tdm-reservation"
	// ValueTDMReservation reserves rights under EU Directive 2019/790 Art. 4(3).
	ValueTDMReservation = "1"
)

var (
	// ErrInvalidProfile indicates malformed or unsafe directive profile inputs.
	ErrInvalidProfile = errors.New("aipolicy: invalid directive profile")
	// ErrUnsafePath indicates path traversal, absolute path injection, or symlink escape.
	ErrUnsafePath = errors.New("aipolicy: unsafe filesystem path")
)

var namedAICrawlers = []string{
	"GPTBot",
	"OAI-SearchBot",
	"ChatGPT-User",
	"ClaudeBot",
	"Claude-Web",
	"anthropic-ai",
	"Google-Extended",
	"CCBot",
	"Bytespider",
	"PerplexityBot",
	"Applebot-Extended",
	"Meta-ExternalAgent",
	"Amazonbot",
	"Diffbot",
	"cohere-ai",
}

var ideIgnoreFilenames = []string{
	".aiignore",
	".cursorignore",
	".claudeignore",
	".copilotignore",
	".geminiignore",
	".codeiumignore",
}

var defaultSensitiveRobotsPaths = []string{
	"/api/",
	"/build/",
	"/dist/",
	"/licenses/",
	"/manifests/",
	"/protected/",
	"/storage/",
	"/vendor/",
	"/.env",
	"/.git/",
}

var defaultTDMProtectedLocations = []string{
	"/api/*",
	"/dist/*",
	"/manifests/*",
	"/protected/*",
	"/*",
}

// NamedAICrawlers returns a copy of the 15 explicitly disallowed AI crawler user-agents.
func NamedAICrawlers() []string {
	out := make([]string, len(namedAICrawlers))
	copy(out, namedAICrawlers)
	return out
}

// IDEIgnoreFilenames returns a copy of the supported IDE/coding-agent ignore filenames.
func IDEIgnoreFilenames() []string {
	out := make([]string, len(ideIgnoreFilenames))
	copy(out, ideIgnoreFilenames)
	return out
}

// DirectiveProfile configures generation of deterministic static AI restriction files.
type DirectiveProfile struct {
	SiteName         string   `json:"site_name"`
	ContactEmail     string   `json:"contact_email"`
	PolicyURL        string   `json:"policy_url"`
	EffectiveDate    string   `json:"effective_date"`
	DisallowAllPaths bool     `json:"disallow_all_paths"`
	ProtectedPaths   []string `json:"protected_paths,omitempty"`
	ExtraIgnoreGlobs []string `json:"extra_ignore_globs,omitempty"`
}

// DefaultDirectiveProfile returns safe placeholder defaults matching policies/ai-directives/.
func DefaultDirectiveProfile() DirectiveProfile {
	return DirectiveProfile{
		SiteName:      "WALLPHP Application",
		ContactEmail:  "security@example.com",
		PolicyURL:     "https://example.com/policies/ai-protection",
		EffectiveDate: "2026-12-05",
		ProtectedPaths: []string{
			"/api/",
			"/dist/",
			"/manifests/",
			"/protected/",
		},
	}
}

// DirectiveBundle holds all generated static AI opt-out files, headers, and honest limits notice.
type DirectiveBundle struct {
	RobotsTxt       string            `json:"robots_txt"`
	WellKnownAITxt  string            `json:"well_known_ai_txt"`
	WellKnownAIJSON string            `json:"well_known_ai_json"`
	WellKnownTDMRep string            `json:"well_known_tdmrep_json"`
	HTTPHeaders     map[string]string `json:"http_headers"`
	IDEIgnoreFiles  map[string]string `json:"ide_ignore_files"`
	Files           map[string]string `json:"files"`
	HonestLimits    string            `json:"honest_limits"`
}

// GenerateDirectives produces deterministic, multi-standard static AI restriction files.
func GenerateDirectives(profile DirectiveProfile) (DirectiveBundle, error) {
	normalized, err := normalizeAndValidateProfile(profile)
	if err != nil {
		return DirectiveBundle{}, err
	}

	robotsTxt := buildRobotsTxt(normalized)
	aiTxt := buildWellKnownAITxt(normalized)
	aiJSON, err := buildWellKnownAIJSON(normalized)
	if err != nil {
		return DirectiveBundle{}, err
	}
	tdmrepJSON, err := buildWellKnownTDMRepJSON(normalized)
	if err != nil {
		return DirectiveBundle{}, err
	}

	headers := map[string]string{
		HeaderContentUsage:   ValueContentUsage,
		HeaderXRobotsTag:     ValueXRobotsTag,
		HeaderTDMReservation: ValueTDMReservation,
	}

	ignoreBody := buildIDEIgnoreContent(normalized)
	ideFiles := make(map[string]string, len(ideIgnoreFilenames))
	for _, name := range ideIgnoreFilenames {
		ideFiles[name] = ignoreBody
	}

	files := make(map[string]string, 4+len(ideIgnoreFilenames))
	files["robots.txt"] = robotsTxt
	files[".well-known/ai.txt"] = aiTxt
	files[".well-known/ai.json"] = aiJSON
	files[".well-known/tdmrep.json"] = tdmrepJSON
	for _, name := range ideIgnoreFilenames {
		files[name] = ignoreBody
	}

	return DirectiveBundle{
		RobotsTxt:       robotsTxt,
		WellKnownAITxt:  aiTxt,
		WellKnownAIJSON: aiJSON,
		WellKnownTDMRep: tdmrepJSON,
		HTTPHeaders:     headers,
		IDEIgnoreFiles:  ideFiles,
		Files:           files,
		HonestLimits:    HonestLimitsNotice(),
	}, nil
}

func normalizeAndValidateProfile(p DirectiveProfile) (DirectiveProfile, error) {
	defaults := DefaultDirectiveProfile()
	if strings.TrimSpace(p.SiteName) == "" {
		p.SiteName = defaults.SiteName
	}
	if strings.TrimSpace(p.ContactEmail) == "" {
		p.ContactEmail = defaults.ContactEmail
	}
	if strings.TrimSpace(p.PolicyURL) == "" {
		p.PolicyURL = defaults.PolicyURL
	}
	if strings.TrimSpace(p.EffectiveDate) == "" {
		p.EffectiveDate = defaults.EffectiveDate
	}

	for _, field := range []struct {
		name string
		val  string
	}{
		{"site_name", p.SiteName},
		{"contact_email", p.ContactEmail},
		{"policy_url", p.PolicyURL},
		{"effective_date", p.EffectiveDate},
	} {
		if hasControlChars(field.val) {
			return DirectiveProfile{}, fmt.Errorf("%w: %s contains control characters", ErrInvalidProfile, field.name)
		}
	}

	if strings.ContainsAny(p.ContactEmail, " \t") || !strings.Contains(p.ContactEmail, "@") {
		return DirectiveProfile{}, fmt.Errorf("%w: contact_email must be a valid email address without whitespace", ErrInvalidProfile)
	}
	if strings.ContainsAny(p.PolicyURL, " \t") || (!strings.HasPrefix(p.PolicyURL, "https://") && !strings.HasPrefix(p.PolicyURL, "http://")) {
		return DirectiveProfile{}, fmt.Errorf("%w: policy_url must use http:// or https:// without whitespace", ErrInvalidProfile)
	}

	cleanedPaths := make([]string, 0, len(p.ProtectedPaths))
	for _, raw := range p.ProtectedPaths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if hasControlChars(trimmed) || strings.ContainsAny(trimmed, " \t") || strings.Contains(trimmed, "..") {
			return DirectiveProfile{}, fmt.Errorf("%w: invalid protected path %q", ErrInvalidProfile, raw)
		}
		if !strings.HasPrefix(trimmed, "/") {
			trimmed = "/" + trimmed
		}
		cleanedPaths = append(cleanedPaths, trimmed)
	}
	p.ProtectedPaths = dedupeSorted(cleanedPaths)

	cleanedGlobs := make([]string, 0, len(p.ExtraIgnoreGlobs))
	for _, raw := range p.ExtraIgnoreGlobs {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if hasControlChars(trimmed) {
			return DirectiveProfile{}, fmt.Errorf("%w: invalid ignore glob %q", ErrInvalidProfile, raw)
		}
		cleanedGlobs = append(cleanedGlobs, trimmed)
	}
	p.ExtraIgnoreGlobs = dedupeSorted(cleanedGlobs)

	return p, nil
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func dedupeSorted(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, it := range items {
		if _, ok := seen[it]; ok {
			continue
		}
		seen[it] = struct{}{}
		out = append(out, it)
	}
	sort.Strings(out)
	return out
}

func buildRobotsTxt(p DirectiveProfile) string {
	var b strings.Builder
	b.WriteString("# WALLPHP Static AI Opt-Out Policy — robots.txt\n")
	b.WriteString("# Site: " + p.SiteName + "\n")
	b.WriteString("# Effective-Date: " + p.EffectiveDate + "\n")
	b.WriteString("# Companion HTTP headers:\n")
	b.WriteString("#   " + HeaderContentUsage + ": " + ValueContentUsage + "\n")
	b.WriteString("#   " + HeaderXRobotsTag + ": " + ValueXRobotsTag + "\n")
	b.WriteString("#   " + HeaderTDMReservation + ": " + ValueTDMReservation + "\n")
	b.WriteString("# Notice: Static compliance directive for compliant crawlers; not a physical access control.\n\n")

	b.WriteString("# Unified IETF AIPREF AI-Training Opt-Out Signal (Oct 30, 2026)\n")
	b.WriteString("# Spec: draft-kelley-aipref-training-preference-signal\n")
	b.WriteString("User-agent: " + IETFAIPREFToken + "\n")
	b.WriteString("Disallow: /\n\n")

	b.WriteString("# Explicit Disallow Rules for Named AI Crawlers\n")
	for _, agent := range namedAICrawlers {
		b.WriteString("User-agent: " + agent + "\n")
		b.WriteString("Disallow: /\n\n")
	}

	b.WriteString("# Default Crawler Guardrails\n")
	b.WriteString("User-agent: *\n")
	if p.DisallowAllPaths {
		b.WriteString("Disallow: /\n")
		return b.String()
	}

	merged := make([]string, 0, len(defaultSensitiveRobotsPaths)+len(p.ProtectedPaths))
	merged = append(merged, defaultSensitiveRobotsPaths...)
	merged = append(merged, p.ProtectedPaths...)
	for _, disallowed := range dedupeSorted(merged) {
		b.WriteString("Disallow: " + disallowed + "\n")
	}
	return b.String()
}

func buildWellKnownAITxt(p DirectiveProfile) string {
	var b strings.Builder
	b.WriteString("# WALLPHP Static AI Opt-Out Declaration — /.well-known/ai.txt\n")
	b.WriteString("# Specification: draft-car-ai-txt-wellknown-00\n")
	b.WriteString("# Notice: Compliance directive for compliant AI systems; not a cryptographic access control.\n\n")
	b.WriteString("Spec-Version: 1.0\n")
	b.WriteString("Effective-Date: " + p.EffectiveDate + "\n")
	b.WriteString("Contact: mailto:" + p.ContactEmail + "\n")
	b.WriteString("Policy-URL: " + p.PolicyURL + "\n\n")
	b.WriteString("Agent: *\n")
	b.WriteString("Training: deny\n")
	b.WriteString("Scraping: deny\n")
	b.WriteString("Indexing: deny\n")
	b.WriteString("Caching: deny\n")
	return b.String()
}

type aiJSONDoc struct {
	SpecVersion      string           `json:"spec_version"`
	Standard         string           `json:"standard"`
	SiteName         string           `json:"site_name"`
	EffectiveDate    string           `json:"effective_date"`
	Contact          string           `json:"contact"`
	PolicyURL        string           `json:"policy_url"`
	DefaultPolicy    aiJSONRule       `json:"default_policy"`
	Rules            []aiJSONPathRule `json:"rules"`
	AIPREF           aiJSONAIPREF     `json:"aipref"`
	TDMReservation   aiJSONTDM        `json:"tdm_reservation"`
	ComplianceNotice string           `json:"compliance_notice"`
}

type aiJSONRule struct {
	Agent    string `json:"agent"`
	Training string `json:"training"`
	Scraping string `json:"scraping"`
	Indexing string `json:"indexing"`
	Caching  string `json:"caching"`
}

type aiJSONPathRule struct {
	Agent    string `json:"agent"`
	Path     string `json:"path"`
	Training string `json:"training"`
	Scraping string `json:"scraping"`
	Indexing string `json:"indexing"`
	Caching  string `json:"caching"`
}

type aiJSONAIPREF struct {
	VocabDraft        string            `json:"vocab_draft"`
	AttachDraft       string            `json:"attach_draft"`
	RobotsSignalDraft string            `json:"robots_signal_draft"`
	RobotsToken       string            `json:"robots_token"`
	HTTPHeaders       map[string]string `json:"http_headers"`
}

type aiJSONTDM struct {
	Protocol       string `json:"protocol"`
	LegalBasis     string `json:"legal_basis"`
	TDMReservation int    `json:"tdm-reservation"`
	WellKnownPath  string `json:"well_known_path"`
}

func buildWellKnownAIJSON(p DirectiveProfile) (string, error) {
	doc := aiJSONDoc{
		SpecVersion:   "1.0",
		Standard:      "draft-car-ai-txt-wellknown-00",
		SiteName:      p.SiteName,
		EffectiveDate: p.EffectiveDate,
		Contact:       "mailto:" + p.ContactEmail,
		PolicyURL:     p.PolicyURL,
		DefaultPolicy: aiJSONRule{
			Agent:    "*",
			Training: "deny",
			Scraping: "deny",
			Indexing: "deny",
			Caching:  "deny",
		},
		Rules: []aiJSONPathRule{
			{
				Agent:    "*",
				Path:     "/",
				Training: "deny",
				Scraping: "deny",
				Indexing: "deny",
				Caching:  "deny",
			},
		},
		AIPREF: aiJSONAIPREF{
			VocabDraft:        "draft-ietf-aipref-vocab-08",
			AttachDraft:       "draft-ietf-aipref-attach-05",
			RobotsSignalDraft: "draft-kelley-aipref-training-preference-signal",
			RobotsToken:       IETFAIPREFToken,
			HTTPHeaders: map[string]string{
				HeaderContentUsage:   ValueContentUsage,
				HeaderXRobotsTag:     ValueXRobotsTag,
				HeaderTDMReservation: ValueTDMReservation,
			},
		},
		TDMReservation: aiJSONTDM{
			Protocol:       "W3C TDM Reservation Protocol",
			LegalBasis:     "EU Directive 2019/790 Art. 4(3)",
			TDMReservation: 1,
			WellKnownPath:  "/.well-known/tdmrep.json",
		},
		ComplianceNotice: HonestLimitsNotice(),
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal well-known ai.json: %w", err)
	}
	return string(raw) + "\n", nil
}

type tdmRepEntry struct {
	Location       string `json:"location"`
	TDMReservation int    `json:"tdm-reservation"`
	TDMPolicy      string `json:"tdm-policy"`
}

func buildWellKnownTDMRepJSON(p DirectiveProfile) (string, error) {
	seen := make(map[string]struct{}, len(defaultTDMProtectedLocations)+len(p.ProtectedPaths))
	locations := make([]string, 0, len(defaultTDMProtectedLocations)+len(p.ProtectedPaths))

	addLoc := func(loc string) {
		if _, ok := seen[loc]; ok {
			return
		}
		seen[loc] = struct{}{}
		locations = append(locations, loc)
	}

	for _, raw := range p.ProtectedPaths {
		loc := raw
		if strings.HasSuffix(loc, "/") {
			loc += "*"
		} else if !strings.HasSuffix(loc, "*") {
			loc += "/*"
		}
		if loc != "/*" {
			addLoc(loc)
		}
	}
	for _, loc := range defaultTDMProtectedLocations {
		if loc != "/*" {
			addLoc(loc)
		}
	}
	sort.Strings(locations)
	locations = append(locations, "/*")

	entries := make([]tdmRepEntry, 0, len(locations))
	for _, loc := range locations {
		entries = append(entries, tdmRepEntry{
			Location:       loc,
			TDMReservation: 1,
			TDMPolicy:      p.PolicyURL,
		})
	}

	raw, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal well-known tdmrep.json: %w", err)
	}
	return string(raw) + "\n", nil
}

func buildIDEIgnoreContent(p DirectiveProfile) string {
	var b strings.Builder
	b.WriteString("# WALLPHP Static IDE & Coding-Agent Ignore Policy\n")
	b.WriteString("# Site: " + p.SiteName + "\n")
	b.WriteString("# Notice: Compliance directive for compliant IDEs/agents; not a physical filesystem barrier.\n\n")
	b.WriteString("# Protected Build Outputs & Encoded Artifacts\n")
	b.WriteString("dist/\nbuild/\nout/\nprotected/\nworkspaces/\n*.wallphp\n*.phpcube\n*.encoded.php\n*.ic.php\n\n")
	b.WriteString("# Signed Manifests & Checksums\n")
	b.WriteString("manifests/\nmanifest.json\nmanifest.sig\n*.manifest.json\n*.manifest.sig\n*.sig\n*.sha256\n\n")
	b.WriteString("# License Payloads & Entitlements\n")
	b.WriteString("licenses/\n*.lic\n*.license\n*.entitlement\n*.entitlement.json\n*license*.json\n\n")
	b.WriteString("# Cryptographic Keys & Secrets\n")
	b.WriteString("keys/\nsecrets/\ncerts/\n*.pem\n*.key\n*.priv\n*.ed25519\n*.p12\n*.pfx\n*.jks\n.env\n.env.*\n!.env.example\n\n")
	b.WriteString("# Vendor Encoders, Loaders & Native Extensions\n")
	b.WriteString("loaders/\nvendor-bin/\nphp-runtime/\nphpcube*\nioncube*\n*.so\n*.dll\n*.dylib\n\n")
	b.WriteString("# Local Databases, Logs & Archives\n")
	b.WriteString("*.db\n*.sqlite\n*.sqlite3\n*.sql\n*.dump\nlogs/\n*.log\nreports/\n*.zip\n*.tar.gz\n*.tgz\n")

	if len(p.ExtraIgnoreGlobs) > 0 {
		b.WriteString("\n# Project-Specific Protected Paths\n")
		for _, g := range p.ExtraIgnoreGlobs {
			b.WriteString(g + "\n")
		}
	}
	return b.String()
}

// AIPolicyHeaders attaches WALLPHP static AI opt-out headers to HTTP responses.
func AIPolicyHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set(HeaderContentUsage, ValueContentUsage)
		h.Set(HeaderXRobotsTag, ValueXRobotsTag)
		h.Set(HeaderTDMReservation, ValueTDMReservation)
		next.ServeHTTP(w, r)
	})
}

// WriteDirectives safely writes all files from bundle into an explicit output directory,
// rejecting path traversal, absolute/UNC entry paths, NUL bytes, and symlink escapes.
func WriteDirectives(outputDir string, bundle DirectiveBundle) error {
	if err := validateOutputDir(outputDir); err != nil {
		return err
	}

	filesToWrite := bundle.Files
	if len(filesToWrite) == 0 {
		filesToWrite = make(map[string]string, 4+len(bundle.IDEIgnoreFiles))
		if bundle.RobotsTxt != "" {
			filesToWrite["robots.txt"] = bundle.RobotsTxt
		}
		if bundle.WellKnownAITxt != "" {
			filesToWrite[".well-known/ai.txt"] = bundle.WellKnownAITxt
		}
		if bundle.WellKnownAIJSON != "" {
			filesToWrite[".well-known/ai.json"] = bundle.WellKnownAIJSON
		}
		if bundle.WellKnownTDMRep != "" {
			filesToWrite[".well-known/tdmrep.json"] = bundle.WellKnownTDMRep
		}
		for name, content := range bundle.IDEIgnoreFiles {
			filesToWrite[name] = content
		}
	}
	if len(filesToWrite) == 0 {
		return fmt.Errorf("%w: empty directive bundle", ErrInvalidProfile)
	}

	keys := make([]string, 0, len(filesToWrite))
	for rel := range filesToWrite {
		if err := validateSafeRelPath(rel); err != nil {
			return err
		}
		keys = append(keys, rel)
	}
	sort.Strings(keys)

	absOut, err := filepath.Abs(outputDir)
	if err != nil {
		return fmt.Errorf("%w: resolve output dir: %v", ErrUnsafePath, err)
	}

	if err := ensureNonSymlinkDir(absOut); err != nil {
		return err
	}
	resolvedOut, err := filepath.EvalSymlinks(absOut)
	if err != nil {
		return fmt.Errorf("%w: eval output dir symlinks: %v", ErrUnsafePath, err)
	}

	for _, rel := range keys {
		targetPath := filepath.Join(resolvedOut, filepath.FromSlash(rel))
		if !isPathWithinRoot(resolvedOut, targetPath) {
			return fmt.Errorf("%w: path escapes output directory: %q", ErrUnsafePath, rel)
		}

		parentDir := filepath.Dir(targetPath)
		if err := ensureContainedDirs(resolvedOut, parentDir); err != nil {
			return err
		}

		// Refuse to overwrite a symlink target.
		if info, statErr := os.Lstat(targetPath); statErr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: target file is a symlink: %q", ErrUnsafePath, rel)
			}
			if info.IsDir() {
				return fmt.Errorf("%w: target path is a directory: %q", ErrUnsafePath, rel)
			}
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return fmt.Errorf("stat target %q: %w", rel, statErr)
		}

		if err := atomicWriteFile(targetPath, []byte(filesToWrite[rel]), 0o644); err != nil {
			return fmt.Errorf("write directive %q: %w", rel, err)
		}
	}

	return nil
}

func validateOutputDir(outputDir string) error {
	trimmed := strings.TrimSpace(outputDir)
	if trimmed == "" {
		return fmt.Errorf("%w: output directory is required", ErrUnsafePath)
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return fmt.Errorf("%w: output directory contains NUL byte", ErrUnsafePath)
	}
	// Reject explicit traversal segments anywhere in the caller-provided outputDir.
	normalizedSlashes := strings.ReplaceAll(trimmed, "\\", "/")
	for _, seg := range strings.Split(normalizedSlashes, "/") {
		if seg == ".." {
			return fmt.Errorf("%w: output directory contains traversal segment", ErrUnsafePath)
		}
	}
	cleaned := filepath.Clean(trimmed)
	if cleaned == string(filepath.Separator) || cleaned == "." {
		return fmt.Errorf("%w: refusing unsafe output directory %q", ErrUnsafePath, outputDir)
	}
	if info, err := os.Lstat(cleaned); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: output directory must not be a symlink", ErrUnsafePath)
		}
		if !info.IsDir() {
			return fmt.Errorf("%w: output path exists and is not a directory", ErrUnsafePath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: cannot stat output directory: %v", ErrUnsafePath, err)
	}
	return nil
}

func validateSafeRelPath(rel string) error {
	if rel == "" {
		return fmt.Errorf("%w: empty relative path", ErrUnsafePath)
	}
	if strings.ContainsRune(rel, '\x00') {
		return fmt.Errorf("%w: path contains NUL byte: %q", ErrUnsafePath, rel)
	}
	if strings.Contains(rel, "\\") {
		return fmt.Errorf("%w: path must use POSIX slashes: %q", ErrUnsafePath, rel)
	}
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "~") {
		return fmt.Errorf("%w: absolute or home-relative path rejected: %q", ErrUnsafePath, rel)
	}
	if len(rel) >= 2 && ((rel[0] >= 'A' && rel[0] <= 'Z') || (rel[0] >= 'a' && rel[0] <= 'z')) && rel[1] == ':' {
		return fmt.Errorf("%w: Windows drive prefix rejected: %q", ErrUnsafePath, rel)
	}
	if path.Clean(rel) != rel {
		return fmt.Errorf("%w: non-canonical relative path rejected: %q", ErrUnsafePath, rel)
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: traversal or empty segment rejected: %q", ErrUnsafePath, rel)
		}
	}
	return nil
}

func ensureNonSymlinkDir(dir string) error {
	if info, err := os.Lstat(dir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: directory is a symlink: %q", ErrUnsafePath, dir)
		}
		if !info.IsDir() {
			return fmt.Errorf("%w: path is not a directory: %q", ErrUnsafePath, dir)
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.MkdirAll(dir, 0o755)
}

func ensureContainedDirs(root, targetDir string) error {
	if targetDir == root {
		return nil
	}
	rel, err := filepath.Rel(root, targetDir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%w: directory escapes root: %q", ErrUnsafePath, targetDir)
	}
	cur := root
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		if info, err := os.Lstat(cur); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: intermediate directory is a symlink: %q", ErrUnsafePath, cur)
			}
			if !info.IsDir() {
				return fmt.Errorf("%w: intermediate path is not a directory: %q", ErrUnsafePath, cur)
			}
		} else if errors.Is(err, os.ErrNotExist) {
			if mkErr := os.Mkdir(cur, 0o755); mkErr != nil {
				return mkErr
			}
		} else {
			return err
		}
	}
	return nil
}

func isPathWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func atomicWriteFile(targetPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(targetPath)
	tmp, err := os.CreateTemp(dir, ".wallphp-directive-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
