package codegen

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
	"github.com/fastunlocker2016/whalephp/internal/clock"
)

const (
	maxAuditFiles             = 20000
	maxAuditFileBytes         = 2 * 1024 * 1024 // 2 MiB per scanned file
	maxAuditDepth             = 64
	maxFindingsPerRulePerFile = 16

	// HonestSecurityAuditLimitsNotice states the realistic boundaries of static Laravel security checks.
	HonestSecurityAuditLimitsNotice = "Static Laravel Security Guard checks (LSG-001 through LSG-012 and AN-001 through AN-006) detect known anti-patterns and misconfigurations. Passing static checks does not guarantee 100% security, does not prove the absence of logic or runtime vulnerabilities, and cannot stop a privileged host administrator from inspecting runtime execution."
)

var (
	// ErrInvalidAuditTarget indicates the requested audit root is missing, unsafe, symlinked, or not a directory.
	ErrInvalidAuditTarget = errors.New("codegen: invalid laravel security audit target")

	laravelSecurityRulesEvaluated = []string{
		"LSG-001",
		"LSG-002",
		"LSG-003",
		"LSG-004",
		"LSG-005",
		"LSG-006",
		"LSG-007",
		"LSG-008",
		"LSG-009",
		"LSG-010",
		"LSG-011",
		"LSG-012",
		"AN-001",
		"AN-002",
		"AN-003",
		"AN-004",
		"AN-005",
		"AN-006",
	}

	// LSG-001: Hardcoded debug => true (or env('APP_DEBUG', true)) in config/app.php.
	reConfigDebugTrue        = regexp.MustCompile(`(?i)['"]debug['"]\s*=>\s*(?:\(\s*bool\s*\)\s*)?true\b`)
	reConfigDebugEnvDefaultT = regexp.MustCompile(`(?i)['"]debug['"]\s*=>\s*(?:\(\s*bool\s*\)\s*)?env\s*\(\s*['"]APP_DEBUG['"]\s*,\s*true\s*\)`)

	// LSG-002: Hardcoded APP_KEY=base64:... or high-confidence secret tokens / PEM private keys.
	rePHPAppKeyBase64 = regexp.MustCompile(`(?i)(?:['"](?:app_)?key['"]\s*(?:=>|,)\s*(?:env\s*\([^,]+,\s*)?['"]|\$app_?key\s*=\s*['"]|APP_KEY\s*=\s*['"]?)base64:([A-Za-z0-9+/=]{16,})`)
	reKnownSecretTok  = regexp.MustCompile(
		`(?:` +
			`\bsk_live_[0-9A-Za-z]{16,}` +
			`|\brk_live_[0-9A-Za-z]{16,}` +
			`|\bwhsec_[0-9A-Za-z]{16,}` +
			`|\bAKIA[0-9A-Z]{16}\b` +
			`|\bghp_[0-9A-Za-z]{30,}` +
			`|\bgithub_pat_[0-9A-Za-z_]{30,}` +
			`|\bsk-proj-[0-9A-Za-z_-]{20,}` +
			`|\bsk-ant-[0-9A-Za-z_-]{20,}` +
			`|\bpdl_live_[0-9A-Za-z_]{16,}` +
			`|\bpolar_oat_[0-9A-Za-z_]{16,}` +
			`|-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----` +
			`)`,
	)
	rePHPHardcodedSecretAssign = regexp.MustCompile(`(?i)['"](?:api_secret|client_secret|signing_secret|webhook_secret|private_key|secret_key|access_token|bearer_token|api_key)['"]\s*=>\s*['"]([^'"\r\n]{12,})['"]`)

	// LSG-003: Mass-assignment vulnerabilities.
	reGuardedEmpty = regexp.MustCompile(`(?i)\$guarded\s*=\s*(?:\[\s*\]|array\s*\(\s*\))`)
	reModelUnguard = regexp.MustCompile(`(?i)\b(?:\\?[A-Za-z_][A-Za-z0-9_\\]*)::unguard\s*\(`)

	// LSG-004: Raw SQL sink call sites (first argument inspected with quote/paren-aware scanner).
	reRawSQLCall = regexp.MustCompile(`(?i)(?:\bDB::raw|\b(?:or)?whereRaw|\borderByRaw|\bselectRaw|\b(?:or)?havingRaw)\s*\(`)

	// LSG-005: Unescaped Blade output blocks.
	reBladeRawExpr     = regexp.MustCompile(`(?s)\{!!(.*?)!!\}`)
	reBladeComment     = regexp.MustCompile(`(?s)\{\{--.*?--\}\}`)
	reBladeDangerToken = regexp.MustCompile(`(?i)(?:\$[A-Za-z_][A-Za-z0-9_]*|\brequest\s*\()`)

	// LSG-006: Dangerous PHP RCE and unsafe deserialization sinks.
	reDangerousPHPCall = regexp.MustCompile(`(?i)(->|\?->|::|\bfunction\s+)?\\?\b(unserialize|shell_exec|passthru|proc_open|popen|exec|system)\s*\(`)

	// LSG-007: env() calls outside config/.
	reEnvCall = regexp.MustCompile(`(?i)(->|\?->|::|\bfunction\s+)?\\?\benv\s*\(`)

	// LSG-008: Wildcard CORS with credentials or CSRF wildcard exemption.
	reCORSWildcardOrigin     = regexp.MustCompile(`(?is)['"]allowed_origins['"]\s*=>\s*(?:\[|array\s*\()[^\]\)]*['"]\*['"]`)
	reCORSSupportsCredsTrue  = regexp.MustCompile(`(?i)['"]supports_credentials['"]\s*=>\s*true\b`)
	reCSRFExceptWildcard     = regexp.MustCompile(`(?is)\$except\s*=\s*(?:\[|array\s*\()[^\]\)]*['"]\*['"]`)
	reValidateCSRFWildcard   = regexp.MustCompile(`(?is)validateCsrfTokens\s*\([^)]*['"]\*['"]`)
	reMiddlewareSecurityConf = regexp.MustCompile(`(?i)config\s*\(\s*['"]security(?:\.|['"])`)

	auditBinaryAssetExts = map[string]struct{}{
		".png":   {},
		".jpg":   {},
		".jpeg":  {},
		".gif":   {},
		".webp":  {},
		".ico":   {},
		".woff":  {},
		".woff2": {},
		".ttf":   {},
		".otf":   {},
		".pdf":   {},
		".zip":   {},
		".gz":    {},
		".tar":   {},
		".mp3":   {},
		".mp4":   {},
	}
)

// AuditLaravelProject performs a strictly read-only, symlink-safe, bounded Laravel Security Guard
// and Anti-Nulling audit (LSG-001..LSG-012 + AN-001..AN-006) against rootDir.
func AuditLaravelProject(ctx context.Context, rootDir string) (SecurityAuditReport, error) {
	return AuditLaravelProjectWithClock(ctx, rootDir, clock.SystemClock{})
}

// AuditLaravelProjectWithClock allows deterministic timestamps in tests.
func AuditLaravelProjectWithClock(ctx context.Context, rootDir string, clk clock.Clock) (SecurityAuditReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if clk == nil {
		clk = clock.SystemClock{}
	}
	if err := ctx.Err(); err != nil {
		return SecurityAuditReport{}, err
	}

	resolvedRoot, err := resolveAuditRootDir(rootDir)
	if err != nil {
		return SecurityAuditReport{}, err
	}

	state := &laravelAuditWalkState{
		ctx:          ctx,
		resolvedRoot: resolvedRoot,
		findings:     make([]SecurityFinding, 0, 16),
	}

	if err := state.walkDir(resolvedRoot, "", 0); err != nil {
		return SecurityAuditReport{}, err
	}
	if err := ctx.Err(); err != nil {
		return SecurityAuditReport{}, err
	}

	// Project-level LSG-009: Security response headers in app middleware.
	hasXFrame := state.middlewareHasXFrame || (state.middlewareUsesSecConfig && state.configSecHasXFrame)
	hasNoSniff := state.middlewareHasNoSniff || (state.middlewareUsesSecConfig && state.configSecHasNoSniff)
	if !hasXFrame || !hasNoSniff {
		missingHeaders := make([]string, 0, 2)
		if !hasXFrame {
			missingHeaders = append(missingHeaders, "X-Frame-Options")
		}
		if !hasNoSniff {
			missingHeaders = append(missingHeaders, "X-Content-Type-Options")
		}
		state.findings = append(state.findings, SecurityFinding{
			RuleID:      "LSG-009",
			Severity:    "warning",
			Category:    "headers_ai_directives",
			RelPath:     "app/Http/Middleware",
			Line:        0,
			Title:       "Missing security response headers in application middleware",
			Detail:      fmt.Sprintf("No application middleware was detected setting %s response header(s).", strings.Join(missingHeaders, " and ")),
			Remediation: "Register global HTTP middleware (for example app/Http/Middleware/SecurityHeadersMiddleware.php) that sets X-Frame-Options: SAMEORIGIN and X-Content-Type-Options: nosniff.",
		})
	}

	// Project-level LSG-009: Static AI opt-out directives.
	aiDirectivesPresent := state.hasRobotsTxt && state.robotsHasAIPREF && state.hasWellKnownAITxt
	if !aiDirectivesPresent {
		missingParts := make([]string, 0, 2)
		relTarget := "public/robots.txt"
		if !state.hasRobotsTxt {
			missingParts = append(missingParts, "public/robots.txt (missing)")
		} else if !state.robotsHasAIPREF {
			missingParts = append(missingParts, fmt.Sprintf("public/robots.txt missing %s token", aipolicy.IETFAIPREFToken))
		} else {
			relTarget = "public/.well-known/ai.txt"
		}
		if !state.hasWellKnownAITxt {
			missingParts = append(missingParts, "public/.well-known/ai.txt (missing or empty)")
		}
		state.findings = append(state.findings, SecurityFinding{
			RuleID:      "LSG-009",
			Severity:    "warning",
			Category:    "headers_ai_directives",
			RelPath:     relTarget,
			Line:        0,
			Title:       "Missing static AI opt-out directives",
			Detail:      fmt.Sprintf("Static AI preference directives are incomplete: %s.", strings.Join(missingParts, "; ")),
			Remediation: "Include public/robots.txt with User-agent: __usage_ai-training Disallow rules and publish public/.well-known/ai.txt.",
		})
	}

	// Project-level LSG-011: Missing composer.lock when composer.json exists.
	if state.hasComposerJSON && !state.hasComposerLock {
		state.findings = append(state.findings, SecurityFinding{
			RuleID:      "LSG-011",
			Severity:    "warning",
			Category:    "dependencies",
			RelPath:     "composer.lock",
			Line:        0,
			Title:       "Missing composer.lock dependency lockfile",
			Detail:      "composer.json is present without composer.lock; dependency versions are not reproducibly pinned.",
			Remediation: "Run composer install/update in a verified environment and commit composer.lock for application deployments.",
		})
	}

	sortSecurityFindings(state.findings)

	errorCount := 0
	warningCount := 0
	for _, f := range state.findings {
		switch f.Severity {
		case "error":
			errorCount++
		case "warning":
			warningCount++
		}
	}

	score := 100 - (20 * errorCount) - (5 * warningCount)
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	rulesCopy := make([]string, len(laravelSecurityRulesEvaluated))
	copy(rulesCopy, laravelSecurityRulesEvaluated)

	return SecurityAuditReport{
		AuditedAt:           clk.Now().UTC(),
		TargetDir:           resolvedRoot,
		Passed:              errorCount == 0,
		Score:               score,
		FilesScanned:        state.filesScanned,
		ErrorCount:          errorCount,
		WarningCount:        warningCount,
		RulesEvaluated:      rulesCopy,
		Findings:            state.findings,
		AIDirectivesPresent: aiDirectivesPresent,
		HonestLimitsNotice:  HonestSecurityAuditLimitsNotice,
	}, nil
}

type laravelAuditWalkState struct {
	ctx              context.Context
	resolvedRoot     string
	filesScanned     int
	fileLimitReached bool
	findings         []SecurityFinding

	hasComposerJSON         bool
	hasComposerLock         bool
	hasRobotsTxt            bool
	robotsHasAIPREF         bool
	hasWellKnownAITxt       bool
	middlewareHasXFrame     bool
	middlewareHasNoSniff    bool
	middlewareUsesSecConfig bool
	configSecHasXFrame      bool
	configSecHasNoSniff     bool
}

func (s *laravelAuditWalkState) walkDir(absDir, relDir string, depth int) error {
	if s.fileLimitReached {
		return nil
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}

	entries, err := os.ReadDir(absDir)
	if err != nil {
		return nil
	}

	for _, entry := range entries {
		if s.fileLimitReached {
			return nil
		}
		if err := s.ctx.Err(); err != nil {
			return err
		}

		name := entry.Name()
		if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '\x00') {
			continue
		}

		relPath := name
		if relDir != "" {
			relPath = relDir + "/" + name
		}

		fullPath := filepath.Join(absDir, name)
		if !isPathWithinAuditRoot(s.resolvedRoot, fullPath) {
			s.findings = append(s.findings, SecurityFinding{
				RuleID:      "LSG-012",
				Severity:    "error",
				Category:    "integrity_antinulling",
				RelPath:     relPath,
				Line:        0,
				Title:       "Path containment escape detected",
				Detail:      "Entry resolved outside audited project root and was not followed.",
				Remediation: "Remove any path traversal or escaping filesystem entry from the project tree.",
			})
			continue
		}

		// Strictly use Lstat so symlinks are never dereferenced.
		info, lstatErr := os.Lstat(fullPath)
		if lstatErr != nil {
			continue
		}

		mode := info.Mode()
		if mode&os.ModeSymlink != 0 {
			s.recordSymlinkFinding(fullPath, relPath)
			continue
		}

		if info.IsDir() {
			if shouldSkipAuditDir(relPath, name) {
				continue
			}
			// Flag hidden dot-directories directly inside public/ except public/.well-known.
			if strings.HasPrefix(relPath, "public/") {
				if f, flagged := checkPublicHiddenDir(relPath); flagged {
					s.findings = append(s.findings, f)
				}
			}
			if depth+1 <= maxAuditDepth {
				if err := s.walkDir(fullPath, relPath, depth+1); err != nil {
					return err
				}
			}
			continue
		}

		if !mode.IsRegular() {
			s.findings = append(s.findings, SecurityFinding{
				RuleID:      "LSG-012",
				Severity:    "error",
				Category:    "integrity_antinulling",
				RelPath:     relPath,
				Line:        0,
				Title:       "Unsupported special file detected in project tree",
				Detail:      fmt.Sprintf("Non-regular special file (%s) is not permitted in Laravel source packages and was not opened.", mode.String()),
				Remediation: "Remove device, FIFO, socket, or other non-regular files from the project directory.",
			})
			continue
		}

		if s.filesScanned >= maxAuditFiles {
			s.fileLimitReached = true
			return nil
		}
		s.filesScanned++

		switch relPath {
		case "composer.json":
			s.hasComposerJSON = true
		case "composer.lock":
			s.hasComposerLock = true
		}

		data, oversized, readErr := readRegularFileBounded(fullPath, info, maxAuditFileBytes)
		if readErr != nil {
			// Even if unreadable, still evaluate path-only rules (.env, public/*, .map).
			s.findings = append(s.findings, AuditLaravelContent(relPath, nil)...)
			continue
		}
		if oversized {
			// Never load oversized files (>2 MiB) into memory; still evaluate path-only rules.
			s.findings = append(s.findings, AuditLaravelContent(relPath, nil)...)
			continue
		}

		s.observeProjectSignals(relPath, data)
		s.findings = append(s.findings, AuditLaravelContent(relPath, data)...)
	}

	return nil
}

func (s *laravelAuditWalkState) recordSymlinkFinding(fullPath, relPath string) {
	title := "Symlink entry detected in project tree"
	detail := "Symbolic link inside project tree was refused and not followed."

	if target, err := os.Readlink(fullPath); err == nil {
		resolvedTarget := target
		if !filepath.IsAbs(resolvedTarget) {
			resolvedTarget = filepath.Join(filepath.Dir(fullPath), target)
		}
		cleanTarget := filepath.Clean(resolvedTarget)
		if !isPathWithinAuditRoot(s.resolvedRoot, cleanTarget) {
			title = "Symlink escape detected in project tree"
			detail = "Symbolic link points outside the audited project root and was refused without following."
		}
	}

	s.findings = append(s.findings, SecurityFinding{
		RuleID:      "LSG-012",
		Severity:    "error",
		Category:    "integrity_antinulling",
		RelPath:     relPath,
		Line:        0,
		Title:       title,
		Detail:      detail,
		Remediation: "Remove symbolic links from project source trees before packaging, protection, or deployment.",
	})
}

func (s *laravelAuditWalkState) observeProjectSignals(relPath string, data []byte) {
	lowerRel := strings.ToLower(relPath)

	switch lowerRel {
	case "public/robots.txt":
		s.hasRobotsTxt = true
		if bytes.Contains(data, []byte(aipolicy.IETFAIPREFToken)) {
			s.robotsHasAIPREF = true
		}
		return
	case "public/.well-known/ai.txt":
		if len(bytes.TrimSpace(data)) > 0 {
			s.hasWellKnownAITxt = true
		}
		return
	}

	if !isPHPCodePath(lowerRel) {
		return
	}

	stripped := stripPHPComments(data)
	lowerCode := bytes.ToLower(stripped)

	if strings.HasPrefix(lowerRel, "app/http/middleware/") || lowerRel == "bootstrap/app.php" {
		if bytes.Contains(lowerCode, []byte("x-frame-options")) {
			s.middlewareHasXFrame = true
		}
		if bytes.Contains(lowerCode, []byte("x-content-type-options")) {
			s.middlewareHasNoSniff = true
		}
		if reMiddlewareSecurityConf.Match(stripped) {
			s.middlewareUsesSecConfig = true
		}
	}

	if lowerRel == "config/security.php" {
		if bytes.Contains(lowerCode, []byte("x-frame-options")) {
			s.configSecHasXFrame = true
		}
		if bytes.Contains(lowerCode, []byte("x-content-type-options")) {
			s.configSecHasNoSniff = true
		}
	}
}

// AuditLaravelContent runs deterministic per-file Laravel Security Guard rules (LSG-001..LSG-008,
// LSG-010..LSG-012) and WALLPHP Anti-Nulling indicators (AN-001..AN-006) on a single file path and payload.
// It is strictly read-only, bounded, and safe against arbitrary untrusted bytes and paths.
func AuditLaravelContent(relPath string, data []byte) []SecurityFinding {
	normPath := normalizeAuditRelPath(relPath)
	lowerPath := strings.ToLower(normPath)
	findings := make([]SecurityFinding, 0)

	if len(data) > maxAuditFileBytes {
		data = data[:maxAuditFileBytes]
	}

	// LSG-010: Stray PHP entrypoints or disallowed hidden dotfiles inside public/.
	if f, ok := checkPublicSurfacePath(normPath, lowerPath); ok {
		findings = append(findings, f)
	}

	// LSG-002: Committed real .env file present in project root.
	if lowerPath == ".env" {
		findings = append(findings, SecurityFinding{
			RuleID:      "LSG-002",
			Severity:    "error",
			Category:    "secrets_exposure",
			RelPath:     normPath,
			Line:        1,
			Title:       "Committed real .env file present in project root",
			Detail:      "A live .env file exists in the project root; real environment secrets must never be committed or distributed in source packages.",
			Remediation: "Remove .env from source control/packages, add .env to .gitignore, and ship placeholder-only .env.example instead.",
		})
	}

	// LSG-012: Anti-nulling and reverse-engineering surface checks via aipolicy.ScanForNullingIndicators.
	for _, af := range aipolicy.ScanForNullingIndicators(normPath, data) {
		sev := "info"
		switch af.Severity {
		case "error":
			sev = "error"
		case "warning":
			sev = "warning"
		}
		findings = append(findings, SecurityFinding{
			RuleID:      "LSG-012",
			Severity:    sev,
			Category:    "integrity_antinulling",
			RelPath:     normPath,
			Line:        af.Line,
			Title:       fmt.Sprintf("Anti-nulling / integrity indicator (%s)", af.RuleID),
			Detail:      fmt.Sprintf("[%s] %s", af.RuleID, af.Summary),
			Remediation: remediationForAntiNullRule(af.RuleID),
		})
	}

	if len(data) == 0 {
		sortSecurityFindings(findings)
		return findings
	}

	ext := strings.ToLower(path.Ext(lowerPath))
	if _, isBinary := auditBinaryAssetExts[ext]; isBinary {
		sortSecurityFindings(findings)
		return findings
	}

	// LSG-001 (.env / .env.production / .env.staging) & LSG-002 (.env.example / .env templates).
	if lowerPath == ".env" || lowerPath == ".env.production" || lowerPath == ".env.staging" {
		findings = append(findings, scanEnvDebugExposure(normPath, data)...)
	}
	if isEnvTemplatePath(lowerPath) {
		findings = append(findings, scanEnvTemplateSecrets(normPath, data)...)
	}

	// LSG-011: composer.json stability policy.
	if lowerPath == "composer.json" {
		findings = append(findings, scanComposerManifest(normPath, data)...)
	}

	// LSG-005: Unescaped Blade XSS sinks in .blade.php templates.
	if strings.HasSuffix(lowerPath, ".blade.php") {
		findings = append(findings, scanBladeXSS(normPath, data)...)
		findings = append(findings, scanPHPSecrets(normPath, data)...)
		findings = append(findings, scanDangerousPHPSinks(normPath, data, data)...)
		sortSecurityFindings(findings)
		return findings
	}

	// PHP source/config rules (LSG-001, LSG-002, LSG-003, LSG-004, LSG-006, LSG-007, LSG-008).
	if isPHPCodePath(lowerPath) {
		// Run secret token scan on raw bytes so secrets hidden in comments are still caught.
		findings = append(findings, scanPHPSecrets(normPath, data)...)

		stripped := stripPHPComments(data)
		codeOnly := stripPHPCommentsAndStrings(data)

		if lowerPath == "config/app.php" {
			findings = append(findings, scanConfigAppDebug(normPath, stripped)...)
		}

		findings = append(findings, scanMassAssignment(normPath, codeOnly)...)
		findings = append(findings, scanRawSQLSinks(normPath, codeOnly, stripped)...)
		findings = append(findings, scanDangerousPHPSinks(normPath, codeOnly, stripped)...)

		if strings.HasPrefix(lowerPath, "app/") || strings.HasPrefix(lowerPath, "routes/") {
			findings = append(findings, scanEnvOutsideConfig(normPath, codeOnly)...)
		}

		if lowerPath == "config/cors.php" {
			findings = append(findings, scanWildcardCORSCredentials(normPath, stripped)...)
		}

		findings = append(findings, scanCSRFWildcardExcept(normPath, lowerPath, stripped)...)
	}

	sortSecurityFindings(findings)
	return findings
}

func scanEnvDebugExposure(relPath string, data []byte) []SecurityFinding {
	findings := make([]SecurityFinding, 0)
	lines := bytes.Split(data, []byte{'\n'})
	for idx, rawLine := range lines {
		line := strings.TrimSpace(string(bytes.TrimRight(rawLine, "\r")))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(k), "APP_DEBUG") {
			continue
		}
		val := cleanEnvValue(v)
		switch strings.ToLower(val) {
		case "true", "1", "yes", "on":
			findings = append(findings, SecurityFinding{
				RuleID:      "LSG-001",
				Severity:    "error",
				Category:    "debug_exposure",
				RelPath:     relPath,
				Line:        idx + 1,
				Title:       "APP_DEBUG enabled in environment file",
				Detail:      "APP_DEBUG is enabled; stack traces and environment metadata can be exposed to remote callers.",
				Remediation: "Set APP_DEBUG=false for production and never commit real .env files.",
			})
		}
	}
	return findings
}

func scanConfigAppDebug(relPath string, stripped []byte) []SecurityFinding {
	findings := make([]SecurityFinding, 0)
	seenLine := map[int]bool{}
	for _, re := range []*regexp.Regexp{reConfigDebugTrue, reConfigDebugEnvDefaultT} {
		for _, loc := range re.FindAllIndex(stripped, maxFindingsPerRulePerFile) {
			line := byteLineNumber(stripped, loc[0])
			if seenLine[line] {
				continue
			}
			seenLine[line] = true
			findings = append(findings, SecurityFinding{
				RuleID:      "LSG-001",
				Severity:    "error",
				Category:    "debug_exposure",
				RelPath:     relPath,
				Line:        line,
				Title:       "Hardcoded debug mode enabled in config/app.php",
				Detail:      "config/app.php hardcodes 'debug' => true or defaults APP_DEBUG to true.",
				Remediation: "Use 'debug' => (bool) env('APP_DEBUG', false) in config/app.php.",
			})
		}
	}
	return findings
}

func scanEnvTemplateSecrets(relPath string, data []byte) []SecurityFinding {
	findings := make([]SecurityFinding, 0)
	lines := bytes.Split(data, []byte{'\n'})
	emitted := 0
	for idx, rawLine := range lines {
		if emitted >= maxFindingsPerRulePerFile {
			break
		}
		line := strings.TrimSpace(string(bytes.TrimRight(rawLine, "\r")))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// High-confidence token prefixes or PEM private key markers anywhere on line.
		if reKnownSecretTok.MatchString(line) {
			findings = append(findings, SecurityFinding{
				RuleID:      "LSG-002",
				Severity:    "error",
				Category:    "secrets_exposure",
				RelPath:     relPath,
				Line:        idx + 1,
				Title:       "Hardcoded secret token in environment template",
				Detail:      "A high-confidence credential token or private key marker was detected in the environment template (value redacted).",
				Remediation: "Replace live tokens in .env.example with empty values or explicit placeholders.",
			})
			emitted++
			continue
		}

		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(k))
		val := cleanEnvValue(v)
		if val == "" {
			continue
		}

		if key == "APP_KEY" {
			if strings.HasPrefix(strings.ToLower(val), "base64:") {
				b64Part := val[len("base64:"):]
				if len(b64Part) >= 16 && !isPlaceholderSecret(b64Part) {
					findings = append(findings, SecurityFinding{
						RuleID:      "LSG-002",
						Severity:    "error",
						Category:    "secrets_exposure",
						RelPath:     relPath,
						Line:        idx + 1,
						Title:       "Hardcoded APP_KEY in environment template",
						Detail:      "APP_KEY contains a concrete base64 key in the template file (value redacted).",
						Remediation: "Leave APP_KEY= empty in .env.example and generate per-deployment keys via php artisan key:generate.",
					})
					emitted++
					continue
				}
			} else if len(val) >= 16 && !isPlaceholderSecret(val) {
				findings = append(findings, SecurityFinding{
					RuleID:      "LSG-002",
					Severity:    "error",
					Category:    "secrets_exposure",
					RelPath:     relPath,
					Line:        idx + 1,
					Title:       "Hardcoded APP_KEY in environment template",
					Detail:      "APP_KEY contains a non-placeholder value in the template file (value redacted).",
					Remediation: "Leave APP_KEY= empty in .env.example and generate per-deployment keys at deployment time.",
				})
				emitted++
				continue
			}
		}

		if isSensitiveEnvKey(key) && len(val) >= 8 && !isPlaceholderSecret(val) {
			findings = append(findings, SecurityFinding{
				RuleID:      "LSG-002",
				Severity:    "error",
				Category:    "secrets_exposure",
				RelPath:     relPath,
				Line:        idx + 1,
				Title:       fmt.Sprintf("Hardcoded secret value for %s in environment template", key),
				Detail:      fmt.Sprintf("Environment template assigns a non-placeholder secret value to %s (value redacted).", key),
				Remediation: "Keep secret variables empty or null in .env.example and inject real credentials via deployment secrets.",
			})
			emitted++
		}
	}
	return findings
}

func scanPHPSecrets(relPath string, data []byte) []SecurityFinding {
	findings := make([]SecurityFinding, 0)
	seenLine := map[int]bool{}
	emitted := 0

	addFinding := func(line int, title, detail string) {
		if emitted >= maxFindingsPerRulePerFile || seenLine[line] {
			return
		}
		seenLine[line] = true
		emitted++
		findings = append(findings, SecurityFinding{
			RuleID:      "LSG-002",
			Severity:    "error",
			Category:    "secrets_exposure",
			RelPath:     relPath,
			Line:        line,
			Title:       title,
			Detail:      detail,
			Remediation: "Remove hardcoded keys and tokens from PHP files; load secrets from environment-backed config/ files only.",
		})
	}

	for _, m := range rePHPAppKeyBase64.FindAllSubmatchIndex(data, maxFindingsPerRulePerFile) {
		if len(m) >= 4 {
			b64Part := string(data[m[2]:m[3]])
			if !isPlaceholderSecret(b64Part) {
				addFinding(
					byteLineNumber(data, m[0]),
					"Hardcoded base64 APP_KEY in PHP file",
					"A concrete base64 APP_KEY literal was detected in PHP source/configuration (value redacted).",
				)
			}
		}
	}

	for _, loc := range reKnownSecretTok.FindAllIndex(data, maxFindingsPerRulePerFile) {
		addFinding(
			byteLineNumber(data, loc[0]),
			"Hardcoded secret token or private key in PHP file",
			"A high-confidence credential token or private key header was detected in PHP source/configuration (value redacted).",
		)
	}

	for _, m := range rePHPHardcodedSecretAssign.FindAllSubmatchIndex(data, maxFindingsPerRulePerFile) {
		if len(m) >= 4 {
			val := string(data[m[2]:m[3]])
			if !isPlaceholderSecret(val) && !looksLikeLaravelValidationRule(val) {
				addFinding(
					byteLineNumber(data, m[0]),
					"Hardcoded secret credential literal in PHP file",
					"A hardcoded secret/token string literal was detected in PHP configuration or source (value redacted).",
				)
			}
		}
	}

	return findings
}

func scanMassAssignment(relPath string, stripped []byte) []SecurityFinding {
	findings := make([]SecurityFinding, 0)
	seenLine := map[int]bool{}

	for _, loc := range reGuardedEmpty.FindAllIndex(stripped, maxFindingsPerRulePerFile) {
		line := byteLineNumber(stripped, loc[0])
		if seenLine[line] {
			continue
		}
		seenLine[line] = true
		findings = append(findings, SecurityFinding{
			RuleID:      "LSG-003",
			Severity:    "error",
			Category:    "mass_assignment",
			RelPath:     relPath,
			Line:        line,
			Title:       "Mass-assignment protection disabled ($guarded = [])",
			Detail:      "Setting $guarded = [] allows arbitrary request attributes to be mass-assigned onto the Eloquent model.",
			Remediation: "Define an explicit protected $fillable allowlist and validate inputs through a Laravel FormRequest.",
		})
	}

	for _, loc := range reModelUnguard.FindAllIndex(stripped, maxFindingsPerRulePerFile) {
		line := byteLineNumber(stripped, loc[0])
		if seenLine[line] {
			continue
		}
		seenLine[line] = true
		findings = append(findings, SecurityFinding{
			RuleID:      "LSG-003",
			Severity:    "error",
			Category:    "mass_assignment",
			RelPath:     relPath,
			Line:        line,
			Title:       "Global Eloquent mass-assignment protection disabled (unguard)",
			Detail:      "Calling Model::unguard() disables mass-assignment protection across Eloquent models.",
			Remediation: "Remove Model::unguard() calls and declare explicit $fillable allowlists on every Eloquent model.",
		})
	}

	return findings
}

func scanRawSQLSinks(relPath string, codeOnly, stripped []byte) []SecurityFinding {
	findings := make([]SecurityFinding, 0)
	seenLine := map[int]bool{}

	for _, loc := range reRawSQLCall.FindAllIndex(codeOnly, maxFindingsPerRulePerFile*2) {
		if len(findings) >= maxFindingsPerRulePerFile {
			break
		}
		// loc[1] points immediately after '(' in both codeOnly and stripped (identical byte offsets).
		firstArg := extractFirstPHPArg(stripped, loc[1], 2048)
		if !phpExprHasDynamicVar(firstArg) {
			continue
		}
		line := byteLineNumber(stripped, loc[0])
		if seenLine[line] {
			continue
		}
		seenLine[line] = true
		findings = append(findings, SecurityFinding{
			RuleID:      "LSG-004",
			Severity:    "error",
			Category:    "sql_injection",
			RelPath:     relPath,
			Line:        line,
			Title:       "Potential SQL injection in raw SQL expression",
			Detail:      "Raw SQL method (DB::raw/whereRaw/orderByRaw/selectRaw/havingRaw) interpolates or concatenates a PHP variable in its SQL string.",
			Remediation: "Use parameterized bindings (e.g. whereRaw('col = ?', [$val])) or standard Eloquent/Query Builder methods; allowlist dynamic column names.",
		})
	}

	return findings
}

func scanBladeXSS(relPath string, data []byte) []SecurityFinding {
	findings := make([]SecurityFinding, 0)
	// Replace Blade comments with space/newline-preserving placeholders so line numbers remain exact.
	cleaned := reBladeComment.ReplaceAllFunc(data, preserveNewlinesWithSpaces)
	seenLine := map[int]bool{}

	for _, m := range reBladeRawExpr.FindAllSubmatchIndex(cleaned, maxFindingsPerRulePerFile*2) {
		if len(findings) >= maxFindingsPerRulePerFile {
			break
		}
		if len(m) < 4 {
			continue
		}
		inner := cleaned[m[2]:m[3]]
		if !reBladeDangerToken.Match(inner) {
			continue
		}
		line := byteLineNumber(cleaned, m[0])
		if seenLine[line] {
			continue
		}
		seenLine[line] = true
		findings = append(findings, SecurityFinding{
			RuleID:      "LSG-005",
			Severity:    "error",
			Category:    "xss",
			RelPath:     relPath,
			Line:        line,
			Title:       "Unescaped Blade output sink ({!! ... !!})",
			Detail:      "Blade template renders a PHP variable or request() value using unescaped {!! ... !!} syntax, creating an XSS sink.",
			Remediation: "Use auto-escaped {{ ... }} Blade output; if HTML is strictly required, sanitize with a strict allowlist purifier before rendering.",
		})
	}

	return findings
}

func scanDangerousPHPSinks(relPath string, codeOnly, stripped []byte) []SecurityFinding {
	findings := make([]SecurityFinding, 0)
	seenLine := map[int]bool{}

	for _, m := range reDangerousPHPCall.FindAllSubmatchIndex(codeOnly, maxFindingsPerRulePerFile*2) {
		if len(findings) >= maxFindingsPerRulePerFile {
			break
		}
		if len(m) < 6 {
			continue
		}
		// Skip method calls (->, ?->, ::) and function declarations ("function exec(").
		if m[2] != -1 && m[3] != -1 {
			continue
		}

		fnName := strings.ToLower(string(codeOnly[m[4]:m[5]]))
		if fnName == "unserialize" || fnName == "exec" || fnName == "system" {
			firstArg := extractFirstPHPArg(stripped, m[1], 1024)
			trimmed := bytes.TrimSpace(firstArg)
			if len(trimmed) == 0 || (trimmed[0] != '$' && !phpExprHasDynamicVar(trimmed)) {
				continue
			}
		}

		line := byteLineNumber(stripped, m[0])
		if seenLine[line] {
			continue
		}
		seenLine[line] = true

		title := fmt.Sprintf("Dangerous PHP execution sink (%s)", fnName)
		detail := fmt.Sprintf("Invocation of %s() poses a remote code execution or command injection risk.", fnName)
		remediation := "Avoid OS command execution sinks in PHP web code; use native PHP libraries or strictly allowlisted non-shell process APIs."
		if fnName == "unserialize" {
			title = "Unsafe PHP deserialization sink (unserialize)"
			detail = "Calling unserialize() on dynamic input can lead to PHP object injection and remote code execution."
			remediation = "Replace unserialize() with json_decode() using explicit schema validation."
		}

		findings = append(findings, SecurityFinding{
			RuleID:      "LSG-006",
			Severity:    "error",
			Category:    "rce_deserialization",
			RelPath:     relPath,
			Line:        line,
			Title:       title,
			Detail:      detail,
			Remediation: remediation,
		})
	}

	return findings
}

func scanEnvOutsideConfig(relPath string, stripped []byte) []SecurityFinding {
	findings := make([]SecurityFinding, 0)
	seenLine := map[int]bool{}

	for _, m := range reEnvCall.FindAllSubmatchIndex(stripped, maxFindingsPerRulePerFile*2) {
		if len(findings) >= maxFindingsPerRulePerFile {
			break
		}
		if len(m) < 4 {
			continue
		}
		// Skip method calls (->env, ::env) and function definitions (function env).
		if m[2] != -1 && m[3] != -1 {
			continue
		}
		line := byteLineNumber(stripped, m[0])
		if seenLine[line] {
			continue
		}
		seenLine[line] = true
		findings = append(findings, SecurityFinding{
			RuleID:      "LSG-007",
			Severity:    "warning",
			Category:    "config_cache_safety",
			RelPath:     relPath,
			Line:        line,
			Title:       "Direct env() call outside config/",
			Detail:      "Calling env() inside app/ or routes/ returns null after running php artisan config:cache.",
			Remediation: "Read environment variables exclusively inside config/*.php and access them via config('...') in application and route code.",
		})
	}

	return findings
}

func scanWildcardCORSCredentials(relPath string, stripped []byte) []SecurityFinding {
	if !reCORSWildcardOrigin.Match(stripped) {
		return nil
	}
	loc := reCORSSupportsCredsTrue.FindIndex(stripped)
	if loc == nil {
		return nil
	}
	return []SecurityFinding{
		{
			RuleID:      "LSG-008",
			Severity:    "warning",
			Category:    "cors_csrf",
			RelPath:     relPath,
			Line:        byteLineNumber(stripped, loc[0]),
			Title:       "Wildcard CORS allowed_origins combined with supports_credentials",
			Detail:      "config/cors.php combines 'allowed_origins' => ['*'] with 'supports_credentials' => true.",
			Remediation: "Explicitly allowlist trusted origin URLs when supports_credentials is true, or set supports_credentials => false.",
		},
	}
}

func scanCSRFWildcardExcept(relPath, lowerPath string, stripped []byte) []SecurityFinding {
	findings := make([]SecurityFinding, 0)
	seenLine := map[int]bool{}

	isCSRFContext := strings.Contains(lowerPath, "verifycsrftoken") ||
		strings.HasPrefix(lowerPath, "app/http/middleware/") ||
		bytes.Contains(bytes.ToLower(stripped), []byte("verifycsrftoken"))

	if isCSRFContext {
		for _, loc := range reCSRFExceptWildcard.FindAllIndex(stripped, maxFindingsPerRulePerFile) {
			line := byteLineNumber(stripped, loc[0])
			if seenLine[line] {
				continue
			}
			seenLine[line] = true
			findings = append(findings, SecurityFinding{
				RuleID:      "LSG-008",
				Severity:    "warning",
				Category:    "cors_csrf",
				RelPath:     relPath,
				Line:        line,
				Title:       "Wildcard CSRF exemption ($except = ['*'])",
				Detail:      "VerifyCsrfToken disables CSRF protection across all routes via wildcard '*' in $except.",
				Remediation: "Remove '*' from $except and restrict CSRF exemptions strictly to authenticated webhook routes that verify cryptographic signatures.",
			})
		}
	}

	for _, loc := range reValidateCSRFWildcard.FindAllIndex(stripped, maxFindingsPerRulePerFile) {
		line := byteLineNumber(stripped, loc[0])
		if seenLine[line] {
			continue
		}
		seenLine[line] = true
		findings = append(findings, SecurityFinding{
			RuleID:      "LSG-008",
			Severity:    "warning",
			Category:    "cors_csrf",
			RelPath:     relPath,
			Line:        line,
			Title:       "Wildcard CSRF exemption in validateCsrfTokens()",
			Detail:      "Application middleware disables CSRF protection across all routes via wildcard '*'.",
			Remediation: "Restrict validateCsrfTokens(except: [...]) to explicitly signed webhook endpoints only.",
		})
	}

	return findings
}

func scanComposerManifest(relPath string, data []byte) []SecurityFinding {
	var doc struct {
		MinimumStability string `json:"minimum-stability"`
		PreferStable     *bool  `json:"prefer-stable"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return []SecurityFinding{
			{
				RuleID:      "LSG-011",
				Severity:    "warning",
				Category:    "dependencies",
				RelPath:     relPath,
				Line:        1,
				Title:       "Malformed composer.json manifest",
				Detail:      "composer.json could not be parsed as valid JSON.",
				Remediation: "Fix JSON syntax errors and validate with composer validate --strict.",
			},
		}
	}

	if strings.EqualFold(strings.TrimSpace(doc.MinimumStability), "dev") && (doc.PreferStable == nil || !*doc.PreferStable) {
		line := 1
		if idx := bytes.Index(bytes.ToLower(data), []byte("minimum-stability")); idx >= 0 {
			line = byteLineNumber(data, idx)
		}
		return []SecurityFinding{
			{
				RuleID:      "LSG-011",
				Severity:    "warning",
				Category:    "dependencies",
				RelPath:     relPath,
				Line:        line,
				Title:       "Unstable Composer minimum-stability without prefer-stable",
				Detail:      `composer.json sets "minimum-stability": "dev" without setting "prefer-stable": true.`,
				Remediation: `Set "minimum-stability": "stable" or enable "prefer-stable": true in composer.json.`,
			},
		}
	}

	return nil
}

func checkPublicSurfacePath(normPath, lowerPath string) (SecurityFinding, bool) {
	if !strings.HasPrefix(lowerPath, "public/") {
		return SecurityFinding{}, false
	}

	restLower := strings.TrimPrefix(lowerPath, "public/")
	if restLower == "" {
		return SecurityFinding{}, false
	}

	ext := strings.ToLower(path.Ext(restLower))
	if (ext == ".php" || ext == ".phtml" || ext == ".phar") && lowerPath != "public/index.php" {
		return SecurityFinding{
			RuleID:      "LSG-010",
			Severity:    "error",
			Category:    "public_surface",
			RelPath:     normPath,
			Line:        1,
			Title:       "Stray PHP entrypoint inside public/ webroot",
			Detail:      fmt.Sprintf("Executable PHP file %q resides under public/ outside the sole Laravel front controller public/index.php.", normPath),
			Remediation: "Remove stray PHP files from public/ and route all requests exclusively through public/index.php.",
		}, true
	}

	if lowerPath == "public/.htaccess" {
		return SecurityFinding{}, false
	}

	segments := strings.Split(restLower, "/")
	for i, seg := range segments {
		if strings.HasPrefix(seg, ".") {
			if i == 0 && seg == ".well-known" {
				continue
			}
			return SecurityFinding{
				RuleID:      "LSG-010",
				Severity:    "error",
				Category:    "public_surface",
				RelPath:     normPath,
				Line:        1,
				Title:       "Hidden dotfile exposed inside public/ webroot",
				Detail:      fmt.Sprintf("Hidden dotfile %q inside public/ is not .htaccess or a public /.well-known/ resource.", normPath),
				Remediation: "Remove hidden dotfiles from public/ and configure the web server to deny dotfiles except /.well-known/.",
			}, true
		}
	}

	return SecurityFinding{}, false
}

func checkPublicHiddenDir(relPath string) (SecurityFinding, bool) {
	lowerPath := strings.ToLower(relPath)
	if !strings.HasPrefix(lowerPath, "public/") {
		return SecurityFinding{}, false
	}
	restLower := strings.TrimPrefix(lowerPath, "public/")
	segments := strings.Split(restLower, "/")
	for i, seg := range segments {
		if strings.HasPrefix(seg, ".") {
			if i == 0 && seg == ".well-known" {
				continue
			}
			return SecurityFinding{
				RuleID:      "LSG-010",
				Severity:    "error",
				Category:    "public_surface",
				RelPath:     relPath,
				Line:        0,
				Title:       "Hidden directory exposed inside public/ webroot",
				Detail:      fmt.Sprintf("Hidden directory %q inside public/ is outside allowed /.well-known/ metadata.", relPath),
				Remediation: "Remove hidden directories (such as .git or dot-folders) from public/.",
			}, true
		}
	}
	return SecurityFinding{}, false
}

func shouldSkipAuditDir(relPath, baseName string) bool {
	lowerRel := strings.ToLower(relPath)
	lowerBase := strings.ToLower(baseName)
	switch lowerRel {
	case "vendor", ".git", "node_modules", "storage/logs", "storage/framework/cache":
		return true
	}
	if !strings.HasPrefix(lowerRel, "public/") && lowerBase == "node_modules" {
		return true
	}
	return false
}

func resolveAuditRootDir(rootDir string) (string, error) {
	trimmed := strings.TrimSpace(rootDir)
	if trimmed == "" {
		return "", fmt.Errorf("%w: target directory is required", ErrInvalidAuditTarget)
	}
	if err := validateSafePathInput(trimmed); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidAuditTarget, err)
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: resolve path: %v", ErrInvalidAuditTarget, err)
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("%w: inspect target directory: %v", ErrInvalidAuditTarget, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: refusing symlinked root directory %q", ErrInvalidAuditTarget, abs)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: target path %q is not a directory", ErrInvalidAuditTarget, abs)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("%w: evaluate root directory: %v", ErrInvalidAuditTarget, err)
	}
	statInfo, err := os.Stat(resolved)
	if err != nil || !statInfo.IsDir() {
		return "", fmt.Errorf("%w: resolved root %q is not an accessible directory", ErrInvalidAuditTarget, resolved)
	}
	return resolved, nil
}

func isPathWithinAuditRoot(resolvedRoot, candidate string) bool {
	rel, err := filepath.Rel(resolvedRoot, candidate)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." {
		return false
	}
	if strings.HasPrefix(rel, ".."+string(filepath.Separator)) || strings.HasPrefix(rel, "../") || strings.HasPrefix(rel, "..\\") {
		return false
	}
	return true
}

func readRegularFileBounded(fullPath string, lstatInfo os.FileInfo, maxBytes int64) ([]byte, bool, error) {
	if lstatInfo.Size() > maxBytes {
		return nil, true, nil
	}

	f, err := os.Open(fullPath)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	fstat, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !fstat.Mode().IsRegular() || !os.SameFile(lstatInfo, fstat) {
		return nil, false, errors.New("file changed or replaced during read")
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxBytes {
		return nil, true, nil
	}
	return data, false, nil
}

func normalizeAuditRelPath(raw string) string {
	s := strings.ReplaceAll(raw, "\\", "/")
	s = strings.TrimSpace(s)
	for strings.HasPrefix(s, "./") {
		s = strings.TrimPrefix(s, "./")
	}
	s = strings.TrimLeft(s, "/")
	return s
}

func isPHPCodePath(lowerPath string) bool {
	return strings.HasSuffix(lowerPath, ".php") || strings.HasSuffix(lowerPath, ".phtml")
}

func isEnvTemplatePath(lowerPath string) bool {
	base := path.Base(lowerPath)
	return base == ".env.example" || base == ".env.dist" || base == ".env.sample" || base == ".env.template"
}

func cleanEnvValue(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	if len(v) >= 2 && ((v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'')) {
		return strings.TrimSpace(v[1 : len(v)-1])
	}
	if idx := strings.Index(v, " #"); idx >= 0 {
		v = strings.TrimSpace(v[:idx])
	}
	return v
}

func isSensitiveEnvKey(upperKey string) bool {
	if upperKey == "APP_KEY" {
		return true
	}
	suffixes := []string{
		"_SECRET",
		"_PASSWORD",
		"_API_KEY",
		"_ACCESS_KEY",
		"_PRIVATE_KEY",
		"_TOKEN",
		"_WEBHOOK_SECRET",
	}
	for _, s := range suffixes {
		if strings.HasSuffix(upperKey, s) {
			return true
		}
	}
	return false
}

func isPlaceholderSecret(val string) bool {
	low := strings.ToLower(strings.TrimSpace(val))
	if low == "" || low == "null" || low == "none" || low == "false" || low == "true" {
		return true
	}
	if strings.HasPrefix(low, "${") || strings.HasPrefix(low, "<") || strings.HasSuffix(low, ">") {
		return true
	}
	markers := []string{
		"change_me",
		"changeme",
		"replace_me",
		"replace_with",
		"placeholder",
		"your_",
		"your-",
		"example",
		"dummy",
		"sample",
		"fake_",
		"fake-",
		"test_",
		"test-",
		"xxxx",
		"****",
	}
	for _, m := range markers {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func looksLikeLaravelValidationRule(val string) bool {
	low := strings.ToLower(val)
	return strings.Contains(low, "required|") ||
		strings.Contains(low, "nullable|") ||
		strings.Contains(low, "string|") ||
		strings.Contains(low, "|min:") ||
		strings.Contains(low, "|max:")
}

func remediationForAntiNullRule(anRule string) string {
	switch anRule {
	case "AN-001":
		return "Remove embedded NUL (0x00) bytes from source files and inspect for tampering or corrupted payload injection."
	case "AN-002":
		return "Remove obfuscated dynamic execution chains (eval/assert with base64_decode/gzinflate/str_rot13) and audit the file provenance."
	case "AN-003":
		return "Remove license-bypass or nulled distribution markers and restore from a verified signed upstream source."
	case "AN-004":
		return "Remove PHP runtime tampering hooks (runkit/uopz/override_function) and rebuild from trusted source."
	case "AN-005":
		return "Include the WALLPHP static AI protection pack (robots.txt, .well-known/ai.txt, ai.json, tdmrep.json, .aiignore)."
	case "AN-006":
		return "Strip source maps (.map) and debug/introspection calls (phpinfo, xdebug, vld, opcache_get_status) from release artifacts."
	default:
		return "Review and remediate the flagged anti-nulling or integrity indicator before shipping."
	}
}

// stripPHPComments replaces PHP single-line (// and non-attribute #) and block (/* ... */)
// comments outside string literals with ASCII spaces while preserving newlines and byte length,
// keeping exact byte offsets and line numbers intact.
func stripPHPComments(src []byte) []byte {
	return stripPHP(src, false)
}

// stripPHPCommentsAndStrings replaces PHP comments and quoted string literal bodies with ASCII
// spaces while preserving newlines and exact byte length/offsets so identifier rules never false-positive
// on human-readable prose inside string literals.
func stripPHPCommentsAndStrings(src []byte) []byte {
	return stripPHP(src, true)
}

func stripPHP(src []byte, blankStrings bool) []byte {
	out := make([]byte, len(src))
	copy(out, src)

	n := len(out)
	inSingle := false
	inDouble := false

	for i := 0; i < n; i++ {
		c := out[i]

		if inSingle {
			if c == '\\' && i+1 < n {
				if blankStrings {
					out[i] = ' '
					if out[i+1] != '\n' {
						out[i+1] = ' '
					}
				}
				i++
				continue
			}
			if c == '\'' {
				inSingle = false
				continue
			}
			if blankStrings && c != '\n' {
				out[i] = ' '
			}
			continue
		}

		if inDouble {
			if c == '\\' && i+1 < n {
				if blankStrings {
					out[i] = ' '
					if out[i+1] != '\n' {
						out[i+1] = ' '
					}
				}
				i++
				continue
			}
			if c == '"' {
				inDouble = false
				continue
			}
			if blankStrings && c != '\n' {
				out[i] = ' '
			}
			continue
		}

		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '/':
			if i+1 < n && out[i+1] == '/' {
				for i < n && out[i] != '\n' {
					out[i] = ' '
					i++
				}
			} else if i+1 < n && out[i+1] == '*' {
				out[i] = ' '
				out[i+1] = ' '
				i += 2
				for i < n {
					if out[i] == '*' && i+1 < n && out[i+1] == '/' {
						out[i] = ' '
						out[i+1] = ' '
						i++
						break
					}
					if out[i] != '\n' {
						out[i] = ' '
					}
					i++
				}
			}
		case '#':
			// Preserve PHP 8 attributes (#[...]).
			if i+1 < n && out[i+1] == '[' {
				continue
			}
			for i < n && out[i] != '\n' {
				out[i] = ' '
				i++
			}
		}
	}

	return out
}

// extractFirstPHPArg returns the raw slice of the first argument starting at startIdx
// (just after '(') up to the first top-level ',' or matching ')', bounded by maxLen bytes.
func extractFirstPHPArg(src []byte, startIdx int, maxLen int) []byte {
	if startIdx < 0 || startIdx >= len(src) {
		return nil
	}
	endLimit := len(src)
	if maxLen > 0 && startIdx+maxLen < endLimit {
		endLimit = startIdx + maxLen
	}

	depthParen := 0
	depthBracket := 0
	inSingle := false
	inDouble := false

	for i := startIdx; i < endLimit; i++ {
		c := src[i]
		if inSingle {
			if c == '\\' && i+1 < endLimit {
				i++
				continue
			}
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < endLimit {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}

		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '(':
			depthParen++
		case ')':
			if depthParen == 0 && depthBracket == 0 {
				return src[startIdx:i]
			}
			if depthParen > 0 {
				depthParen--
			}
		case '[':
			depthBracket++
		case ']':
			if depthBracket > 0 {
				depthBracket--
			}
		case ',':
			if depthParen == 0 && depthBracket == 0 {
				return src[startIdx:i]
			}
		}
	}

	return src[startIdx:endLimit]
}

// phpExprHasDynamicVar reports whether a PHP argument expression contains an unquoted
// PHP variable ($var) or a double-quoted interpolated PHP variable ("...$var..." / "...{$var}...").
// Single-quoted literals like 'price = $100' return false because PHP does not interpolate them.
func phpExprHasDynamicVar(expr []byte) bool {
	n := len(expr)
	inSingle := false
	inDouble := false

	for i := 0; i < n; i++ {
		c := expr[i]
		if inSingle {
			if c == '\\' && i+1 < n {
				i++
				continue
			}
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' && i+1 < n {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
				continue
			}
			if c == '$' && i+1 < n && isPHPVarStartOrBrace(expr[i+1]) {
				return true
			}
			if c == '{' && i+2 < n && expr[i+1] == '$' && isPHPVarStart(expr[i+2]) {
				return true
			}
			continue
		}

		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '$':
			if i+1 < n && isPHPVarStart(expr[i+1]) {
				return true
			}
		}
	}

	return false
}

func isPHPVarStart(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func isPHPVarStartOrBrace(b byte) bool {
	return isPHPVarStart(b) || b == '{'
}

func preserveNewlinesWithSpaces(in []byte) []byte {
	out := make([]byte, len(in))
	for i, b := range in {
		if b == '\n' {
			out[i] = '\n'
		} else {
			out[i] = ' '
		}
	}
	return out
}

func byteLineNumber(content []byte, offset int) int {
	if offset <= 0 {
		return 1
	}
	if offset > len(content) {
		offset = len(content)
	}
	return 1 + bytes.Count(content[:offset], []byte{'\n'})
}

func severityRank(sev string) int {
	switch sev {
	case "error":
		return 0
	case "warning":
		return 1
	case "info":
		return 2
	default:
		return 3
	}
}

func sortSecurityFindings(findings []SecurityFinding) {
	sort.Slice(findings, func(i, j int) bool {
		ri, rj := severityRank(findings[i].Severity), severityRank(findings[j].Severity)
		if ri != rj {
			return ri < rj
		}
		if findings[i].RelPath != findings[j].RelPath {
			return findings[i].RelPath < findings[j].RelPath
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		if findings[i].Title != findings[j].Title {
			return findings[i].Title < findings[j].Title
		}
		return findings[i].Detail < findings[j].Detail
	})
}
