package aipolicy

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
)

func TestGenerateDirectivesDeterministicAndStandardsCompliant(t *testing.T) {
	profile := DirectiveProfile{
		SiteName:         "Acme Billing Portal",
		ContactEmail:     "security@acme.test",
		PolicyURL:        "https://acme.test/ai-policy",
		EffectiveDate:    "2026-12-05",
		ProtectedPaths:   []string{"/private/", "/exports/"},
		ExtraIgnoreGlobs: []string{"app/Proprietary/", "*.secret"},
	}

	b1, err := GenerateDirectives(profile)
	if err != nil {
		t.Fatalf("GenerateDirectives failed: %v", err)
	}
	b2, err := GenerateDirectives(profile)
	if err != nil {
		t.Fatalf("second GenerateDirectives failed: %v", err)
	}
	if b1.RobotsTxt != b2.RobotsTxt || b1.WellKnownAITxt != b2.WellKnownAITxt || b1.WellKnownAIJSON != b2.WellKnownAIJSON || b1.WellKnownTDMRep != b2.WellKnownTDMRep {
		t.Fatal("GenerateDirectives must produce deterministic output")
	}

	// Verify robots.txt unified IETF AIPREF token + all 15 named crawlers.
	if !strings.Contains(b1.RobotsTxt, "User-agent: __usage_ai-training\nDisallow: /") {
		t.Fatalf("robots.txt missing unified IETF __usage_ai-training directive:\n%s", b1.RobotsTxt)
	}
	crawlers := NamedAICrawlers()
	if len(crawlers) != 15 {
		t.Fatalf("expected 15 named AI crawlers, got %d", len(crawlers))
	}
	for _, crawler := range crawlers {
		want := "User-agent: " + crawler + "\nDisallow: /"
		if !strings.Contains(b1.RobotsTxt, want) {
			t.Errorf("robots.txt missing crawler rule for %q", crawler)
		}
	}

	// Verify well-known/ai.txt fields.
	for _, required := range []string{
		"Spec-Version: 1.0",
		"Agent: *",
		"Training: deny",
		"Scraping: deny",
		"Indexing: deny",
		"Caching: deny",
		"Contact: mailto:security@acme.test",
		"Policy-URL: https://acme.test/ai-policy",
	} {
		if !strings.Contains(b1.WellKnownAITxt, required) {
			t.Errorf("well-known/ai.txt missing %q", required)
		}
	}

	// Verify well-known/ai.json valid JSON and structured fields.
	var aiDoc map[string]any
	if err := json.Unmarshal([]byte(b1.WellKnownAIJSON), &aiDoc); err != nil {
		t.Fatalf("well-known/ai.json is not valid JSON: %v", err)
	}
	if aiDoc["spec_version"] != "1.0" || aiDoc["standard"] != "draft-car-ai-txt-wellknown-00" {
		t.Errorf("unexpected ai.json metadata: %+v", aiDoc)
	}

	// Verify well-known/tdmrep.json valid W3C TDMRep JSON array with tdm-reservation: 1.
	var tdmEntries []map[string]any
	if err := json.Unmarshal([]byte(b1.WellKnownTDMRep), &tdmEntries); err != nil {
		t.Fatalf("well-known/tdmrep.json is not valid JSON array: %v", err)
	}
	if len(tdmEntries) == 0 {
		t.Fatal("tdmrep.json must contain reservation entries")
	}
	for _, entry := range tdmEntries {
		val, ok := entry["tdm-reservation"].(float64)
		if !ok || int(val) != 1 {
			t.Errorf("expected tdm-reservation=1 in entry %+v", entry)
		}
	}

	// Verify HTTP headers.
	if b1.HTTPHeaders[HeaderContentUsage] != "train-ai=n, ai-use=n" {
		t.Errorf("unexpected Content-Usage header: %q", b1.HTTPHeaders[HeaderContentUsage])
	}
	if b1.HTTPHeaders[HeaderXRobotsTag] != "noai, noimageai, noindex" {
		t.Errorf("unexpected X-Robots-Tag header: %q", b1.HTTPHeaders[HeaderXRobotsTag])
	}
	if b1.HTTPHeaders[HeaderTDMReservation] != "1" {
		t.Errorf("unexpected tdm-reservation header: %q", b1.HTTPHeaders[HeaderTDMReservation])
	}

	// Verify all 6 IDE ignore files exist and contain custom globs.
	for _, name := range []string{".aiignore", ".cursorignore", ".claudeignore", ".copilotignore", ".geminiignore", ".codeiumignore"} {
		body, ok := b1.IDEIgnoreFiles[name]
		if !ok || body == "" {
			t.Errorf("missing IDE ignore file %q", name)
			continue
		}
		if !strings.Contains(body, "app/Proprietary/") {
			t.Errorf("IDE ignore file %q missing extra glob", name)
		}
	}
}

func TestGenerateDirectivesNegativeProfiles(t *testing.T) {
	cases := []struct {
		name    string
		profile DirectiveProfile
	}{
		{
			name:    "header injection newline in contact",
			profile: DirectiveProfile{ContactEmail: "a@b.test\nTraining: allow"},
		},
		{
			name:    "invalid email",
			profile: DirectiveProfile{ContactEmail: "not-an-email"},
		},
		{
			name:    "javascript scheme in policy url",
			profile: DirectiveProfile{PolicyURL: "javascript:alert(1)"},
		},
		{
			name:    "traversal in protected path",
			profile: DirectiveProfile{ProtectedPaths: []string{"/../etc/passwd"}},
		},
		{
			name:    "NUL byte in ignore glob",
			profile: DirectiveProfile{ExtraIgnoreGlobs: []string{"foo\x00bar"}},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := GenerateDirectives(tc.profile); !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("expected ErrInvalidProfile, got %v", err)
			}
		})
	}
}

func TestAIPolicyHeadersMiddleware(t *testing.T) {
	h := AIPolicyHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	h.ServeHTTP(rec, req)

	if rec.Header().Get(HeaderContentUsage) != ValueContentUsage {
		t.Errorf("missing Content-Usage header")
	}
	if rec.Header().Get(HeaderXRobotsTag) != ValueXRobotsTag {
		t.Errorf("missing X-Robots-Tag header")
	}
	if rec.Header().Get(HeaderTDMReservation) != ValueTDMReservation {
		t.Errorf("missing tdm-reservation header")
	}
}

func TestWriteDirectivesAndAuditProjectAIProtection(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "directives-out")
	bundle, err := GenerateDirectives(DefaultDirectiveProfile())
	if err != nil {
		t.Fatalf("GenerateDirectives: %v", err)
	}

	if err := WriteDirectives(outDir, bundle); err != nil {
		t.Fatalf("WriteDirectives: %v", err)
	}

	for rel := range bundle.Files {
		data, readErr := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(rel)))
		if readErr != nil {
			t.Fatalf("expected written file %q: %v", rel, readErr)
		}
		if len(data) == 0 {
			t.Errorf("written file %q is empty", rel)
		}
	}

	findings, err := AuditProjectAIProtection(outDir)
	if err != nil {
		t.Fatalf("AuditProjectAIProtection: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 AN-005 findings after WriteDirectives, got %+v", findings)
	}

	// Empty project dir should trigger AN-005 findings.
	emptyDir := t.TempDir()
	missingFindings, err := AuditProjectAIProtection(emptyDir)
	if err != nil {
		t.Fatalf("AuditProjectAIProtection on empty dir: %v", err)
	}
	if len(missingFindings) != 5 {
		t.Fatalf("expected 5 AN-005 findings in empty project, got %d", len(missingFindings))
	}
	for _, f := range missingFindings {
		if f.RuleID != "AN-005" {
			t.Errorf("expected AN-005, got %q", f.RuleID)
		}
	}
}

func TestWriteDirectivesRejectsUnsafePaths(t *testing.T) {
	validBundle, err := GenerateDirectives(DefaultDirectiveProfile())
	if err != nil {
		t.Fatalf("GenerateDirectives: %v", err)
	}

	// Unsafe outputDir inputs.
	for _, badDir := range []string{"", "   ", "../escape", "foo/../../bar", "/tmp/bad\x00dir", "/"} {
		if err := WriteDirectives(badDir, validBundle); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("WriteDirectives(%q) expected ErrUnsafePath, got %v", badDir, err)
		}
	}

	// Symlink outputDir rejected.
	parent := t.TempDir()
	realDir := filepath.Join(parent, "real")
	if err := os.Mkdir(realDir, 0o755); err != nil {
		t.Fatal(err)
	}
	symDir := filepath.Join(parent, "sym")
	if err := os.Symlink(realDir, symDir); err != nil {
		t.Fatal(err)
	}
	if err := WriteDirectives(symDir, validBundle); !errors.Is(err, ErrUnsafePath) {
		t.Errorf("WriteDirectives on symlink dir expected ErrUnsafePath, got %v", err)
	}

	// Unsafe entry paths inside bundle.Files rejected.
	outDir := t.TempDir()
	for _, badEntry := range []string{"../escape.txt", "/etc/passwd", `a\b.txt`, "C:/evil.txt", "ok/\x00bad", ".well-known/../robots.txt"} {
		badBundle := DirectiveBundle{
			Files: map[string]string{badEntry: "x"},
		}
		if err := WriteDirectives(outDir, badBundle); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("WriteDirectives with entry %q expected ErrUnsafePath, got %v", badEntry, err)
		}
	}

	// Symlink target file inside outputDir rejected.
	outsideFile := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	targetDir := t.TempDir()
	if err := os.Symlink(outsideFile, filepath.Join(targetDir, "robots.txt")); err != nil {
		t.Fatal(err)
	}
	if err := WriteDirectives(targetDir, validBundle); !errors.Is(err, ErrUnsafePath) {
		t.Errorf("WriteDirectives overwriting symlink expected ErrUnsafePath, got %v", err)
	}
}

func TestEgressGuardPoliciesAndHonestLimits(t *testing.T) {
	guard := NewDefaultEgressGuard()

	// Default local-first blocks even HTTPS non-AI endpoints.
	if dec, err := guard.Check(EgressRequest{
		Endpoint:        "https://api.wallphp.test/v1/license/verify",
		Purpose:         "license_sync",
		ExplicitConsent: true,
	}); err == nil || dec.Allowed {
		t.Fatalf("expected default local-first guard to block outbound request")
	}

	// Enable explicit non-AI allowlist with LocalFirstOnly=false.
	guard.LocalFirstOnly = false
	guard.AllowlistedHosts = []string{"api.wallphp.test"}
	guard.ExtraIgnoreGlobs = []string{"app/SecretModule/"}

	// Allowed non-AI metadata request with explicit consent.
	dec, err := guard.Check(EgressRequest{
		Endpoint:        "https://api.wallphp.test/v1/license/verify",
		Purpose:         "license_sync",
		ExplicitConsent: true,
	})
	if err != nil || !dec.Allowed {
		t.Fatalf("expected allowlisted non-AI metadata request to pass, got dec=%+v err=%v", dec, err)
	}

	// Negative checks: AI endpoints, AI purpose, source code, ignored paths, HTTP, missing consent, unallowlisted host.
	blockedCases := []struct {
		name string
		req  EgressRequest
	}{
		{
			name: "openai endpoint",
			req:  EgressRequest{Endpoint: "https://api.openai.com/v1/responses", Purpose: "sync", ExplicitConsent: true},
		},
		{
			name: "anthropic endpoint",
			req:  EgressRequest{Endpoint: "https://api.anthropic.com/v1/messages", Purpose: "sync", ExplicitConsent: true},
		},
		{
			name: "ai purpose to allowlisted host",
			req:  EgressRequest{Endpoint: "https://api.wallphp.test/v1/ai", Purpose: "ai_completion", ExplicitConsent: true},
		},
		{
			name: "contains source flag",
			req:  EgressRequest{Endpoint: "https://api.wallphp.test/v1/license/verify", Purpose: "license_sync", ContainsSource: true, ExplicitConsent: true},
		},
		{
			name: "php source path",
			req:  EgressRequest{Endpoint: "https://api.wallphp.test/v1/license/verify", Purpose: "license_sync", Paths: []string{"app/Http/Controllers/BillingController.php"}, ExplicitConsent: true},
		},
		{
			name: "private key path",
			req:  EgressRequest{Endpoint: "https://api.wallphp.test/v1/license/verify", Purpose: "license_sync", Paths: []string{"keys/signing.pem"}, ExplicitConsent: true},
		},
		{
			name: "custom ignored path",
			req:  EgressRequest{Endpoint: "https://api.wallphp.test/v1/license/verify", Purpose: "license_sync", Paths: []string{"app/SecretModule/README.md"}, ExplicitConsent: true},
		},
		{
			name: "plain http",
			req:  EgressRequest{Endpoint: "http://api.wallphp.test/v1/license/verify", Purpose: "license_sync", ExplicitConsent: true},
		},
		{
			name: "missing consent",
			req:  EgressRequest{Endpoint: "https://api.wallphp.test/v1/license/verify", Purpose: "license_sync", ExplicitConsent: false},
		},
		{
			name: "unallowlisted host",
			req:  EgressRequest{Endpoint: "https://evil.example.net/collect", Purpose: "license_sync", ExplicitConsent: true},
		},
	}

	for _, tc := range blockedCases {
		t.Run(tc.name, func(t *testing.T) {
			d, checkErr := guard.Check(tc.req)
			if !errors.Is(checkErr, ErrEgressBlocked) || d.Allowed {
				t.Fatalf("expected ErrEgressBlocked for %s, got allowed=%v err=%v", tc.name, d.Allowed, checkErr)
			}
		})
	}

	notice := guard.HonestLimitsNotice()
	lower := strings.ToLower(notice)
	if !strings.Contains(lower, "privileged host administrator") || !strings.Contains(lower, "compliant") {
		t.Errorf("HonestLimitsNotice missing required threat-boundary disclosure: %s", notice)
	}
	for _, forbidden := range []string{"100% undetectable", "impossible to decode", "100% unbreakable"} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("HonestLimitsNotice contains forbidden overclaim %q", forbidden)
		}
	}
}

func TestSignedManifestBuildVerifyAndFailClosedCases(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey other: %v", err)
	}

	pkgDir := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(pkgDir, filepath.FromSlash(rel))
		if mkErr := os.MkdirAll(filepath.Dir(full), 0o755); mkErr != nil {
			t.Fatal(mkErr)
		}
		if wErr := os.WriteFile(full, []byte(content), 0o644); wErr != nil {
			t.Fatal(wErr)
		}
	}

	mustWrite("app/Service.php", "<?php\nfinal class Service { public function ok(): bool { return true; } }\n")
	mustWrite("robots.txt", "User-agent: __usage_ai-training\nDisallow: /\n")

	fixedClk := clock.FixedClock{Current: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)}
	manifest, err := BuildAndSignManifestWithClock(pkgDir, "acme-app", "kid_2026q4", priv, fixedClk)
	if err != nil {
		t.Fatalf("BuildAndSignManifestWithClock: %v", err)
	}
	if manifest.CreatedAt != "2026-12-05T12:00:00Z" || len(manifest.Files) != 2 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}

	// Happy path verification.
	report, err := VerifyManifest(pkgDir, manifest, pub)
	if err != nil || !report.Valid || report.CheckedFiles != 2 {
		t.Fatalf("expected valid manifest verification, got report=%+v err=%v", report, err)
	}

	// 1. Stripped signature -> fail closed.
	stripped := manifest
	stripped.SignatureBase64 = ""
	if rep, vErr := VerifyManifest(pkgDir, stripped, pub); !errors.Is(vErr, ErrIntegrityFailure) || rep.Valid {
		t.Fatalf("expected fail-closed on stripped signature, got rep=%+v err=%v", rep, vErr)
	}

	// 2. Wrong public key -> fail closed.
	if rep, vErr := VerifyManifest(pkgDir, manifest, otherPub); !errors.Is(vErr, ErrIntegrityFailure) || rep.Valid {
		t.Fatalf("expected fail-closed on wrong public key, got rep=%+v err=%v", rep, vErr)
	}

	// 3. Corrupted signature -> fail closed.
	badSig := manifest
	badSig.SignatureBase64 = "AAAA"
	if rep, vErr := VerifyManifest(pkgDir, badSig, pub); !errors.Is(vErr, ErrIntegrityFailure) || rep.Valid {
		t.Fatalf("expected fail-closed on corrupted signature, got rep=%+v err=%v", rep, vErr)
	}

	// 4. Tampered manifest metadata -> fail closed.
	tamperedMeta := manifest
	tamperedMeta.Product = "evil-app"
	if rep, vErr := VerifyManifest(pkgDir, tamperedMeta, pub); !errors.Is(vErr, ErrIntegrityFailure) || rep.Valid {
		t.Fatalf("expected fail-closed on tampered product metadata, got rep=%+v err=%v", rep, vErr)
	}

	// 5. Extra injected file on disk -> fail closed.
	injectedPath := filepath.Join(pkgDir, "backdoor.php")
	if err := os.WriteFile(injectedPath, []byte("<?php echo 'injected';"), 0o644); err != nil {
		t.Fatal(err)
	}
	repExtra, vErr := VerifyManifest(pkgDir, manifest, pub)
	if !errors.Is(vErr, ErrIntegrityFailure) || repExtra.Valid || len(repExtra.UnexpectedFiles) != 1 || repExtra.UnexpectedFiles[0] != "backdoor.php" {
		t.Fatalf("expected fail-closed on unexpected file, got rep=%+v err=%v", repExtra, vErr)
	}
	if err := os.Remove(injectedPath); err != nil {
		t.Fatal(err)
	}

	// 6. Modified file (1 byte change) -> fail closed.
	mustWrite("app/Service.php", "<?php\nfinal class Service { public function ok(): bool { return false; } }\n")
	repMod, vErr := VerifyManifest(pkgDir, manifest, pub)
	if !errors.Is(vErr, ErrIntegrityFailure) || repMod.Valid || len(repMod.ModifiedFiles) != 1 || repMod.ModifiedFiles[0] != "app/Service.php" {
		t.Fatalf("expected fail-closed on modified file, got rep=%+v err=%v", repMod, vErr)
	}

	// 7. Missing file -> fail closed.
	if err := os.Remove(filepath.Join(pkgDir, "robots.txt")); err != nil {
		t.Fatal(err)
	}
	repMiss, vErr := VerifyManifest(pkgDir, manifest, pub)
	if !errors.Is(vErr, ErrIntegrityFailure) || repMiss.Valid || len(repMiss.MissingFiles) != 1 || repMiss.MissingFiles[0] != "robots.txt" {
		t.Fatalf("expected fail-closed on missing file, got rep=%+v err=%v", repMiss, vErr)
	}
}

func TestScanForNullingIndicators(t *testing.T) {
	// Clean Laravel controller should produce zero findings.
	cleanPHP := []byte("<?php\nnamespace App\\Http\\Controllers;\nfinal class HealthController {\n    public function index(): array { return ['status' => 'ok']; }\n}\n")
	if got := ScanForNullingIndicators("app/Http/Controllers/HealthController.php", cleanPHP); len(got) != 0 {
		t.Fatalf("expected 0 findings on clean PHP, got %+v", got)
	}

	// Clean binary image asset containing NUL bytes should NOT trigger AN-001.
	if got := ScanForNullingIndicators("public/logo.png", []byte{0x89, 'P', 'N', 'G', 0x00, 0x01}); len(got) != 0 {
		t.Fatalf("expected 0 findings on clean PNG binary, got %+v", got)
	}

	tests := []struct {
		name     string
		path     string
		content  []byte
		wantRule string
	}{
		{
			name:     "AN-001 NUL byte in PHP",
			path:     "app/License.php",
			content:  []byte("<?php\n$a = 1;\x00echo 'hi';\n"),
			wantRule: "AN-001",
		},
		{
			name:     "AN-002 eval base64_decode",
			path:     "app/Loader.php",
			content:  []byte("<?php\neval(base64_decode('ZWNobyAiaGkiOw=='));\n"),
			wantRule: "AN-002",
		},
		{
			name:     "AN-002 eval gzinflate with spaces",
			path:     "app/Loader.php",
			content:  []byte("<?php\neval ( gzinflate ( $blob ) );\n"),
			wantRule: "AN-002",
		},
		{
			name:     "AN-002 assert base64_decode",
			path:     "app/Loader.php",
			content:  []byte("<?php\nassert(base64_decode($payload));\n"),
			wantRule: "AN-002",
		},
		{
			name:     "AN-003 nulled by marker",
			path:     "app/License.php",
			content:  []byte("<?php\n// Nulled by ShadowGroup\n"),
			wantRule: "AN-003",
		},
		{
			name:     "AN-003 license bypassed marker",
			path:     "app/License.php",
			content:  []byte("<?php\n// License Bypassed successfully\n"),
			wantRule: "AN-003",
		},
		{
			name:     "AN-003 bypass stub",
			path:     "app/License.php",
			content:  []byte("<?php\nfunction check(): bool {\n    return true; // bypass license\n}\n"),
			wantRule: "AN-003",
		},
		{
			name:     "AN-004 runkit_function_redefine",
			path:     "app/Tamper.php",
			content:  []byte("<?php\nrunkit_function_redefine('verify_license', '', 'return true;');\n"),
			wantRule: "AN-004",
		},
		{
			name:     "AN-004 uopz_set_return",
			path:     "app/Tamper.php",
			content:  []byte("<?php\nuopz_set_return('checkLicense', true);\n"),
			wantRule: "AN-004",
		},
		{
			name:     "AN-004 override_function",
			path:     "app/Tamper.php",
			content:  []byte("<?php\noverride_function('verify', '', 'return true;');\n"),
			wantRule: "AN-004",
		},
		{
			name:     "AN-006 exposed JS source map",
			path:     "public/assets/app.js.map",
			content:  []byte(`{"version":3,"sources":["src/App.svelte"]}`),
			wantRule: "AN-006",
		},
		{
			name:     "AN-006 phpinfo exposure",
			path:     "public/debug.php",
			content:  []byte("<?php\nphpinfo();\n"),
			wantRule: "AN-006",
		},
		{
			name:     "AN-006 xdebug introspection call",
			path:     "app/Debug.php",
			content:  []byte("<?php\n$info = xdebug_info();\n"),
			wantRule: "AN-006",
		},
		{
			name:     "AN-006 opcache_get_status exposure",
			path:     "app/Status.php",
			content:  []byte("<?php\n$status = opcache_get_status(true);\n"),
			wantRule: "AN-006",
		},
		{
			name:     "AN-007 leaked PEM private key header",
			path:     "config/signing.pem",
			content:  []byte("-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n"),
			wantRule: "AN-007",
		},
		{
			name:     "AN-007 leaked WALLPHP_NATIVE_KEY hex secret",
			path:     ".env.production",
			content:  []byte("WALLPHP_NATIVE_KEY=" + strings.Repeat("ab", 32) + "\n"),
			wantRule: "AN-007",
		},
		{
			name:     "AN-007 leaked GitHub PAT token",
			path:     "deploy/ci.sh",
			content:  []byte("TOKEN=" + "ghp_" + strings.Repeat("A1b2C3", 6) + "\n"),
			wantRule: "AN-007",
		},
		{
			name:     "AN-007 leaked Stripe live secret key",
			path:     "config/billing.php",
			content:  []byte("<?php return ['key' => '" + "sk_live_" + strings.Repeat("9z8y", 6) + "'];\n"),
			wantRule: "AN-007",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			findings := ScanForNullingIndicators(tc.path, tc.content)
			found := false
			for _, f := range findings {
				if f.RuleID == tc.wantRule {
					found = true
					if f.Line < 1 {
						t.Errorf("expected positive line number, got %d", f.Line)
					}
					if tc.wantRule == "AN-007" && strings.Contains(f.Summary, strings.Repeat("ab", 32)) {
						t.Errorf("AN-007 summary must never echo raw secret value: %q", f.Summary)
					}
				}
			}
			if !found {
				t.Fatalf("expected rule %s in findings, got %+v", tc.wantRule, findings)
			}
		})
	}
}

func FuzzScanForNullingIndicators(f *testing.F) {
	f.Add("app/Clean.php", []byte("<?php echo 'hello';"))
	f.Add("app/Nul.php", []byte("<?php\x00echo 1;"))
	f.Add("app/Stub.php", []byte("<?php eval(base64_decode('aGk=')); // nulled by test"))
	f.Add("app/Hook.php", []byte("<?php uopz_set_return('fn', true);"))
	f.Add("public/app.js.map", []byte(`{"version":3}`))
	f.Add("public/info.php", []byte("<?php phpinfo();"))
	f.Add("config/leak.env", []byte("WALLPHP_NATIVE_KEY="+strings.Repeat("cd", 32)))
	f.Add("public/img.png", []byte{0x89, 'P', 'N', 'G', 0x00})
	f.Add("", []byte{})

	f.Fuzz(func(t *testing.T, relPath string, content []byte) {
		if len(content) > 64*1024 {
			content = content[:64*1024]
		}
		findings := ScanForNullingIndicators(relPath, content)
		for _, finding := range findings {
			if finding.RuleID == "" {
				t.Fatalf("finding has empty RuleID")
			}
			if finding.Line < 1 {
				t.Fatalf("finding has invalid line %d", finding.Line)
			}
			if finding.ByteOffset < 0 || finding.ByteOffset > len(content) {
				t.Fatalf("finding byte offset out of range: %d (len=%d)", finding.ByteOffset, len(content))
			}
		}
	})
}
