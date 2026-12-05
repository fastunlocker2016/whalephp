package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/config"
	"github.com/fastunlocker2016/whalephp/internal/jobs"
	"github.com/fastunlocker2016/whalephp/internal/licensing"
	"github.com/fastunlocker2016/whalephp/internal/privacy"
	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
	"github.com/fastunlocker2016/whalephp/internal/vendoradapter"
)

type stubPHPRunner struct{}

func (stubPHPRunner) Run(_ context.Context, _ string, args []string, _ int) (runtimephp.ExecResult, error) {
	if len(args) == 0 {
		return runtimephp.ExecResult{ExitCode: 1}, nil
	}
	switch args[0] {
	case "-v":
		return runtimephp.ExecResult{
			Stdout: []byte("PHP 8.3.6 (cli) (built: Oct 19 2026 15:16:58) (NTS)\nCopyright (c) The PHP Group\nZend Engine v4.3.6, Copyright (c) Zend Technologies\n    with Zend OPcache v8.3.6, Copyright (c), by Zend Technologies\n"),
		}, nil
	case "-m":
		return runtimephp.ExecResult{
			Stdout: []byte("[PHP Modules]\nCore\nhash\njson\nmbstring\nopenssl\nPDO\n\n[Zend Modules]\nZend OPcache\n"),
		}, nil
	case "--ini":
		return runtimephp.ExecResult{
			Stdout: []byte("Configuration File (php.ini) Path: /etc/php/8.3/cli\nLoaded Configuration File:         /etc/php/8.3/cli/php.ini\nScan for additional .ini files in: /etc/php/8.3/cli/conf.d\nAdditional .ini files parsed:      /etc/php/8.3/cli/conf.d/10-opcache.ini\n"),
		}, nil
	default:
		return runtimephp.ExecResult{ExitCode: 1}, nil
	}
}

func repoRootForTest(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func createSampleLaravelFixture(t *testing.T) (string, map[string]string) {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"composer.json":                   `{"name":"acme/shop","require":{"php":"^8.3","laravel/framework":"^11.0"}}`,
		"composer.lock":                   `{"content-hash":"abc123"}`,
		"artisan":                         "#!/usr/bin/env php\n<?php echo 'ok';\n",
		"bootstrap/app.php":               "<?php\nreturn [];\n",
		"public/index.php":                "<?php\necho 'hello';\n",
		"app/Services/BillingService.php": "<?php\nfinal class BillingService { public function charge(): int { return 100; } }\n",
		"config/app.php":                  "<?php\nreturn ['name' => 'Acme'];\n",
	}
	hashes := make(map[string]string, len(files))
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
		sum := sha256.Sum256([]byte(content))
		hashes[rel] = hex.EncodeToString(sum[:])
	}
	return dir, hashes
}

func assertFilesUnchanged(t *testing.T, root string, expected map[string]string) {
	t.Helper()
	for rel, wantHash := range expected {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("source file %s missing or unreadable after operation: %v", rel, err)
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != wantHash {
			t.Fatalf("source file %s was mutated: got sha256 %s, want %s", rel, got, wantHash)
		}
	}
}

func newTestDesktopApp(t *testing.T, extraOpts ...Option) (*DesktopApp, string) {
	t.Helper()
	dataDir := t.TempDir()
	cfg := config.DefaultDesktopConfig(dataDir)
	fixed := clock.FixedClock{Current: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}

	stubPHP := runtimephp.NewInspector(
		runtimephp.WithClock(fixed),
		runtimephp.WithRunner(stubPHPRunner{}),
		runtimephp.WithBinaryValidator(func(p string) (string, error) {
			if strings.ContainsAny(p, ";|&$`><") {
				return "", runtimephp.ErrDisallowedBinary
			}
			return "/usr/bin/php", nil
		}),
	)

	opts := []Option{
		WithClock(fixed),
		WithPHPInspector(stubPHP),
	}
	opts = append(opts, extraOpts...)

	desktop, err := NewDesktopAppWithOptions(cfg, repoRootForTest(t), opts...)
	if err != nil {
		t.Fatalf("NewDesktopAppWithOptions: %v", err)
	}
	desktop.Startup(context.Background())
	t.Cleanup(func() {
		desktop.Shutdown(context.Background())
	})
	return desktop, dataDir
}

func TestDesktopAppAll18MethodsEndToEnd(t *testing.T) {
	// Generate a test Ed25519 keypair outside DesktopApp (private key NEVER stored in DesktopApp!).
	signer, pub, err := licensing.GenerateEphemeralSigner("wallphp-ed25519-test-1")
	if err != nil {
		t.Fatalf("GenerateEphemeralSigner: %v", err)
	}
	ring := licensing.NewKeyRing()
	if err := ring.AddPublicKey("wallphp-ed25519-test-1", pub, licensing.KeyStatusActive); err != nil {
		t.Fatalf("AddPublicKey: %v", err)
	}

	desktop, dataDir := newTestDesktopApp(t, WithKeyRing(ring))
	srcDir, origHashes := createSampleLaravelFixture(t)

	// 1. GetOverview (initial empty workspace)
	ov, err := desktop.GetOverview()
	if err != nil {
		t.Fatalf("GetOverview: %v", err)
	}
	if !ov.LocalFirstOnly || !ov.AIEgressBlocked || ov.WebSAPIStatus != "Unknown" {
		t.Fatalf("unexpected overview posture: %+v", ov)
	}
	if ov.ProjectCount != 0 {
		t.Fatalf("expected 0 initial projects, got %d", ov.ProjectCount)
	}

	// 2. AddProject + 3. ListProjects + 4. RenameProject
	added, err := desktop.AddProject(AddProjectRequest{Name: "Acme Shop", RootPath: srcDir})
	if err != nil {
		t.Fatalf("AddProject: %v", err)
	}
	if added.Stack != "Laravel" || !added.ComposerLockPresent || !added.ReadOnlyLocked {
		t.Fatalf("unexpected added project: %+v", added)
	}

	// Reject duplicate root and traversal
	if _, err := desktop.AddProject(AddProjectRequest{Name: "Dup", RootPath: srcDir}); err == nil {
		t.Fatalf("expected duplicate project registration error")
	}
	if _, err := desktop.AddProject(AddProjectRequest{Name: "Bad", RootPath: "/tmp/../etc"}); err == nil {
		t.Fatalf("expected traversal rejection in AddProject")
	}

	projects, err := desktop.ListProjects()
	if err != nil || len(projects) != 1 {
		t.Fatalf("ListProjects: len=%d err=%v", len(projects), err)
	}

	renamed, err := desktop.RenameProject(added.ID, "Acme Commerce")
	if err != nil || renamed.Name != "Acme Commerce" {
		t.Fatalf("RenameProject: got %+v err=%v", renamed, err)
	}

	// 5. InspectPHPRuntime (and verify WebSAPI is strictly Unknown)
	rtResp, err := desktop.InspectPHPRuntime("/usr/bin/php")
	if err != nil {
		t.Fatalf("InspectPHPRuntime: %v", err)
	}
	if rtResp.CLI.PHPVersion != "8.3.6" || rtResp.CLI.ThreadSafety != "NTS" {
		t.Fatalf("unexpected CLI runtime: %+v", rtResp.CLI)
	}
	if rtResp.WebSAPI.Status != "Unknown" || rtResp.WebSAPI.InspectedAt != nil {
		t.Fatalf("WebSAPI must always be Unknown with nil InspectedAt: %+v", rtResp.WebSAPI)
	}
	if _, err := desktop.InspectPHPRuntime("php; rm -rf /"); err == nil {
		t.Fatalf("expected shell metacharacter rejection in InspectPHPRuntime")
	}

	// 6. RunInspection (read-only, isolated output, verified SHA-256 digest)
	// First verify negative cases: followSymlinks=true and outputDir inside source tree!
	if _, err := desktop.RunInspection(RunInspectionRequest{
		ProjectID: added.ID,
		OutputDir: filepath.Join(srcDir, "reports"),
		Profile: ScanProfile{
			MaxFiles: 1000, MaxFileBytes: 1024 * 1024, MaxTotalBytes: 10 * 1024 * 1024, MaxDepth: 10, TimeoutSeconds: 30, FollowSymlinks: false,
		},
	}); err == nil {
		t.Fatalf("expected error when outputDir is inside project source root")
	}
	if _, err := desktop.RunInspection(RunInspectionRequest{
		ProjectID: added.ID,
		OutputDir: "",
		Profile: ScanProfile{
			MaxFiles: 1000, MaxFileBytes: 1024 * 1024, MaxTotalBytes: 10 * 1024 * 1024, MaxDepth: 10, TimeoutSeconds: 30, FollowSymlinks: true,
		},
	}); err == nil {
		t.Fatalf("expected error when followSymlinks=true")
	}

	// Run valid inspection writing into default cfg.ReportsDir
	jobRec, err := desktop.RunInspection(RunInspectionRequest{
		ProjectID: added.ID,
		OutputDir: "",
		Profile: ScanProfile{
			MaxFiles: 1000, MaxFileBytes: 1024 * 1024, MaxTotalBytes: 10 * 1024 * 1024, MaxDepth: 16, TimeoutSeconds: 30, FollowSymlinks: false,
		},
	})
	if err != nil {
		t.Fatalf("RunInspection: %v", err)
	}
	if jobRec.State != "succeeded" || jobRec.Report == nil || !jobRec.Report.DigestVerified {
		t.Fatalf("unexpected inspection job result: %+v", jobRec)
	}
	wantReportsDir := filepath.Join(dataDir, "reports")
	if evalReports, evalErr := filepath.EvalSymlinks(wantReportsDir); evalErr == nil {
		wantReportsDir = evalReports
	}
	gotOutDir := jobRec.Report.OutputDir
	if evalOut, evalErr := filepath.EvalSymlinks(gotOutDir); evalErr == nil {
		gotOutDir = evalOut
	}
	relOut, relErr := filepath.Rel(wantReportsDir, gotOutDir)
	if relErr != nil || relOut == ".." || strings.HasPrefix(relOut, ".."+string(filepath.Separator)) || filepath.IsAbs(relOut) {
		t.Fatalf("expected report written under cfg.ReportsDir (%s), got %s", wantReportsDir, gotOutDir)
	}
	if _, err := os.Stat(filepath.Join(jobRec.Report.OutputDir, "report.json")); err != nil {
		t.Fatalf("report.json missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(jobRec.Report.OutputDir, "report.md")); err != nil {
		t.Fatalf("report.md missing: %v", err)
	}
	// Verify source tree remained 100% immutable!
	assertFilesUnchanged(t, srcDir, origHashes)

	// 7. ListJobs + 8. CancelJob (both terminal no-op and active running job cancellation)
	listedJobs, err := desktop.ListJobs()
	if err != nil || len(listedJobs) != 1 || len(listedJobs[0].Events) < 4 {
		t.Fatalf("ListJobs: got %+v err=%v", listedJobs, err)
	}
	termCancel, err := desktop.CancelJob(jobRec.ID)
	if err != nil || termCancel.State != "succeeded" {
		t.Fatalf("CancelJob on terminal job should return existing state: %+v err=%v", termCancel, err)
	}
	runningJob, err := desktop.jobs.Create(context.Background(), added.ID, "", "inspection-dry-run")
	if err != nil {
		t.Fatalf("create running test job: %v", err)
	}
	if _, err := desktop.jobs.StartPreflight(context.Background(), runningJob.ID, "preflight"); err != nil {
		t.Fatalf("StartPreflight: %v", err)
	}
	if _, err := desktop.jobs.StartRunning(context.Background(), runningJob.ID, "running"); err != nil {
		t.Fatalf("StartRunning: %v", err)
	}
	cancelledRec, err := desktop.CancelJob(runningJob.ID)
	if err != nil || cancelledRec.State != string(jobs.StatusCancelled) || cancelledRec.Cancellable {
		t.Fatalf("CancelJob active job failed: %+v err=%v", cancelledRec, err)
	}

	// 9. GenerateAIDirectives
	aiOut := filepath.Join(dataDir, "ai-out")
	aiBundle, err := desktop.GenerateAIDirectives(AIDirectiveProfile{
		Domain:             "acme.example",
		ContactEmail:       "security@acme.example",
		PolicyURL:          "https://acme.example/policies/ai-protection",
		OutputDir:          aiOut,
		IncludeRobotsTxt:   true,
		IncludeWellKnown:   true,
		IncludeHttpHeaders: true,
		IncludeIdeIgnores:  true,
		ProtectedDirs:      []string{"app/Services/"},
	})
	if err != nil {
		t.Fatalf("GenerateAIDirectives: %v", err)
	}
	if !aiBundle.EgressGuardActive || aiBundle.CrawlerCount != 15 || len(aiBundle.Files) != 6 {
		t.Fatalf("unexpected AI directive bundle: %+v", aiBundle)
	}
	robotsBytes, err := os.ReadFile(filepath.Join(aiOut, "robots.txt"))
	if err != nil || !strings.Contains(string(robotsBytes), aipolicy.IETFAIPREFToken) {
		t.Fatalf("robots.txt missing __usage_ai-training token: err=%v", err)
	}
	if _, err := desktop.GenerateAIDirectives(AIDirectiveProfile{
		Domain: "acme.example", OutputDir: filepath.Join(srcDir, "ai"), IncludeRobotsTxt: true,
	}); err == nil {
		t.Fatalf("expected GenerateAIDirectives to reject writing inside registered project root")
	}

	// 10. RunAntiNullingAudit (clean + signed manifest + tamper detection)
	cleanAudit, err := desktop.RunAntiNullingAudit(AntiNullingAuditRequest{
		TargetPath:              srcDir,
		VerifyManifestSignature: false,
	})
	if err != nil || cleanAudit.Verdict != "PASS" {
		t.Fatalf("clean anti-nulling audit failed: %+v err=%v", cleanAudit, err)
	}

	// Build and verify a real Ed25519 signed manifest for srcDir (stored adjacent to srcDir)
	manifestPub, manifestPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if err := ring.AddPublicKey("manifest-test-key", manifestPub, licensing.KeyStatusActive); err != nil {
		t.Fatalf("AddPublicKey manifest: %v", err)
	}
	signedMan, err := aipolicy.BuildAndSignManifest(srcDir, "acme-shop", "manifest-test-key", manifestPriv)
	if err != nil {
		t.Fatalf("BuildAndSignManifest: %v", err)
	}
	manBytes, _ := json.MarshalIndent(signedMan, "", "  ")
	if err := os.WriteFile(srcDir+".manifest.json", manBytes, 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	verifiedAudit, err := desktop.RunAntiNullingAudit(AntiNullingAuditRequest{
		TargetPath:              srcDir,
		VerifyManifestSignature: true,
	})
	if err != nil || verifiedAudit.Verdict != "PASS" || verifiedAudit.SignatureStatus != "Verified" {
		t.Fatalf("expected signed manifest audit PASS/Verified, got %+v err=%v", verifiedAudit, err)
	}

	// Inject malicious PHP stub in separate dir and verify BLOCKED verdict
	tamperedDir := t.TempDir()
	badPHP := []byte("<?php\x00\neval(base64_decode('cGhwaW5mbygpOw=='));\n// nulled by evil\n")
	if err := os.WriteFile(filepath.Join(tamperedDir, "evil.php"), badPHP, 0o644); err != nil {
		t.Fatalf("write evil.php: %v", err)
	}
	tamperAudit, err := desktop.RunAntiNullingAudit(AntiNullingAuditRequest{TargetPath: tamperedDir})
	if err != nil || tamperAudit.Verdict != "TAMPERED / UNSIGNED — BLOCKED" {
		t.Fatalf("expected BLOCKED verdict for injected stub, got %+v err=%v", tamperAudit, err)
	}

	// 11. ListPluginsAndSkills + 12. TogglePlugin
	ps, err := desktop.ListPluginsAndSkills()
	if err != nil {
		t.Fatalf("ListPluginsAndSkills: %v", err)
	}
	if len(ps.Plugins) != 6 || len(ps.SkillPacks) != 4 || len(ps.AgentSkills) != 5 {
		t.Fatalf("unexpected counts: plugins=%d packs=%d agentSkills=%d", len(ps.Plugins), len(ps.SkillPacks), len(ps.AgentSkills))
	}
	if ps.WasmTierStatus != "Planned" {
		t.Fatalf("expected Planned Wasm tier, got %s", ps.WasmTierStatus)
	}
	toggled, err := desktop.TogglePlugin("core.scanner.readonly", false)
	if err != nil || toggled.Enabled {
		t.Fatalf("TogglePlugin disable failed: %+v err=%v", toggled, err)
	}
	toggledOn, err := desktop.TogglePlugin("core.scanner.readonly", true)
	if err != nil || !toggledOn.Enabled {
		t.Fatalf("TogglePlugin enable failed: %+v err=%v", toggledOn, err)
	}
	if _, err := desktop.TogglePlugin("unknown.plugin.id", true); err == nil {
		t.Fatalf("expected error toggling unknown plugin")
	}

	// 13. GetBillingStatus + 14. VerifyLicensePayload (Ed25519 public-key-only)
	billBefore, err := desktop.GetBillingStatus()
	if err != nil || billBefore.SignatureVerified {
		t.Fatalf("expected unlicensed state before verify: %+v err=%v", billBefore, err)
	}

	ent := licensing.Entitlement{
		LicenseID:      "lic_test_001",
		KeyID:          "wallphp-ed25519-test-1",
		ProductCode:    "wallphp-desktop",
		PlanCode:       "pro-workstation",
		CustomerHash:   licensing.HashCustomer("dev@acme.example", "salt"),
		Skills:         []string{"pack.laravel-architecture", "pack.ai-policy-hardening"},
		MaxActivations: 3,
		IssuedAt:       time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		ExpiresAt:      time.Date(2027, 12, 1, 0, 0, 0, 0, time.UTC),
		Status:         licensing.StatusActive,
	}
	signedEnt, err := signer.Sign(ent)
	if err != nil {
		t.Fatalf("signer.Sign: %v", err)
	}
	signedJSON, _ := json.Marshal(signedEnt)

	verOK, err := desktop.VerifyLicensePayload(string(signedJSON))
	if err != nil || !verOK.Valid || verOK.PlanCode != "pro-workstation" {
		t.Fatalf("VerifyLicensePayload valid failed: %+v err=%v", verOK, err)
	}
	billAfter, err := desktop.GetBillingStatus()
	if err != nil || !billAfter.SignatureVerified || billAfter.LicenseStatus != "Active" {
		t.Fatalf("expected Active billing status after verify: %+v err=%v", billAfter, err)
	}

	// Tampered license payload MUST fail closed
	tamperedEnt := signedEnt
	tamperedEnt.Payload.PlanCode = "enterprise-unlimited"
	tamperedJSON, _ := json.Marshal(tamperedEnt)
	verBad, err := desktop.VerifyLicensePayload(string(tamperedJSON))
	if err != nil || verBad.Valid {
		t.Fatalf("expected tampered license to fail closed, got %+v err=%v", verBad, err)
	}
	// Malformed JSON MUST fail closed
	verMalformed, err := desktop.VerifyLicensePayload("{not-json")
	if err != nil || verMalformed.Valid {
		t.Fatalf("expected malformed license JSON to fail closed, got %+v err=%v", verMalformed, err)
	}

	// 15. GetPrivacyPolicy + 16. UpdateConsentPreferences
	privResp, err := desktop.GetPrivacyPolicy()
	if err != nil || len(privResp.Sections) == 0 || !privResp.Preferences.LocalFirstOnly || !privResp.Preferences.BlockAIEgress {
		t.Fatalf("GetPrivacyPolicy unexpected: %+v err=%v", privResp, err)
	}

	// Reject disabling AI egress, disabling local-first, or enabling telemetry
	badPrefs := privResp.Preferences
	badPrefs.BlockAIEgress = false
	if _, err := desktop.UpdateConsentPreferences(badPrefs); err != privacy.ErrAIEgressProhibited {
		t.Fatalf("expected ErrAIEgressProhibited, got %v", err)
	}
	badLocal := privResp.Preferences
	badLocal.LocalFirstOnly = false
	if _, err := desktop.UpdateConsentPreferences(badLocal); err == nil {
		t.Fatalf("expected rejection when LocalFirstOnly=false")
	}
	badTel := privResp.Preferences
	badTel.TelemetryEnabled = true
	if _, err := desktop.UpdateConsentPreferences(badTel); err != privacy.ErrTelemetryInLocalFirstMode {
		t.Fatalf("expected ErrTelemetryInLocalFirstMode, got %v", err)
	}

	goodPrefs := privResp.Preferences
	goodPrefs.OfflineMode = true
	goodPrefs.OptionalLicenseSync = true // must be forced false when offlineMode=true
	goodPrefs.MaxScanFiles = 12000
	savedPrefs, err := desktop.UpdateConsentPreferences(goodPrefs)
	if err != nil {
		t.Fatalf("UpdateConsentPreferences valid: %v", err)
	}
	if !savedPrefs.OfflineMode || savedPrefs.OptionalLicenseSync || savedPrefs.TelemetryEnabled || savedPrefs.MaxScanFiles != 12000 {
		t.Fatalf("unexpected saved preferences: %+v", savedPrefs)
	}

	// 17. GetVendorPreflight (honest statuses, NEVER Verified!)
	vp, err := desktop.GetVendorPreflight()
	if err != nil || len(vp.Vendors) != 2 {
		t.Fatalf("GetVendorPreflight: %+v err=%v", vp, err)
	}
	for _, v := range vp.Vendors {
		if v.OverallStatus == string(vendoradapter.StatusVerified) {
			t.Fatalf("vendor %s must NEVER fabricate Verified status in Phase 1 preflight", v.ID)
		}
		for _, c := range v.Capabilities {
			if c.Status == string(vendoradapter.StatusVerified) {
				t.Fatalf("vendor %s capability %s must NEVER fabricate Verified", v.ID, c.Target)
			}
		}
	}

	// 18. RemoveProject (metadata only — source directory MUST remain untouched!)
	if err := desktop.RemoveProject(added.ID); err != nil {
		t.Fatalf("RemoveProject: %v", err)
	}
	assertFilesUnchanged(t, srcDir, origHashes)
	afterRemove, err := desktop.ListProjects()
	if err != nil || len(afterRemove) != 0 {
		t.Fatalf("expected 0 projects after RemoveProject, got %d err=%v", len(afterRemove), err)
	}
}

func TestDesktopAppPreferencesPersistAcrossRestart(t *testing.T) {
	dataDir := t.TempDir()
	cfg := config.DefaultDesktopConfig(dataDir)

	app1, err := NewDesktopApp(cfg, repoRootForTest(t))
	if err != nil {
		t.Fatalf("NewDesktopApp #1: %v", err)
	}
	p1, err := app1.GetPrivacyPolicy()
	if err != nil {
		t.Fatalf("GetPrivacyPolicy #1: %v", err)
	}
	upd := p1.Preferences
	upd.OfflineMode = true
	upd.MaxScanDepth = 20
	if _, err := app1.UpdateConsentPreferences(upd); err != nil {
		t.Fatalf("UpdateConsentPreferences: %v", err)
	}
	if _, err := app1.TogglePlugin("core.privacy.compliance-pack", false); err != nil {
		t.Fatalf("TogglePlugin: %v", err)
	}
	app1.Shutdown(context.Background())

	// Re-open SQLite DB and verify persistence
	app2, err := NewDesktopApp(cfg, repoRootForTest(t))
	if err != nil {
		t.Fatalf("NewDesktopApp #2: %v", err)
	}
	defer app2.Shutdown(context.Background())

	p2, err := app2.GetPrivacyPolicy()
	if err != nil {
		t.Fatalf("GetPrivacyPolicy #2: %v", err)
	}
	if !p2.Preferences.OfflineMode || p2.Preferences.MaxScanDepth != 20 {
		t.Fatalf("expected persisted preferences after restart, got %+v", p2.Preferences)
	}
	ps2, err := app2.ListPluginsAndSkills()
	if err != nil {
		t.Fatalf("ListPluginsAndSkills #2: %v", err)
	}
	for _, pl := range ps2.Plugins {
		if pl.ID == "core.privacy.compliance-pack" && pl.Enabled {
			t.Fatalf("expected plugin disabled state to persist across restart")
		}
	}
}

func TestDesktopAppSecurityInvariantsAndJSONContract(t *testing.T) {
	signer, pub, err := licensing.GenerateEphemeralSigner("key-rot-1")
	if err != nil {
		t.Fatalf("GenerateEphemeralSigner: %v", err)
	}
	ring := licensing.NewKeyRing()
	if err := ring.AddPublicKey("key-rot-1", pub, licensing.KeyStatusActive); err != nil {
		t.Fatalf("AddPublicKey: %v", err)
	}

	desktop, _ := newTestDesktopApp(t, WithKeyRing(ring))

	// 1. Symlink escape inside source tree is reported as warning and NEVER followed
	outsideDir := t.TempDir()
	secretFile := filepath.Join(outsideDir, "secret.php")
	if err := os.WriteFile(secretFile, []byte("<?php // secret\n"), 0o644); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	srcDir, hashes := createSampleLaravelFixture(t)
	if err := os.Symlink(secretFile, filepath.Join(srcDir, "escape.php")); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	proj, err := desktop.AddProject(AddProjectRequest{Name: "Symlink Test", RootPath: srcDir})
	if err != nil {
		t.Fatalf("AddProject: %v", err)
	}
	jobRec, err := desktop.RunInspection(RunInspectionRequest{
		ProjectID: proj.ID,
		OutputDir: "",
		Profile: ScanProfile{
			MaxFiles: 1000, MaxFileBytes: 1024 * 1024, MaxTotalBytes: 10 * 1024 * 1024, MaxDepth: 16, TimeoutSeconds: 30, FollowSymlinks: false,
		},
	})
	if err != nil {
		t.Fatalf("RunInspection with symlink: %v", err)
	}
	if jobRec.Report == nil || !jobRec.Report.DigestVerified {
		t.Fatalf("expected verified report despite skipped symlink")
	}
	foundSymlinkWarn := false
	for _, w := range jobRec.Report.Warnings {
		if strings.Contains(w, "symlink") {
			foundSymlinkWarn = true
			break
		}
	}
	if !foundSymlinkWarn {
		t.Fatalf("expected symlink warning in report warnings: %v", jobRec.Report.Warnings)
	}
	assertFilesUnchanged(t, srcDir, hashes)

	// 2. Anti-nulling: missing manifest with VerifyManifestSignature=true MUST fail closed,
	//    and SimulateTamper=true MUST block without modifying disk.
	missingMan, err := desktop.RunAntiNullingAudit(AntiNullingAuditRequest{
		TargetPath:              srcDir,
		VerifyManifestSignature: true,
	})
	if err != nil || missingMan.Verdict != "TAMPERED / UNSIGNED — BLOCKED" || missingMan.SignatureStatus != "Blocked" {
		t.Fatalf("expected fail-closed missing manifest audit, got %+v err=%v", missingMan, err)
	}
	simAudit, err := desktop.RunAntiNullingAudit(AntiNullingAuditRequest{
		TargetPath:              srcDir,
		VerifyManifestSignature: false,
		SimulateTamper:          true,
	})
	if err != nil || simAudit.Verdict != "TAMPERED / UNSIGNED — BLOCKED" {
		t.Fatalf("expected blocked verdict for SimulateTamper, got %+v err=%v", simAudit, err)
	}
	assertFilesUnchanged(t, srcDir, hashes)

	// 3. VerifyLicensePayload supports frontend signature_base64 alias and rejects expired/revoked keys
	ent := licensing.Entitlement{
		LicenseID:      "lic_alias_001",
		KeyID:          "key-rot-1",
		ProductCode:    "wallphp-desktop",
		PlanCode:       "pro-workstation",
		CustomerHash:   licensing.HashCustomer("alice@example.com", "salt"),
		Skills:         []string{"pack.laravel-architecture"},
		MaxActivations: 2,
		IssuedAt:       time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		ExpiresAt:      time.Date(2027, 12, 1, 0, 0, 0, 0, time.UTC),
		Status:         licensing.StatusActive,
	}
	signed, err := signer.Sign(ent)
	if err != nil {
		t.Fatalf("signer.Sign: %v", err)
	}
	aliasPayload, _ := json.Marshal(map[string]any{
		"payload":          signed.Payload,
		"signature_base64": signed.SignatureBase64,
	})
	resAlias, err := desktop.VerifyLicensePayload(string(aliasPayload))
	if err != nil || !resAlias.Valid {
		t.Fatalf("expected signature_base64 alias to verify, got %+v err=%v", resAlias, err)
	}

	// Expired entitlement must fail closed
	expiredEnt := ent
	expiredEnt.ExpiresAt = time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	signedExp, err := signer.Sign(expiredEnt)
	if err != nil {
		t.Fatalf("sign expired: %v", err)
	}
	expJSON, _ := json.Marshal(signedExp)
	resExp, err := desktop.VerifyLicensePayload(string(expJSON))
	if err != nil || resExp.Valid {
		t.Fatalf("expected expired entitlement to fail closed, got %+v err=%v", resExp, err)
	}

	// Revoking key in ring must cause previously valid payload to fail closed
	if err := ring.RevokeKey("key-rot-1", time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	resRev, err := desktop.VerifyLicensePayload(string(aliasPayload))
	if err != nil || resRev.Valid {
		t.Fatalf("expected revoked key payload to fail closed, got %+v err=%v", resRev, err)
	}

	// 4. Verify camelCase JSON serialization matches frontend/src/lib/types.ts keys
	ov, err := desktop.GetOverview()
	if err != nil {
		t.Fatalf("GetOverview: %v", err)
	}
	ovRaw, err := json.Marshal(ov)
	if err != nil {
		t.Fatalf("marshal overview: %v", err)
	}
	var ovMap map[string]any
	if err := json.Unmarshal(ovRaw, &ovMap); err != nil {
		t.Fatalf("unmarshal overview: %v", err)
	}
	for _, k := range []string{
		"workspaceName", "workspaceDir", "sqlitePath", "localFirstOnly", "aiEgressBlocked",
		"offlineMode", "appVersion", "projectCount", "activeJobCount", "lastInspectionAt",
		"lastInspectionStatus", "phpCliVersion", "webSapiStatus", "vendorStatusSummary",
		"licenseStatus", "warnings", "recentProjects", "recentJobs",
	} {
		if _, ok := ovMap[k]; !ok {
			t.Fatalf("OverviewResponse JSON missing expected camelCase key %q", k)
		}
	}
}
