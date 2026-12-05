package app

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
	"github.com/fastunlocker2016/whalephp/internal/archive"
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

func hostHasPHPWithCrypto(t *testing.T) bool {
	t.Helper()
	phpPath, err := exec.LookPath("php")
	if err != nil {
		return false
	}
	out, err := exec.Command(phpPath, "-m").Output()
	if err != nil {
		return false
	}
	lower := strings.ToLower(string(out))
	return strings.Contains(lower, "openssl") && strings.Contains(lower, "sodium")
}

func createRunnableLaravelFixture(t *testing.T) (string, map[string]string) {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"composer.json": `{"name":"acme/live-app","require":{"php":"^8.3","laravel/framework":"^11.0"}}`,
		"config/app.php": `<?php
return ['name' => 'Acme Live', 'rate' => 15];
`,
		"vendor/autoload.php": "<?php\n// excluded vendor stub\n",
		"app/Domain/PolicyGate.php": `<?php
namespace Acme\Domain;
final class PolicyGate {
    public const SECRET_GATE_TOKEN = 'ACME_SECRET_GATE_POLICY_TOKEN';
    public function allow(int $seats): bool { return $seats > 0 && $seats <= 10; }
}
`,
		"app/Services/QuoteCalc.php": `<?php
namespace Acme\Services;
final class QuoteCalc {
    public const SECRET_CALC_TOKEN = 'ACME_SECRET_CALC_FORMULA_TOKEN';
    public function total(int $units, int $rate): int { return $units * $rate; }
}
`,
		"public/index.php": `<?php
if (file_exists(__DIR__ . '/../vendor/autoload.php')) {
    require_once __DIR__ . '/../vendor/autoload.php';
}
$cfg = require __DIR__ . '/../config/app.php';
require_once __DIR__ . '/../app/Domain/PolicyGate.php';
require_once __DIR__ . '/../app/Services/QuoteCalc.php';
$gate = new \Acme\Domain\PolicyGate();
$calc = new \Acme\Services\QuoteCalc();
echo json_encode([
    'app' => $cfg['name'],
    'allowed' => $gate->allow(4),
    'total' => $calc->total(4, (int) $cfg['rate']),
]);
`,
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

func TestDesktopAppPlanProtectionAndExecuteEndToEnd(t *testing.T) {
	desktop, dataDir := newTestDesktopApp(t)
	srcDir, origHashes := createRunnableLaravelFixture(t)

	// 1. Negative PlanProtection checks
	if _, err := desktop.PlanProtection(ProtectionPlanRequest{SourcePath: ""}); err == nil {
		t.Fatalf("expected error on empty sourcePath")
	}
	if _, err := desktop.PlanProtection(ProtectionPlanRequest{SourcePath: filepath.Join(srcDir, "..", "escape")}); err == nil {
		t.Fatalf("expected error on traversal sourcePath")
	}
	if _, err := desktop.PlanProtection(ProtectionPlanRequest{SourcePath: srcDir, InputMode: "ftp"}); err == nil {
		t.Fatalf("expected error on unsupported inputMode")
	}
	if _, err := desktop.PlanProtection(ProtectionPlanRequest{SourcePath: srcDir, Engine: "custom-xor"}); err == nil {
		t.Fatalf("expected error on unsupported engine")
	}

	// 2. Valid read-only PlanProtection
	plan, err := desktop.PlanProtection(ProtectionPlanRequest{
		SourcePath:    srcDir,
		InputMode:     "directory",
		Engine:        "sealed-envelope",
		ProductID:     "acme-live-app",
		ProtectRoutes: false,
	})
	if err != nil {
		t.Fatalf("PlanProtection: %v", err)
	}
	if plan.ProtectedCount != 2 || plan.ReadableCount < 3 || plan.ExcludedCount < 1 {
		t.Fatalf("unexpected plan counts: protected=%d readable=%d excluded=%d", plan.ProtectedCount, plan.ReadableCount, plan.ExcludedCount)
	}
	if plan.SourceTreeDigestSHA256 == "" || plan.HonestyNotice == "" {
		t.Fatalf("expected digest and honesty notice in plan: %+v", plan)
	}
	if plan.Files == nil || plan.Warnings == nil {
		t.Fatalf("expected non-nil slices in ProtectionPlanResult")
	}
	planRaw, err := json.Marshal(plan)
	if err != nil {
		t.Fatalf("marshal plan: %v", err)
	}
	if strings.Contains(string(planRaw), `"files":null`) || strings.Contains(string(planRaw), `"warnings":null`) {
		t.Fatalf("ProtectionPlanResult marshaled null slice: %s", string(planRaw))
	}
	assertFilesUnchanged(t, srcDir, origHashes)

	// 3. Negative ExecuteProtection checks
	if _, err := desktop.ExecuteProtection(ProtectionExecuteRequest{
		SourcePath: srcDir,
		OutputDir:  filepath.Join(srcDir, "nested-out"),
		Engine:     "sealed-envelope",
		ProductID:  "acme-live-app",
	}); err == nil {
		t.Fatalf("expected ExecuteProtection to reject overlapping OutputDir inside SourcePath")
	}
	if _, err := desktop.ExecuteProtection(ProtectionExecuteRequest{
		SourcePath:    srcDir,
		OutputDir:     filepath.Join(dataDir, "bad-php-out"),
		Engine:        "sealed-envelope",
		ProductID:     "acme-live-app",
		RunLiveTest:   true,
		PHPBinaryPath: "php; whoami",
	}); err == nil {
		t.Fatalf("expected ExecuteProtection to reject shell metacharacters in PHPBinaryPath")
	}
	if _, err := desktop.ExecuteProtection(ProtectionExecuteRequest{
		SourcePath: srcDir,
		OutputDir:  filepath.Join(dataDir, "vendor-missing"),
		Engine:     "phpcube",
		ProductID:  "acme-live-app",
	}); err == nil {
		t.Fatalf("expected ExecuteProtection for phpcube without licensed binary to fail closed")
	}

	// 4. Valid ExecuteProtection with sealed-envelope + AI directives + verified ZIP + live PHP validation
	outDir := filepath.Join(dataDir, "protected-out")
	zipPath := filepath.Join(dataDir, "protected-out.zip")
	hasPHP := hostHasPHPWithCrypto(t)

	execRes, err := desktop.ExecuteProtection(ProtectionExecuteRequest{
		SourcePath:         srcDir,
		OutputDir:          outDir,
		ZipOutputPath:      zipPath,
		InputMode:          "directory",
		Engine:             "sealed-envelope",
		ProductID:          "acme-live-app",
		ProtectRoutes:      false,
		AttachAIDirectives: true,
		RunLiveTest:        hasPHP,
		LiveEntryRelPath:   "public/index.php",
		RunHTTPTest:        hasPHP,
		PHPBinaryPath:      "php",
	})
	if err != nil {
		t.Fatalf("ExecuteProtection: %v", err)
	}
	if !execRes.SourceUnchanged || !execRes.ManifestVerified || !execRes.ZipVerified || execRes.ZipSHA256 == "" {
		t.Fatalf("unexpected ExecuteProtection verification flags: %+v", execRes)
	}
	if execRes.ProtectedCount != 2 || execRes.AntiNullErrorCount != 0 || !execRes.AIDirectivesAttached || execRes.GeneratedCount < 2 {
		t.Fatalf("unexpected ExecuteProtection counts: %+v", execRes)
	}
	if execRes.Files == nil || execRes.Warnings == nil {
		t.Fatalf("expected non-nil slices in ProtectionExecuteResult")
	}
	assertFilesUnchanged(t, srcDir, origHashes)

	// Confirm zero plaintext secret tokens in protected files on disk
	sealedGate, err := os.ReadFile(filepath.Join(outDir, "app", "Domain", "PolicyGate.php"))
	if err != nil {
		t.Fatalf("read sealed PolicyGate.php: %v", err)
	}
	if strings.Contains(string(sealedGate), "ACME_SECRET_GATE_POLICY_TOKEN") {
		t.Fatalf("plaintext business logic leaked into sealed PolicyGate.php")
	}

	// Confirm marshaled JSON contains expected camelCase keys and zero null slices
	execRaw, err := json.Marshal(execRes)
	if err != nil {
		t.Fatalf("marshal ProtectionExecuteResult: %v", err)
	}
	if strings.Contains(string(execRaw), `"files":null`) || strings.Contains(string(execRaw), `"warnings":null`) || strings.Contains(string(execRaw), `"tamperTests":null`) {
		t.Fatalf("ProtectionExecuteResult marshaled null slice: %s", string(execRaw))
	}

	// Confirm live PHP validation results if host PHP with openssl+sodium is present
	if hasPHP {
		if execRes.LiveValidation == nil || !execRes.LiveValidation.Executed || !execRes.LiveValidation.AllPassed {
			t.Fatalf("expected live PHP validation to execute and pass, got: %+v", execRes.LiveValidation)
		}
		if !execRes.LiveValidation.CLISuccess || !execRes.LiveValidation.HTTPSuccess || execRes.LiveValidation.HTTPStatus != 200 {
			t.Fatalf("expected CLI and HTTP 200 success: %+v", execRes.LiveValidation)
		}
		if execRes.LiveValidation.WebSAPIStatus != "Unknown" {
			t.Fatalf("WebSAPIStatus must remain Unknown, got %q", execRes.LiveValidation.WebSAPIStatus)
		}
		if len(execRes.LiveValidation.TamperTests) != 4 {
			t.Fatalf("expected 4 tamper tests, got %d", len(execRes.LiveValidation.TamperTests))
		}
		for _, tt := range execRes.LiveValidation.TamperTests {
			if !tt.Passed {
				t.Fatalf("tamper test %q failed: %+v", tt.Name, tt)
			}
		}

		// 5. RunLivePHPValidation against cached outputDir in same session
		reval, err := desktop.RunLivePHPValidation(LivePHPValidationRequest{
			OutputDir:     outDir,
			EntryRelPath:  "public/index.php",
			PHPBinaryPath: "php",
			RunHTTPTest:   true,
			ProductID:     "acme-live-app",
		})
		if err != nil {
			t.Fatalf("RunLivePHPValidation cached: %v", err)
		}
		if !reval.Executed || !reval.AllPassed || len(reval.TamperTests) != 4 {
			t.Fatalf("expected cached RunLivePHPValidation to pass, got %+v", reval)
		}
	}

	// 6. RunLivePHPValidation against an uncached directory MUST return actionable Executed=false without fabricating pass!
	uncachedDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(uncachedDir, "index.php"), []byte("<?php echo 'x';\n"), 0o644); err != nil {
		t.Fatalf("write uncached index.php: %v", err)
	}
	uncachedRes, err := desktop.RunLivePHPValidation(LivePHPValidationRequest{
		OutputDir:     uncachedDir,
		EntryRelPath:  "index.php",
		PHPBinaryPath: "php",
		RunHTTPTest:   false,
	})
	if err != nil {
		t.Fatalf("RunLivePHPValidation uncached returned unexpected error: %v", err)
	}
	if uncachedRes.Executed || uncachedRes.AllPassed || uncachedRes.SkippedReason == "" || uncachedRes.TamperTests == nil {
		t.Fatalf("expected honest Executed=false skipped result for uncached dir, got %+v", uncachedRes)
	}
}

func TestDesktopAppExecuteProtectionZIPToZIP(t *testing.T) {
	desktop, dataDir := newTestDesktopApp(t)
	srcDir, _ := createRunnableLaravelFixture(t)

	// Build a real verified input ZIP archive
	inputZIP := filepath.Join(dataDir, "source-input.zip")
	pkgRes, err := archive.CreateAndVerifyZIP(context.Background(), srcDir, inputZIP, archive.DefaultLimits())
	if err != nil || !pkgRes.Verified {
		t.Fatalf("CreateAndVerifyZIP input: res=%+v err=%v", pkgRes, err)
	}

	// PlanProtection in zip mode
	zipPlan, err := desktop.PlanProtection(ProtectionPlanRequest{
		SourcePath: inputZIP,
		InputMode:  "zip",
		Engine:     "sealed-envelope",
		ProductID:  "acme-zip-product",
	})
	if err != nil {
		t.Fatalf("PlanProtection zip: %v", err)
	}
	if zipPlan.ProtectedCount != 2 || zipPlan.InputMode != "zip" {
		t.Fatalf("unexpected zip plan: %+v", zipPlan)
	}

	// ExecuteProtection ZIP -> isolated dir + verified ZIP output
	outDir := filepath.Join(dataDir, "zip-out-dir")
	outputZIP := filepath.Join(dataDir, "protected-output.zip")
	hasPHP := hostHasPHPWithCrypto(t)

	res, err := desktop.ExecuteProtection(ProtectionExecuteRequest{
		SourcePath:         inputZIP,
		OutputDir:          outDir,
		ZipOutputPath:      outputZIP,
		InputMode:          "zip",
		Engine:             "sealed-envelope",
		ProductID:          "acme-zip-product",
		AttachAIDirectives: true,
		RunLiveTest:        hasPHP,
		LiveEntryRelPath:   "public/index.php",
		RunHTTPTest:        hasPHP,
		PHPBinaryPath:      "php",
	})
	if err != nil {
		t.Fatalf("ExecuteProtection zip->zip: %v", err)
	}
	if !res.SourceUnchanged || !res.ZipVerified || res.ZipSHA256 == "" || !res.ManifestVerified || res.AntiNullErrorCount != 0 {
		t.Fatalf("unexpected zip->zip execute result: %+v", res)
	}

	// Verify input ZIP was byte-for-byte untouched
	rawInputAfter, err := os.ReadFile(inputZIP)
	if err != nil {
		t.Fatalf("read input zip after build: %v", err)
	}
	sumAfter := sha256.Sum256(rawInputAfter)
	if hex.EncodeToString(sumAfter[:]) != pkgRes.ArchiveSHA256 {
		t.Fatalf("input ZIP mutated during protection build")
	}

	// Safely extract the output ZIP and confirm protected artifacts & AI directives exist
	verifyExtractDir := filepath.Join(dataDir, "verify-extract")
	extRes, err := archive.SafeExtract(context.Background(), outputZIP, verifyExtractDir, archive.DefaultLimits())
	if err != nil {
		t.Fatalf("SafeExtract output ZIP: %v", err)
	}
	foundBootstrap := false
	foundRobots := false
	for _, f := range extRes.Files {
		if f.RelPath == "wallphp_runtime_bootstrap.php" {
			foundBootstrap = true
		}
		if f.RelPath == "robots.txt" {
			foundRobots = true
		}
	}
	if !foundBootstrap || !foundRobots {
		t.Fatalf("output ZIP missing expected artifacts (bootstrap=%t robots=%t)", foundBootstrap, foundRobots)
	}

	if hasPHP && (res.LiveValidation == nil || !res.LiveValidation.Executed || !res.LiveValidation.AllPassed) {
		t.Fatalf("expected zip->zip live PHP validation to pass, got: %+v", res.LiveValidation)
	}
}

func TestDesktopAppRunLiveProtectionDemo(t *testing.T) {
	desktop, _ := newTestDesktopApp(t)

	res, err := desktop.RunLiveProtectionDemo()
	if err != nil {
		t.Fatalf("RunLiveProtectionDemo: %v", err)
	}
	if res.Engine != "sealed-envelope" || res.ProductID != "wallphp-live-demo" {
		t.Fatalf("unexpected demo metadata: engine=%s product=%s", res.Engine, res.ProductID)
	}
	if !res.SourceUnchanged || !res.ManifestVerified || !res.ZipVerified || res.ZipSHA256 == "" {
		t.Fatalf("unexpected demo integrity flags: %+v", res)
	}
	if res.ProtectedCount != 2 || res.ExcludedCount < 1 || res.AntiNullErrorCount != 0 || !res.AIDirectivesAttached {
		t.Fatalf("unexpected demo counts: protected=%d readable=%d excluded=%d generated=%d antiNull=%d",
			res.ProtectedCount, res.ReadableCount, res.ExcludedCount, res.GeneratedCount, res.AntiNullErrorCount)
	}
	if res.HonestyNotice == "" || res.Files == nil || res.Warnings == nil {
		t.Fatalf("demo missing honesty notice or non-nil slices")
	}

	// Verify temporary demo workspace was cleaned up on return
	if _, statErr := os.Stat(res.OutputDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected demo temp outputDir %q to be cleaned up, statErr=%v", res.OutputDir, statErr)
	}
	if _, statErr := os.Stat(res.ZipOutputPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected demo temp zip %q to be cleaned up, statErr=%v", res.ZipOutputPath, statErr)
	}

	if hostHasPHPWithCrypto(t) {
		if res.LiveValidation == nil || !res.LiveValidation.Executed || !res.LiveValidation.AllPassed {
			t.Fatalf("expected live demo PHP validation to pass completely, got: %+v", res.LiveValidation)
		}
		if !res.LiveValidation.ZeroPlaintextPass || !res.LiveValidation.CLISuccess || res.LiveValidation.CLIExitCode != 0 {
			t.Fatalf("expected CLI and zero-plaintext pass: %+v", res.LiveValidation)
		}
		if !res.LiveValidation.HTTPTested || !res.LiveValidation.HTTPSuccess || res.LiveValidation.HTTPStatus != 200 {
			t.Fatalf("expected live HTTP 200 pass: %+v", res.LiveValidation)
		}
		if res.LiveValidation.WebSAPIStatus != "Unknown" {
			t.Fatalf("expected WebSAPIStatus=Unknown, got %q", res.LiveValidation.WebSAPIStatus)
		}
		if !strings.Contains(res.LiveValidation.CLIOutput, `"invoice_cents":11880`) {
			t.Fatalf("expected computed invoice JSON in CLIOutput, got: %s", res.LiveValidation.CLIOutput)
		}
		if !strings.Contains(res.LiveValidation.HTTPOutput, `"invoice_cents":11880`) {
			t.Fatalf("expected computed invoice JSON in HTTPOutput, got: %s", res.LiveValidation.HTTPOutput)
		}
		if len(res.LiveValidation.TamperTests) != 4 {
			t.Fatalf("expected 4 anti-tamper tests, got %d", len(res.LiveValidation.TamperTests))
		}
		for _, tt := range res.LiveValidation.TamperTests {
			if !tt.Passed || tt.ExitCode == 0 {
				t.Fatalf("expected tamper test %q to pass fail-closed, got %+v", tt.Name, tt)
			}
		}
	}
}

type stubVendorEncoder struct {
	name   string
	called bool
}

func (s *stubVendorEncoder) Name() string { return s.name }

func (s *stubVendorEncoder) DetectInstallation(_ context.Context) (vendoradapter.InstallationInfo, error) {
	return vendoradapter.InstallationInfo{Vendor: s.name, Status: vendoradapter.StatusVendorStated}, nil
}

func (s *stubVendorEncoder) GetCapabilities() vendoradapter.Capabilities {
	return vendoradapter.Capabilities{Vendor: s.name, Product: s.name}
}

func (s *stubVendorEncoder) Preflight(_ context.Context, target vendoradapter.TargetEnvironment) (vendoradapter.PreflightReport, error) {
	return vendoradapter.PreflightReport{Vendor: s.name, ReadOnly: true, OverallStatus: vendoradapter.StatusVendorStated, Target: target}, nil
}

func (s *stubVendorEncoder) BuildArguments(_ vendoradapter.EncodeRequest) (string, []string, string, error) {
	return s.name, []string{}, s.name, nil
}

func (s *stubVendorEncoder) Encode(_ context.Context, req vendoradapter.EncodeRequest) (vendoradapter.EncodeResult, error) {
	s.called = true
	for _, rel := range req.ProtectedRelPaths {
		dst := filepath.Join(req.OutputDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return vendoradapter.EncodeResult{}, err
		}
		if err := os.WriteFile(dst, []byte("<?php // vendor-encoded stub\n"), 0o644); err != nil {
			return vendoradapter.EncodeResult{}, err
		}
	}
	return vendoradapter.EncodeResult{
		Engine:         s.name,
		CommandSummary: s.name + " --version 2.0",
		OutputDir:      req.OutputDir,
		ProtectedCount: len(req.ProtectedRelPaths),
		Status:         vendoradapter.StatusVendorStated,
	}, nil
}

func TestDesktopAppSingleFileAndVendorBridge(t *testing.T) {
	stubCube := &stubVendorEncoder{name: "phpcube"}
	stubIon := &stubVendorEncoder{name: "ioncube"}
	desktop, dataDir := newTestDesktopApp(t, WithVendorAdapters(stubCube, stubIon))

	// 1. single_file mode PlanProtection + ExecuteProtection
	singleSrcDir := t.TempDir()
	singleFile := filepath.Join(singleSrcDir, "Service.php")
	if err := os.WriteFile(singleFile, []byte("<?php\nreturn 'single-ok';\n"), 0o644); err != nil {
		t.Fatalf("write single file: %v", err)
	}
	plan, err := desktop.PlanProtection(ProtectionPlanRequest{
		SourcePath: singleFile,
		InputMode:  "single_file",
		Engine:     "sealed-envelope",
		ProductID:  "single-prod",
	})
	if err != nil || plan.ProtectedCount != 1 || plan.InputMode != "single_file" {
		t.Fatalf("PlanProtection single_file failed: plan=%+v err=%v", plan, err)
	}

	singleOut := filepath.Join(dataDir, "single-out")
	execRes, err := desktop.ExecuteProtection(ProtectionExecuteRequest{
		SourcePath: singleFile,
		OutputDir:  singleOut,
		InputMode:  "single_file",
		Engine:     "sealed-envelope",
		ProductID:  "single-prod",
	})
	if err != nil || !execRes.SourceUnchanged || !execRes.ManifestVerified || execRes.ProtectedCount != 1 {
		t.Fatalf("ExecuteProtection single_file failed: res=%+v err=%v", execRes, err)
	}

	// Verify SQLite DB does NOT contain raw AES key or Ed25519 private key strings
	sqliteBytes, err := os.ReadFile(desktop.cfg.SQLitePath)
	if err != nil {
		t.Fatalf("read sqlite file: %v", err)
	}
	if strings.Contains(string(sqliteBytes), "WALLPHP_ENVELOPE_KEY") || strings.Contains(string(sqliteBytes), "BEGIN PRIVATE KEY") {
		t.Fatalf("secret key material leaked into local SQLite database")
	}

	// 2. Vendor adapter bridge wiring via stubVendorEncoder (phpcube)
	srcDir, origHashes := createRunnableLaravelFixture(t)
	vendorOut := filepath.Join(dataDir, "vendor-bridge-out")
	vendorRes, err := desktop.ExecuteProtection(ProtectionExecuteRequest{
		SourcePath:  srcDir,
		OutputDir:   vendorOut,
		InputMode:   "directory",
		Engine:      "phpcube",
		ProductID:   "vendor-test",
		RunLiveTest: true,
	})
	if err != nil {
		t.Fatalf("ExecuteProtection vendor bridge: %v", err)
	}
	if !stubCube.called || !vendorRes.SourceUnchanged || !vendorRes.ManifestVerified || vendorRes.ProtectedCount != 2 {
		t.Fatalf("unexpected vendor bridge result: called=%t res=%+v", stubCube.called, vendorRes)
	}
	if vendorRes.LiveValidation == nil || vendorRes.LiveValidation.Executed || vendorRes.LiveValidation.AllPassed || vendorRes.LiveValidation.SkippedReason == "" {
		t.Fatalf("expected honest skipped live validation for vendor engine, got: %+v", vendorRes.LiveValidation)
	}
	assertFilesUnchanged(t, srcDir, origHashes)
}

func assertJSONHasExactKeysAndNoNullSlices(t *testing.T, label string, v any, requiredKeys []string) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal %s: %v", label, err)
	}
	if strings.Contains(string(raw), ":null") {
		t.Fatalf("%s marshaled unexpected null value in JSON: %s", label, string(raw))
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal %s map: %v", label, err)
	}
	for _, k := range requiredKeys {
		if _, ok := m[k]; !ok {
			t.Fatalf("%s JSON missing expected camelCase key %q (payload=%s)", label, k, string(raw))
		}
	}
	return raw
}

func TestDesktopAppPlanAndGenerateLaravelEndToEnd(t *testing.T) {
	desktop, dataDir := newTestDesktopApp(t)

	baseReq := LaravelGenerateRequest{
		AppName:             "WALLPHP Commerce Vault",
		VendorName:          "wallphp",
		PackageSlug:         "commerce-vault",
		DomainEntity:        "LicenseOrder",
		PHPConstraint:       "^8.3",
		LaravelConstraint:   "^13.0",
		ScaffoldMode:        "blueprint",
		LayerProfile:        "enterprise",
		IncludeAPI:          true,
		IncludeAuthPolicies: true,
		IncludeQueuesEvents: true,
		IncludeAIDirectives: true,
		IncludeNginxConfig:  true,
		OutputDir:           "",
		RegisterProject:     true,
	}

	// 1. Negative PlanLaravelGeneration cases
	negPlanCases := []struct {
		name string
		mod  func(*LaravelGenerateRequest)
	}{
		{"invalid_domain_entity", func(r *LaravelGenerateRequest) { r.DomainEntity = "bad_entity" }},
		{"reserved_php_entity", func(r *LaravelGenerateRequest) { r.DomainEntity = "Class" }},
		{"invalid_vendor_name", func(r *LaravelGenerateRequest) { r.VendorName = "BAD_VENDOR!" }},
		{"unsupported_mode", func(r *LaravelGenerateRequest) { r.ScaffoldMode = "docker_magic" }},
		{"unsupported_profile", func(r *LaravelGenerateRequest) { r.LayerProfile = "omega" }},
		{"traversal_slash_out", func(r *LaravelGenerateRequest) { r.OutputDir = "/tmp/ok/../../escape" }},
		{"traversal_backslash_out", func(r *LaravelGenerateRequest) { r.OutputDir = `C:\tmp\..\escape` }},
		{"nul_byte_out", func(r *LaravelGenerateRequest) { r.OutputDir = "/tmp/bad\x00out" }},
	}
	for _, tc := range negPlanCases {
		t.Run("plan_reject_"+tc.name, func(t *testing.T) {
			bad := baseReq
			tc.mod(&bad)
			if _, err := desktop.PlanLaravelGeneration(bad); err == nil {
				t.Fatalf("expected PlanLaravelGeneration to reject %s", tc.name)
			}
		})
	}

	// 2. Positive read-only PlanLaravelGeneration
	plan, err := desktop.PlanLaravelGeneration(baseReq)
	if err != nil {
		t.Fatalf("PlanLaravelGeneration: %v", err)
	}
	if plan.ComposerPackageName != "wallphp/commerce-vault" || plan.QualityLabel != "Planned" {
		t.Fatalf("unexpected plan header: %+v", plan)
	}
	if len(plan.Layers) != 14 {
		t.Fatalf("expected 14 architectural layers, got %d", len(plan.Layers))
	}
	requiredExts := 0
	for _, ec := range plan.ExtensionChecks {
		if ec.Required {
			requiredExts++
		}
	}
	if requiredExts != 13 {
		t.Fatalf("expected 13 required Laravel 13 extensions, got %d", requiredExts)
	}
	if plan.ProtectedTargetCount == 0 || plan.ReadableTargetCount == 0 || len(plan.PlannedFiles) == 0 || plan.HonestQualityNotice == "" {
		t.Fatalf("unexpected plan counts/notice: %+v", plan)
	}
	assertJSONHasExactKeysAndNoNullSlices(t, "LaravelPlanResponse", plan, []string{
		"plannedAt", "composerPackageName", "qualityLabel", "phpCliVersion", "phpCompatible",
		"composerAvailable", "composerVersion", "allLaravel13ExtsOk", "extensionChecks",
		"layers", "plannedFiles", "protectedTargetCount", "readableTargetCount",
		"warnings", "honestQualityNotice",
	})

	// 3. Negative GenerateLaravelApp cases
	existingProjDir, _ := createSampleLaravelFixture(t)
	if _, err := desktop.AddProject(AddProjectRequest{Name: "Existing", RootPath: existingProjDir}); err != nil {
		t.Fatalf("register existing project: %v", err)
	}
	nonEmptyDir := filepath.Join(dataDir, "non-empty-gen")
	if err := os.MkdirAll(nonEmptyDir, 0o755); err != nil {
		t.Fatalf("mkdir nonEmptyDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nonEmptyDir, "keep.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatalf("write keep.txt: %v", err)
	}

	negGenCases := []struct {
		name   string
		outDir string
	}{
		{"empty_output_dir", ""},
		{"traversal_slash", dataDir + "/../escape-gen"},
		{"traversal_backslash", `foo\..\bar`},
		{"nul_byte", filepath.Join(dataDir, "bad\x00dir")},
		{"inside_registered_project", filepath.Join(existingProjDir, "nested-gen")},
		{"non_empty_existing_dir", nonEmptyDir},
	}
	for _, tc := range negGenCases {
		t.Run("generate_reject_"+tc.name, func(t *testing.T) {
			bad := baseReq
			bad.OutputDir = tc.outDir
			if _, err := desktop.GenerateLaravelApp(bad); err == nil {
				t.Fatalf("expected GenerateLaravelApp to reject %s (%q)", tc.name, tc.outDir)
			}
		})
	}

	// 4. Positive GenerateLaravelApp with auto-registration
	genOutDir := filepath.Join(dataDir, "generated-commerce-vault")
	genReq := baseReq
	genReq.OutputDir = genOutDir
	genRes, err := desktop.GenerateLaravelApp(genReq)
	if err != nil {
		t.Fatalf("GenerateLaravelApp: %v", err)
	}
	if genRes.ScaffoldModeUsed != "blueprint" || genRes.QualityLabel != "Scaffolded" {
		t.Fatalf("unexpected generation mode/quality: mode=%s quality=%s", genRes.ScaffoldModeUsed, genRes.QualityLabel)
	}
	if genRes.FilesWrittenCount != len(genRes.FilesWritten) || genRes.FilesWrittenCount < 25 {
		t.Fatalf("unexpected filesWrittenCount=%d len=%d", genRes.FilesWrittenCount, len(genRes.FilesWritten))
	}
	if genRes.ProjectTreeSHA256 == "" || !genRes.AIDirectivesAttached {
		t.Fatalf("expected project tree sha256 and AI directives attached: %+v", genRes)
	}
	if !genRes.SecurityAudit.Passed || genRes.SecurityAudit.ErrorCount != 0 || !genRes.SecurityAudit.AIDirectivesPresent {
		t.Fatalf("expected clean security audit on generated app: %+v", genRes.SecurityAudit)
	}
	if genRes.RegisteredProjectID == "" {
		t.Fatalf("expected RegisteredProjectID when RegisterProject=true")
	}
	assertJSONHasExactKeysAndNoNullSlices(t, "LaravelGenerateResponse", genRes, []string{
		"generatedAt", "outputDir", "scaffoldModeUsed", "laravelVersion", "qualityLabel",
		"filesWrittenCount", "filesWritten", "projectTreeSha256", "aiDirectivesAttached",
		"registeredProjectId", "securityAudit", "plan", "warnings", "honestQualityNotice",
	})

	// Confirm project was registered read-only as Laravel stack
	projects, err := desktop.ListProjects()
	if err != nil {
		t.Fatalf("ListProjects: %v", err)
	}
	foundReg := false
	for _, p := range projects {
		if p.ID == genRes.RegisteredProjectID {
			foundReg = true
			if p.Stack != "Laravel" || !p.ReadOnlyLocked {
				t.Fatalf("unexpected registered generated project metadata: %+v", p)
			}
		}
	}
	if !foundReg {
		t.Fatalf("registered project ID %q not found in ListProjects", genRes.RegisteredProjectID)
	}
}

func TestDesktopAppAuditLaravelSecurityPositiveAndNegative(t *testing.T) {
	desktop, dataDir := newTestDesktopApp(t)

	// Negative path validation cases
	symTarget := filepath.Join(dataDir, "sym-audit-target")
	realTarget := t.TempDir()
	if err := os.Symlink(realTarget, symTarget); err != nil {
		t.Fatalf("create symlink: %v", err)
	}
	for _, tc := range []struct {
		name string
		path string
	}{
		{"empty", ""},
		{"traversal_slash", dataDir + "/../escape"},
		{"traversal_backslash", `a\..\b`},
		{"nul_byte", "/tmp/bad\x00target"},
		{"nonexistent", filepath.Join(dataDir, "does-not-exist")},
		{"symlink_root", symTarget},
	} {
		t.Run("audit_reject_"+tc.name, func(t *testing.T) {
			if _, err := desktop.AuditLaravelSecurity(LaravelSecurityAuditRequest{TargetPath: tc.path}); err == nil {
				t.Fatalf("expected AuditLaravelSecurity to reject %s (%q)", tc.name, tc.path)
			}
		})
	}

	// Generate clean blueprint app and audit it read-only
	cleanDir := filepath.Join(dataDir, "audit-clean-laravel")
	genRes, err := desktop.GenerateLaravelApp(LaravelGenerateRequest{
		AppName:             "Audit Clean Vault",
		VendorName:          "wallphp",
		PackageSlug:         "audit-clean",
		DomainEntity:        "LicenseOrder",
		PHPConstraint:       "^8.3",
		LaravelConstraint:   "^13.0",
		ScaffoldMode:        "blueprint",
		LayerProfile:        "enterprise",
		IncludeAPI:          true,
		IncludeAuthPolicies: true,
		IncludeQueuesEvents: true,
		IncludeAIDirectives: true,
		IncludeNginxConfig:  true,
		OutputDir:           cleanDir,
		RegisterProject:     false,
	})
	if err != nil {
		t.Fatalf("GenerateLaravelApp clean: %v", err)
	}

	cleanAudit, err := desktop.AuditLaravelSecurity(LaravelSecurityAuditRequest{TargetPath: cleanDir})
	if err != nil {
		t.Fatalf("AuditLaravelSecurity clean: %v", err)
	}
	if !cleanAudit.Passed || cleanAudit.ErrorCount != 0 || !cleanAudit.AIDirectivesPresent || cleanAudit.Score < 95 {
		t.Fatalf("expected clean Laravel audit pass, got: %+v", cleanAudit)
	}
	if len(cleanAudit.RulesEvaluated) != 18 {
		t.Fatalf("expected 18 rules evaluated (LSG-001..LSG-012 + AN-001..AN-006), got %d", len(cleanAudit.RulesEvaluated))
	}
	assertJSONHasExactKeysAndNoNullSlices(t, "LaravelSecurityAuditResponse", cleanAudit, []string{
		"auditedAt", "targetPath", "passed", "score", "filesScanned",
		"errorCount", "warningCount", "rulesEvaluated", "findings",
		"aiDirectivesPresent", "honestLimitsNotice",
	})

	// Create intentionally insecure Laravel fixture and verify blocking findings
	insecureDir := t.TempDir()
	insecureFiles := map[string]string{
		".env":                        "APP_DEBUG=true\nAPP_KEY=base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
		"config/app.php":              "<?php\nreturn ['debug' => true];\n",
		"app/Models/Order.php":        "<?php\nclass Order { protected $guarded = []; }\n",
		"app/Repositories/Q.php":      "<?php\nclass Q { public function f($id) { return DB::raw(\"SELECT * FROM t WHERE id = $id\"); } }\n",
		"resources/views/x.blade.php": "<div>{!! $userInput !!}</div>\n",
	}
	for rel, content := range insecureFiles {
		full := filepath.Join(insecureDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	badAudit, err := desktop.AuditLaravelSecurity(LaravelSecurityAuditRequest{TargetPath: insecureDir})
	if err != nil {
		t.Fatalf("AuditLaravelSecurity insecure: %v", err)
	}
	if badAudit.Passed || badAudit.ErrorCount < 4 {
		t.Fatalf("expected insecure Laravel fixture to fail closed with >=4 errors, got: %+v", badAudit)
	}
	seenRules := make(map[string]bool)
	for _, f := range badAudit.Findings {
		seenRules[f.RuleID] = true
	}
	for _, wantRule := range []string{"LSG-001", "LSG-002", "LSG-003", "LSG-004", "LSG-005"} {
		if !seenRules[wantRule] {
			t.Fatalf("expected rule %s in insecure audit findings, got: %+v", wantRule, badAudit.Findings)
		}
	}
	if genRes.ProjectTreeSHA256 == "" {
		t.Fatalf("unexpected empty tree hash")
	}
}

func TestDesktopAppRunLiveLaravelProtectionDemo(t *testing.T) {
	desktop, _ := newTestDesktopApp(t)

	// 1. Negative validation cases
	if _, err := desktop.RunLiveLaravelProtectionDemo(LiveLaravelDemoRequest{DomainEntity: "123bad"}); err == nil {
		t.Fatalf("expected error on invalid domainEntity")
	}
	if _, err := desktop.RunLiveLaravelProtectionDemo(LiveLaravelDemoRequest{ScaffoldMode: "custom_mode"}); err == nil {
		t.Fatalf("expected error on unsupported scaffoldMode")
	}
	if _, err := desktop.RunLiveLaravelProtectionDemo(LiveLaravelDemoRequest{LayerProfile: "ultra"}); err == nil {
		t.Fatalf("expected error on unsupported layerProfile")
	}

	// 2. Positive default blueprint demo (RunHTTPTest nil -> defaults to true)
	res, err := desktop.RunLiveLaravelProtectionDemo(LiveLaravelDemoRequest{})
	if err != nil {
		t.Fatalf("RunLiveLaravelProtectionDemo default: %v", err)
	}
	if res.ScaffoldMode != "blueprint" || !res.SourceUnchanged || !res.ZeroPlaintextPass || !res.ManifestVerified {
		t.Fatalf("unexpected live laravel demo core flags: %+v", res)
	}
	if !res.SecurityAudit.Passed || res.SecurityAudit.ErrorCount != 0 {
		t.Fatalf("expected clean security audit in live demo: %+v", res.SecurityAudit)
	}
	if len(res.ProtectedBusinessFiles) == 0 || len(res.PreservedLaravelEntrypoints) == 0 {
		t.Fatalf("expected protected business files and preserved Laravel entrypoints: protected=%v preserved=%v",
			res.ProtectedBusinessFiles, res.PreservedLaravelEntrypoints)
	}
	if res.HonestQualityNotice == "" || res.HonestProtectionBoundary == "" {
		t.Fatalf("expected non-empty honest notices in live laravel demo response")
	}

	raw := assertJSONHasExactKeysAndNoNullSlices(t, "LiveLaravelDemoResponse", res, []string{
		"validatedAt", "hostOs", "hostArch", "phpVersion", "laravelVersion", "scaffoldMode",
		"vendorInstalled", "qualityLabel", "passed", "sourceUnchanged", "zeroPlaintextPass",
		"manifestVerified", "securityAudit", "nativeGateSteps", "protectedBusinessFiles",
		"preservedLaravelEntrypoints", "protectedCliSteps", "protectedHttpProbes",
		"tamperChecks", "allTamperChecksPassed", "strictRuntimeRejectedXdebug",
		"warnings", "honestQualityNotice", "honestProtectionBoundary",
	})
	if strings.Contains(string(raw), "WALLPHP_ENVELOPE_KEY=") || strings.Contains(string(raw), "BEGIN PRIVATE KEY") {
		t.Fatalf("secret key material leaked into LiveLaravelDemoResponse JSON")
	}
	sqliteBytes, err := os.ReadFile(desktop.cfg.SQLitePath)
	if err != nil {
		t.Fatalf("read sqlite file: %v", err)
	}
	if strings.Contains(string(sqliteBytes), "WALLPHP_ENVELOPE_KEY") || strings.Contains(string(sqliteBytes), "BEGIN PRIVATE KEY") {
		t.Fatalf("secret key material leaked into SQLite database")
	}

	if hostHasPHPWithCrypto(t) {
		if !res.Passed || res.QualityLabel != "Deployment-validated" {
			t.Fatalf("expected live laravel demo Passed=true and QualityLabel=Deployment-validated, got passed=%t quality=%q warnings=%v",
				res.Passed, res.QualityLabel, res.Warnings)
		}
		if !res.AllTamperChecksPassed || len(res.TamperChecks) != 4 {
			t.Fatalf("expected 4/4 tamper checks passed, got all=%t len=%d", res.AllTamperChecksPassed, len(res.TamperChecks))
		}
		if len(res.ProtectedHTTPProbes) != 3 {
			t.Fatalf("expected 3 live HTTP probes when RunHTTPTest defaults true, got %d", len(res.ProtectedHTTPProbes))
		}
		for _, p := range res.ProtectedHTTPProbes {
			if !p.Passed || p.StatusCode != 200 || !p.SecurityHeadersOK || !p.AIDirectiveHeaders {
				t.Fatalf("HTTP probe %s %s did not fully pass: %+v", p.Method, p.Path, p)
			}
		}
		if len(res.NativeGateSteps) == 0 || len(res.ProtectedCLISteps) == 0 {
			t.Fatalf("expected non-empty nativeGateSteps and protectedCliSteps")
		}
	}

	// 3. Explicit RunHTTPTest=false skips HTTP probes cleanly
	noHTTP := false
	resNoHTTP, err := desktop.RunLiveLaravelProtectionDemo(LiveLaravelDemoRequest{
		AppName:      "No HTTP Vault",
		DomainEntity: "SeatVoucher",
		ScaffoldMode: "blueprint",
		LayerProfile: "standard",
		RunHTTPTest:  &noHTTP,
	})
	if err != nil {
		t.Fatalf("RunLiveLaravelProtectionDemo no-http: %v", err)
	}
	if len(resNoHTTP.ProtectedHTTPProbes) != 0 {
		t.Fatalf("expected 0 HTTP probes when RunHTTPTest=false, got %d", len(resNoHTTP.ProtectedHTTPProbes))
	}
	if hostHasPHPWithCrypto(t) && !resNoHTTP.Passed {
		t.Fatalf("expected no-http live demo to pass, got warnings=%v", resNoHTTP.Warnings)
	}
}
