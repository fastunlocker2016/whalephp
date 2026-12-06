package codegen

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/protection"
	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
)

func missingHostPHPExtensions(t *testing.T, phpBin string, required ...string) []string {
	t.Helper()
	fp, err := runtimephp.NewInspector().Inspect(context.Background(), phpBin)
	if err != nil {
		return required
	}
	loaded := make(map[string]bool, len(fp.CLI.LoadedModules))
	for _, m := range fp.CLI.LoadedModules {
		loaded[strings.ToLower(strings.TrimSpace(m))] = true
	}
	var missing []string
	for _, ext := range required {
		if !loaded[strings.ToLower(ext)] {
			missing = append(missing, ext)
		}
	}
	return missing
}

func TestBlueprintNativeGatesAndLiveProtectedLaravelValidation(t *testing.T) {
	phpBin := ResolvePHPBinary("")
	if phpBin == "" {
		t.Skip("PHP CLI binary not available on PATH; skipping live blueprint validation test")
	}
	if missing := missingHostPHPExtensions(t, phpBin, "pdo_sqlite", "openssl", "sodium"); len(missing) > 0 {
		t.Skipf("PHP CLI %s missing required extensions %v for live encrypted Laravel validation", phpBin, missing)
	}

	ctx := context.Background()
	fixedTime := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)
	clk := clock.FixedClock{Current: fixedTime}

	root := t.TempDir()
	projectDir := filepath.Join(root, "src-laravel-blueprint")
	protectedDir := filepath.Join(root, "out-laravel-protected")

	spec := DefaultLaravelSpec(projectDir)
	spec.ScaffoldMode = ScaffoldModeBlueprint
	spec.LayerProfile = LayerProfileEnterprise

	genRes, err := GenerateLaravelProjectWithClock(ctx, spec, clk)
	if err != nil {
		t.Fatalf("GenerateLaravelProjectWithClock failed: %v", err)
	}
	preDigest, err := genComputeProjectTreeSHA256(ctx, projectDir)
	if err != nil {
		t.Fatalf("compute pre-validation project digest: %v", err)
	}
	if preDigest != genRes.ProjectTreeSHA256 {
		t.Fatalf("pre-digest mismatch: got %s, want %s", preDigest, genRes.ProjectTreeSHA256)
	}

	report, err := ValidateProtectedLaravelAppWithClock(ctx, LiveLaravelValidationRequest{
		ProjectDir:      projectDir,
		ProtectedOutDir: protectedDir,
		ProductID:       "wallphp-commerce-vault",
		RunNativeGates:  true,
		TestHTTP:        true,
		Timeout:         30 * time.Second,
	}, clk)
	if err != nil {
		t.Fatalf("ValidateProtectedLaravelAppWithClock failed: %v", err)
	}

	if !report.Passed {
		t.Fatalf("expected report.Passed=true; quality=%q warnings=%v native=%+v cli=%+v http=%+v tamper=%+v",
			report.QualityLabel, report.Warnings, report.NativeGates, report.ProtectedCLISteps, report.ProtectedHTTPProbes, report.TamperChecks)
	}
	if report.QualityLabel != QualityDeploymentValidated {
		t.Fatalf("expected QualityLabel=%q, got %q", QualityDeploymentValidated, report.QualityLabel)
	}
	if report.ScaffoldMode != ScaffoldModeBlueprint {
		t.Fatalf("expected ScaffoldMode=%q, got %q", ScaffoldModeBlueprint, report.ScaffoldMode)
	}
	if report.VendorInstalled {
		t.Fatalf("expected VendorInstalled=false for blueprint mode")
	}
	if !report.SourceUnchanged {
		t.Fatalf("expected SourceUnchanged=true")
	}
	if !report.ZeroPlaintextPass {
		t.Fatalf("expected ZeroPlaintextPass=true; warnings=%v", report.Warnings)
	}
	if !report.ManifestVerified {
		t.Fatalf("expected ManifestVerified=true")
	}
	if report.ProtectionBuild == nil {
		t.Fatalf("expected non-nil ProtectionBuild")
	}
	if report.ProtectionBuild.OutputZIPPath == "" {
		t.Fatalf("expected verified OutputZIPPath to be populated")
	}
	if _, statErr := os.Stat(report.ProtectionBuild.OutputZIPPath); statErr != nil {
		t.Fatalf("expected OutputZIPPath %q to exist: %v", report.ProtectionBuild.OutputZIPPath, statErr)
	}
	if isSameOrSubpath(protectedDir, report.ProtectionBuild.OutputZIPPath) {
		t.Fatalf("OutputZIPPath %q must not reside inside ProtectedOutDir %q", report.ProtectionBuild.OutputZIPPath, protectedDir)
	}

	// Verify native gates earned QualitySecurityReviewed with 0 audit errors.
	if !report.NativeGates.Passed {
		t.Fatalf("expected NativeGates.Passed=true, got %+v", report.NativeGates)
	}
	if report.NativeGates.QualityLabel != QualitySecurityReviewed {
		t.Fatalf("expected NativeGates.QualityLabel=%q, got %q", QualitySecurityReviewed, report.NativeGates.QualityLabel)
	}
	if !report.NativeGates.SecurityAudit.Passed || report.NativeGates.SecurityAudit.ErrorCount != 0 {
		t.Fatalf("expected 0 security audit errors, got %+v", report.NativeGates.SecurityAudit)
	}

	// Verify protected business files and preserved Laravel entrypoints inventory.
	for _, wantProtected := range []string{
		"app/Domain/LicenseOrderPolicyEngine.php",
		"app/Services/LicenseOrderPricingService.php",
		"app/Http/Middleware/SecurityHeadersMiddleware.php",
		"app/Http/Controllers/Api/LicenseOrderController.php",
	} {
		if !slices.Contains(report.ProtectedBusinessFiles, wantProtected) {
			t.Errorf("expected %q in ProtectedBusinessFiles, got %v", wantProtected, report.ProtectedBusinessFiles)
		}
	}
	for _, wantReadable := range []string{
		"public/index.php",
		"artisan",
		"bootstrap/app.php",
		"config/security.php",
		"routes/api.php",
		"database/migrations/2026_12_05_000001_create_license_orders_table.php",
	} {
		if !slices.Contains(report.PreservedLaravelEntrypoints, wantReadable) {
			t.Errorf("expected %q in PreservedLaravelEntrypoints, got %v", wantReadable, report.PreservedLaravelEntrypoints)
		}
	}

	// Verify protected CLI steps passed (direct pricing probe + blueprint smoke).
	if len(report.ProtectedCLISteps) < 2 {
		t.Fatalf("expected at least 2 ProtectedCLISteps, got %d: %+v", len(report.ProtectedCLISteps), report.ProtectedCLISteps)
	}
	for _, st := range report.ProtectedCLISteps {
		if !st.Executed || !st.Passed {
			t.Errorf("protected CLI step %q failed: %+v", st.Name, st)
		}
	}

	// Verify all 3 live HTTP 200 probes + security & AI headers.
	if len(report.ProtectedHTTPProbes) != 3 {
		t.Fatalf("expected 3 ProtectedHTTPProbes, got %d: %+v", len(report.ProtectedHTTPProbes), report.ProtectedHTTPProbes)
	}
	for _, probe := range report.ProtectedHTTPProbes {
		if !probe.Passed || probe.StatusCode != 200 {
			t.Errorf("HTTP probe %s failed: status=%d err=%q body=%q", probe.Path, probe.StatusCode, probe.Error, probe.BodyPreview)
		}
		if probe.Path == "/api/health" || strings.HasPrefix(probe.Path, "/api/orders/quote") {
			if !probe.SecurityHeadersOK {
				t.Errorf("HTTP probe %s missing security headers: %+v", probe.Path, probe.Headers)
			}
			if !probe.AIDirectiveHeaders {
				t.Errorf("HTTP probe %s missing AI opt-out headers: %+v", probe.Path, probe.Headers)
			}
		}
		if strings.HasPrefix(probe.Path, "/api/orders/quote") {
			if !strings.Contains(probe.BodyPreview, `"policy_allowed":true`) || !strings.Contains(probe.BodyPreview, `"quote_fingerprint"`) {
				t.Errorf("HTTP quote probe body missing expected JSON fields: %s", probe.BodyPreview)
			}
		}
	}

	// Verify 4/4 live fail-closed anti-tamper checks passed.
	if !report.AllTamperChecksPassed {
		t.Fatalf("expected AllTamperChecksPassed=true, got %+v", report.TamperChecks)
	}
	if len(report.TamperChecks) != 4 {
		t.Fatalf("expected 4 TamperChecks, got %d: %+v", len(report.TamperChecks), report.TamperChecks)
	}
	wantTamperNames := []string{
		protection.TamperTestCiphertextFlip,
		protection.TamperTestWrongKey,
		protection.TamperTestMissingKey,
		protection.TamperTestCrossFileSwap,
	}
	gotTamperNames := make([]string, 0, len(report.TamperChecks))
	for _, tr := range report.TamperChecks {
		gotTamperNames = append(gotTamperNames, tr.Name)
		if !tr.Passed || tr.ExitCode == 0 {
			t.Errorf("tamper check %q failed: %+v", tr.Name, tr)
		}
	}
	for _, wn := range wantTamperNames {
		if !slices.Contains(gotTamperNames, wn) {
			t.Errorf("missing tamper check %q in %v", wn, gotTamperNames)
		}
	}

	// Verify source ProjectDir is byte-for-byte unchanged and ProtectedOutDir has zero scratch artifacts.
	postDigest, err := genComputeProjectTreeSHA256(ctx, projectDir)
	if err != nil {
		t.Fatalf("compute post-validation project digest: %v", err)
	}
	if postDigest != preDigest {
		t.Fatalf("source ProjectDir mutated during validation! pre=%s post=%s", preDigest, postDigest)
	}
	for _, forbiddenInSource := range []string{".env", ".wallphp_probe.php", "database/database.sqlite"} {
		if _, err := os.Lstat(filepath.Join(projectDir, filepath.FromSlash(forbiddenInSource))); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("scratch artifact %q leaked into source ProjectDir", forbiddenInSource)
		}
	}
	for _, forbiddenInProtected := range []string{".env", ".wallphp_probe.php", "database/database.sqlite", "vendor"} {
		if _, err := os.Lstat(filepath.Join(protectedDir, filepath.FromSlash(forbiddenInProtected))); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("scratch artifact %q leaked into signed ProtectedOutDir", forbiddenInProtected)
		}
	}

	// Verify honest notices and clean JSON marshaling.
	if report.HonestQualityNotice != HonestQualityNotice {
		t.Errorf("HonestQualityNotice mismatch")
	}
	if report.HonestProtectionBoundary != HonestProtectionBoundaryNotice {
		t.Errorf("HonestProtectionBoundary mismatch")
	}
	if rawJSON, err := json.Marshal(report); err != nil {
		t.Fatalf("json.Marshal(report) failed: %v", err)
	} else if len(rawJSON) == 0 {
		t.Fatalf("empty JSON output")
	}
}

func TestBlueprintCustomEntityAndDegradedNativeGates(t *testing.T) {
	phpBin := ResolvePHPBinary("")
	if phpBin == "" {
		t.Skip("PHP CLI binary not available on PATH; skipping native gate tests")
	}

	ctx := context.Background()

	t.Run("custom_entity_end_to_end", func(t *testing.T) {
		if missing := missingHostPHPExtensions(t, phpBin, "pdo_sqlite", "openssl", "sodium"); len(missing) > 0 {
			t.Skipf("PHP CLI %s missing required extensions %v for live custom entity validation", phpBin, missing)
		}
		root := t.TempDir()
		srcDir := filepath.Join(root, "billing-src")
		outDir := filepath.Join(root, "billing-protected")

		spec := DefaultLaravelSpec(srcDir)
		spec.DomainEntity = "BillingInvoice"
		spec.PackageSlug = "billing-vault"
		spec.LayerProfile = LayerProfileStandard

		if _, err := GenerateLaravelProject(ctx, spec); err != nil {
			t.Fatalf("GenerateLaravelProject failed: %v", err)
		}

		rep, err := ValidateProtectedLaravelApp(ctx, LiveLaravelValidationRequest{
			ProjectDir:      srcDir,
			ProtectedOutDir: outDir,
			RunNativeGates:  true,
			TestHTTP:        true,
			Timeout:         30 * time.Second,
		})
		if err != nil {
			t.Fatalf("ValidateProtectedLaravelApp failed: %v", err)
		}
		if !rep.Passed || rep.QualityLabel != QualityDeploymentValidated || !rep.AllTamperChecksPassed {
			t.Fatalf("expected custom entity validation to pass; quality=%q warnings=%v tamper=%+v",
				rep.QualityLabel, rep.Warnings, rep.TamperChecks)
		}
		if !slices.Contains(rep.ProtectedBusinessFiles, "app/Services/BillingInvoicePricingService.php") {
			t.Fatalf("expected BillingInvoicePricingService.php in ProtectedBusinessFiles: %v", rep.ProtectedBusinessFiles)
		}
	})

	t.Run("php_syntax_error_keeps_scaffolded_label", func(t *testing.T) {
		srcDir := filepath.Join(t.TempDir(), "broken-php")
		if _, err := GenerateLaravelProject(ctx, DefaultLaravelSpec(srcDir)); err != nil {
			t.Fatalf("GenerateLaravelProject failed: %v", err)
		}
		brokenFile := filepath.Join(srcDir, "app", "Domain", "BrokenSyntax.php")
		if err := os.WriteFile(brokenFile, []byte("<?php\nfunction broken( {\n"), 0o644); err != nil {
			t.Fatalf("write broken php file: %v", err)
		}

		rep, err := RunNativeLaravelGates(ctx, NativeGateRequest{
			ProjectDir: srcDir,
		})
		if err != nil {
			t.Fatalf("RunNativeLaravelGates returned unexpected error: %v", err)
		}
		if rep.Passed {
			t.Fatalf("expected Passed=false when PHP syntax lint fails")
		}
		if rep.QualityLabel != QualityScaffolded {
			t.Fatalf("expected QualityLabel=%q when php_lint fails, got %q", QualityScaffolded, rep.QualityLabel)
		}
	})

	t.Run("security_error_caps_label_at_tested", func(t *testing.T) {
		if missing := missingHostPHPExtensions(t, phpBin, "pdo_sqlite"); len(missing) > 0 {
			t.Skipf("PHP CLI %s missing %v required for blueprint smoke test", phpBin, missing)
		}
		srcDir := filepath.Join(t.TempDir(), "insecure-env")
		if _, err := GenerateLaravelProject(ctx, DefaultLaravelSpec(srcDir)); err != nil {
			t.Fatalf("GenerateLaravelProject failed: %v", err)
		}
		// Inject a committed real .env with APP_DEBUG=true (LSG-001 + LSG-002 errors).
		if err := os.WriteFile(filepath.Join(srcDir, ".env"), []byte("APP_DEBUG=true\nAPP_KEY=base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"), 0o644); err != nil {
			t.Fatalf("write .env: %v", err)
		}

		rep, err := RunNativeLaravelGates(ctx, NativeGateRequest{
			ProjectDir: srcDir,
		})
		if err != nil {
			t.Fatalf("RunNativeLaravelGates returned unexpected error: %v", err)
		}
		if rep.Passed {
			t.Fatalf("expected Passed=false when SecurityAudit has errors")
		}
		if rep.SecurityAudit.ErrorCount == 0 {
			t.Fatalf("expected SecurityAudit errors for committed .env with APP_DEBUG=true")
		}
		if rep.QualityLabel != QualityTested {
			t.Fatalf("expected QualityLabel=%q when tests pass but security audit fails, got %q", QualityTested, rep.QualityLabel)
		}
	})
}

func TestValidateProtectedLaravelAppRejectsInvalidInputs(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()

	validProject := filepath.Join(root, "valid-project")
	if _, err := GenerateLaravelProject(ctx, DefaultLaravelSpec(validProject)); err != nil {
		t.Fatalf("GenerateLaravelProject failed: %v", err)
	}

	nonEmptyOut := filepath.Join(root, "non-empty-out")
	if err := os.MkdirAll(nonEmptyOut, 0o755); err != nil {
		t.Fatalf("mkdir non-empty: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nonEmptyOut, "existing.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatalf("write existing file: %v", err)
	}

	regularFile := filepath.Join(root, "not-a-dir.txt")
	if err := os.WriteFile(regularFile, []byte("file"), 0o644); err != nil {
		t.Fatalf("write regular file: %v", err)
	}

	cases := []struct {
		name    string
		req     LiveLaravelValidationRequest
		wantErr error
	}{
		{
			name: "empty_project_dir",
			req: LiveLaravelValidationRequest{
				ProjectDir:      "",
				ProtectedOutDir: filepath.Join(root, "out-1"),
			},
			wantErr: ErrInvalidSpec,
		},
		{
			name: "traversal_project_dir",
			req: LiveLaravelValidationRequest{
				ProjectDir:      filepath.Join(root, "..", "escape"),
				ProtectedOutDir: filepath.Join(root, "out-2"),
			},
			wantErr: ErrInvalidSpec,
		},
		{
			name: "nul_byte_project_dir",
			req: LiveLaravelValidationRequest{
				ProjectDir:      validProject + "\x00bad",
				ProtectedOutDir: filepath.Join(root, "out-3"),
			},
			wantErr: ErrInvalidSpec,
		},
		{
			name: "missing_project_dir",
			req: LiveLaravelValidationRequest{
				ProjectDir:      filepath.Join(root, "does-not-exist"),
				ProtectedOutDir: filepath.Join(root, "out-4"),
			},
			wantErr: ErrInvalidSpec,
		},
		{
			name: "file_as_project_dir",
			req: LiveLaravelValidationRequest{
				ProjectDir:      regularFile,
				ProtectedOutDir: filepath.Join(root, "out-5"),
			},
			wantErr: ErrInvalidSpec,
		},
		{
			name: "empty_protected_out_dir",
			req: LiveLaravelValidationRequest{
				ProjectDir:      validProject,
				ProtectedOutDir: "",
			},
			wantErr: ErrUnsafeOutputDir,
		},
		{
			name: "traversal_protected_out_dir",
			req: LiveLaravelValidationRequest{
				ProjectDir:      validProject,
				ProtectedOutDir: root + "/../escape-out",
			},
			wantErr: ErrUnsafeOutputDir,
		},
		{
			name: "backslash_traversal_protected_out_dir",
			req: LiveLaravelValidationRequest{
				ProjectDir:      validProject,
				ProtectedOutDir: `foo\..\escape-out`,
			},
			wantErr: ErrUnsafeOutputDir,
		},
		{
			name: "non_empty_protected_out_dir",
			req: LiveLaravelValidationRequest{
				ProjectDir:      validProject,
				ProtectedOutDir: nonEmptyOut,
			},
			wantErr: ErrUnsafeOutputDir,
		},
		{
			name: "file_as_protected_out_dir",
			req: LiveLaravelValidationRequest{
				ProjectDir:      validProject,
				ProtectedOutDir: regularFile,
			},
			wantErr: ErrUnsafeOutputDir,
		},
		{
			name: "output_inside_source",
			req: LiveLaravelValidationRequest{
				ProjectDir:      validProject,
				ProtectedOutDir: filepath.Join(validProject, "protected-nested"),
			},
			wantErr: ErrUnsafeOutputDir,
		},
		{
			name: "output_equal_to_source",
			req: LiveLaravelValidationRequest{
				ProjectDir:      validProject,
				ProtectedOutDir: validProject,
			},
			wantErr: ErrUnsafeOutputDir,
		},
		{
			name: "output_enclosing_source",
			req: LiveLaravelValidationRequest{
				ProjectDir:      validProject,
				ProtectedOutDir: root,
			},
			wantErr: ErrUnsafeOutputDir,
		},
		{
			name: "disallowed_php_binary",
			req: LiveLaravelValidationRequest{
				ProjectDir:      validProject,
				ProtectedOutDir: filepath.Join(root, "out-bad-php"),
				PHPBinary:       "/bin/sh",
			},
			wantErr: ErrToolUnavailable,
		},
		{
			name: "shell_injection_php_binary",
			req: LiveLaravelValidationRequest{
				ProjectDir:      validProject,
				ProtectedOutDir: filepath.Join(root, "out-bad-php-2"),
				PHPBinary:       "php;id",
			},
			wantErr: ErrToolUnavailable,
		},
		{
			name: "disallowed_composer_binary",
			req: LiveLaravelValidationRequest{
				ProjectDir:      validProject,
				ProtectedOutDir: filepath.Join(root, "out-bad-composer"),
				ComposerBinary:  "/bin/sh",
			},
			wantErr: ErrToolUnavailable,
		},
		{
			name: "invalid_product_id",
			req: LiveLaravelValidationRequest{
				ProjectDir:      validProject,
				ProtectedOutDir: filepath.Join(root, "out-bad-product"),
				ProductID:       "bad|product id",
			},
			wantErr: ErrInvalidSpec,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateProtectedLaravelApp(ctx, tc.req)
			if err == nil {
				t.Fatalf("expected error matching %v, got nil", tc.wantErr)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error matching %v, got %v", tc.wantErr, err)
			}
		})
	}

	// Verify RunNativeLaravelGates rejects invalid inputs and cancelled contexts as well.
	t.Run("native_gates_invalid_inputs", func(t *testing.T) {
		if _, err := RunNativeLaravelGates(ctx, NativeGateRequest{ProjectDir: ""}); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for empty ProjectDir, got %v", err)
		}
		if _, err := RunNativeLaravelGates(ctx, NativeGateRequest{ProjectDir: "../escape"}); !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for traversal ProjectDir, got %v", err)
		}
		if _, err := RunNativeLaravelGates(ctx, NativeGateRequest{ProjectDir: validProject, PHPBinary: "/bin/sh"}); !errors.Is(err, ErrToolUnavailable) {
			t.Fatalf("expected ErrToolUnavailable for disallowed php binary, got %v", err)
		}
		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := RunNativeLaravelGates(canceledCtx, NativeGateRequest{ProjectDir: validProject}); !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})

	// Symlink rejection test on Unix platforms.
	if runtime.GOOS != "windows" {
		t.Run("symlink_project_and_output_rejected", func(t *testing.T) {
			symProj := filepath.Join(root, "sym-proj")
			if err := os.Symlink(validProject, symProj); err != nil {
				t.Skipf("unable to create symlink: %v", err)
			}
			if _, err := ValidateProtectedLaravelApp(ctx, LiveLaravelValidationRequest{
				ProjectDir:      symProj,
				ProtectedOutDir: filepath.Join(root, "out-sym-1"),
			}); !errors.Is(err, ErrInvalidSpec) {
				t.Fatalf("expected ErrInvalidSpec for symlinked ProjectDir, got %v", err)
			}

			emptyTarget := filepath.Join(root, "empty-real")
			if err := os.MkdirAll(emptyTarget, 0o755); err != nil {
				t.Fatalf("mkdir empty-real: %v", err)
			}
			symOut := filepath.Join(root, "sym-out")
			if err := os.Symlink(emptyTarget, symOut); err != nil {
				t.Skipf("unable to create symlink: %v", err)
			}
			if _, err := ValidateProtectedLaravelApp(ctx, LiveLaravelValidationRequest{
				ProjectDir:      validProject,
				ProtectedOutDir: symOut,
			}); !errors.Is(err, ErrUnsafeOutputDir) {
				t.Fatalf("expected ErrUnsafeOutputDir for symlinked ProtectedOutDir, got %v", err)
			}
		})
	}
}

func TestOfficialComposerLiveLaravelValidation(t *testing.T) {
	if os.Getenv("WALLPHP_LIVE_COMPOSER_TEST") != "1" {
		t.Skip("set WALLPHP_LIVE_COMPOSER_TEST=1 to run live official composer laravel/laravel:^13.0 end-to-end validation")
	}

	phpBin := ResolvePHPBinary("")
	if phpBin == "" {
		t.Fatal("PHP CLI binary required for live official_composer validation")
	}
	if _, err := ResolveComposerBinary(""); err != nil {
		t.Fatalf("Composer binary required for live official_composer validation: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	root := t.TempDir()
	projectDir := filepath.Join(root, "laravel13-official")
	protectedDir := filepath.Join(root, "laravel13-protected")

	spec := DefaultLaravelSpec(projectDir)
	spec.ScaffoldMode = ScaffoldModeOfficialComposer
	spec.LayerProfile = LayerProfileEnterprise

	genRes, err := GenerateLaravelProject(ctx, spec)
	if err != nil {
		t.Fatalf("GenerateLaravelProject(official_composer) failed: %v", err)
	}
	t.Logf("Scaffolded official Laravel %s into %s (%d files written, audit score=%d/100)",
		genRes.LaravelVersion, projectDir, len(genRes.FilesWritten), genRes.SecurityAudit.Score)

	preDigest, err := genComputeProjectTreeSHA256(ctx, projectDir)
	if err != nil {
		t.Fatalf("compute pre-validation project digest: %v", err)
	}

	report, err := ValidateProtectedLaravelApp(ctx, LiveLaravelValidationRequest{
		ProjectDir:       projectDir,
		ProtectedOutDir:  protectedDir,
		ProductID:        "wallphp-laravel13-live",
		RunNativeGates:   true,
		RunComposerAudit: true,
		TestHTTP:         true,
		Timeout:          120 * time.Second,
	})
	if err != nil {
		t.Fatalf("ValidateProtectedLaravelApp(official_composer) failed: %v", err)
	}

	t.Logf("Live Laravel %s on PHP %s (%s/%s): Passed=%v Quality=%s VendorInstalled=%v SourceUnchanged=%v ZeroPlaintext=%v ManifestVerified=%v Tamper4of4=%v StrictRejectedXdebug=%v Warnings=%v",
		report.LaravelVersion, report.PHPVersion, report.HostOS, report.HostArch,
		report.Passed, report.QualityLabel, report.VendorInstalled, report.SourceUnchanged,
		report.ZeroPlaintextPass, report.ManifestVerified, report.AllTamperChecksPassed,
		report.StrictRuntimeRejectedXdebug, report.Warnings)

	for _, st := range report.NativeGates.Steps {
		t.Logf("  [native] %s: passed=%v skipped=%v exit=%d (%dms) — %s", st.Name, st.Passed, st.Skipped, st.ExitCode, st.DurationMS, st.Summary)
		if !st.Passed && !st.Skipped && st.Output != "" {
			t.Logf("    [native output] %s", st.Output)
		}
	}
	for _, st := range report.ProtectedCLISteps {
		t.Logf("  [protected-cli] %s: passed=%v exit=%d (%dms) — %s", st.Name, st.Passed, st.ExitCode, st.DurationMS, st.Summary)
		if !st.Passed && st.Output != "" {
			t.Logf("    [protected-cli output] %s", st.Output)
		}
	}
	for _, pr := range report.ProtectedHTTPProbes {
		t.Logf("  [protected-http] %s %s: status=%d passed=%v secHeaders=%v aiHeaders=%v (%dms) err=%q",
			pr.Method, pr.Path, pr.StatusCode, pr.Passed, pr.SecurityHeadersOK, pr.AIDirectiveHeaders, pr.DurationMS, pr.Error)
	}
	for _, tr := range report.TamperChecks {
		t.Logf("  [tamper] %s (%s): passed=%v exit=%d — %s", tr.Name, tr.TargetFile, tr.Passed, tr.ExitCode, tr.Detail)
	}

	if !report.Passed {
		t.Fatalf("expected live official_composer validation Passed=true; quality=%q warnings=%v", report.QualityLabel, report.Warnings)
	}
	if !report.VendorInstalled || report.ScaffoldMode != ScaffoldModeOfficialComposer {
		t.Fatalf("expected VendorInstalled=true and ScaffoldMode=official_composer, got vendor=%v mode=%q", report.VendorInstalled, report.ScaffoldMode)
	}
	if report.QualityLabel != QualityDeploymentValidated {
		t.Fatalf("expected QualityLabel=%q, got %q", QualityDeploymentValidated, report.QualityLabel)
	}
	if !report.SourceUnchanged || !report.ZeroPlaintextPass || !report.ManifestVerified || !report.AllTamperChecksPassed {
		t.Fatalf("core invariants failed: sourceUnchanged=%v zeroPlain=%v manifest=%v tamper=%v",
			report.SourceUnchanged, report.ZeroPlaintextPass, report.ManifestVerified, report.AllTamperChecksPassed)
	}

	// Verify real Artisan test step passed on BOTH plaintext source scratch AND encrypted WALLPHP-ENV-V1 sandbox!
	foundNativeArtisanTest := false
	for _, st := range report.NativeGates.Steps {
		if st.Name == "artisan_test" && st.Executed && st.Passed {
			foundNativeArtisanTest = true
		}
	}
	if !foundNativeArtisanTest {
		t.Fatalf("expected native artisan_test step to execute and pass")
	}

	foundProtectedArtisanTest := false
	for _, st := range report.ProtectedCLISteps {
		if st.Name == "protected_artisan_test" && st.Executed && st.Passed {
			foundProtectedArtisanTest = true
		}
	}
	if !foundProtectedArtisanTest {
		t.Fatalf("expected protected_artisan_test step to execute and pass against encrypted WALLPHP-ENV-V1 app")
	}

	// Verify all 3 live HTTP endpoints on encrypted Laravel 13 passed.
	if len(report.ProtectedHTTPProbes) != 3 {
		t.Fatalf("expected 3 HTTP probes, got %d", len(report.ProtectedHTTPProbes))
	}
	for _, pr := range report.ProtectedHTTPProbes {
		if !pr.Passed || pr.StatusCode != 200 {
			t.Errorf("protected HTTP probe %s failed: %+v", pr.Path, pr)
		}
	}

	// Confirm ProjectDir unchanged and ProtectedOutDir clean.
	postDigest, err := genComputeProjectTreeSHA256(ctx, projectDir)
	if err != nil {
		t.Fatalf("compute post-validation project digest: %v", err)
	}
	if postDigest != preDigest {
		t.Fatalf("source ProjectDir mutated during official_composer validation")
	}
	for _, forbidden := range []string{".env", ".wallphp_probe.php", "vendor"} {
		if _, err := os.Lstat(filepath.Join(protectedDir, filepath.FromSlash(forbidden))); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("forbidden runtime artifact %q leaked into signed ProtectedOutDir", forbidden)
		}
	}
}
