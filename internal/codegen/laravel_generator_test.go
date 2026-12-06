package codegen

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
	"github.com/fastunlocker2016/whalephp/internal/clock"
)

func TestPlanAndGenerateLaravelBlueprintProfiles(t *testing.T) {
	fixedTime := time.Date(2026, 12, 5, 10, 30, 0, 0, time.UTC)
	clk := clock.FixedClock{Current: fixedTime}
	ctx := context.Background()

	profiles := []struct {
		name              string
		profile           LayerProfile
		entity            string
		includeAPI        bool
		includeAuth       bool
		includeQueues     bool
		includeAI         bool
		includeNginx      bool
		expectFiles       []string
		forbidFiles       []string
		expectPoliciesInc bool
		expectRepoInc     bool
		expectQueuesInc   bool
	}{
		{
			name:          "minimal",
			profile:       LayerProfileMinimal,
			entity:        "BillingInvoice",
			includeAPI:    true,
			includeAuth:   true,
			includeQueues: true,
			includeAI:     true,
			includeNginx:  true,
			expectFiles: []string{
				"composer.json",
				"artisan",
				"public/index.php",
				"bootstrap/app.php",
				"bootstrap/providers.php",
				"config/app.php",
				"config/database.php",
				"config/security.php",
				"routes/web.php",
				"routes/api.php",
				"routes/console.php",
				"resources/views/welcome.blade.php",
				"app/Domain/BillingInvoicePolicyEngine.php",
				"app/Services/BillingInvoicePricingService.php",
				"app/Models/BillingInvoice.php",
				"app/Http/Requests/StoreBillingInvoiceRequest.php",
				"app/Http/Middleware/SecurityHeadersMiddleware.php",
				"app/Http/Controllers/Controller.php",
				"app/Http/Controllers/Api/HealthController.php",
				"app/Http/Controllers/Api/BillingInvoiceController.php",
				"app/Providers/AppServiceProvider.php",
				"database/migrations/2026_12_05_000001_create_billing_invoices_table.php",
				"phpunit.xml",
				"tests/TestCase.php",
				"tests/smoke_bootstrap.php",
				"tests/Feature/BillingInvoiceApiTest.php",
				".env.example",
				"deploy/nginx.conf",
				".github/workflows/laravel-ci.yml",
				"DEPLOYMENT.md",
				"public/robots.txt",
				"public/.well-known/ai.txt",
				"public/.well-known/ai.json",
				"public/.well-known/tdmrep.json",
				".aiignore",
				"storage/app/.gitignore",
				"storage/framework/cache/.gitignore",
				"storage/framework/sessions/.gitignore",
				"storage/framework/views/.gitignore",
				"storage/logs/.gitignore",
				"bootstrap/cache/.gitignore",
			},
			forbidFiles: []string{
				".env",
				"app/Policies/BillingInvoicePolicy.php",
				"app/Repositories/BillingInvoiceRepositoryInterface.php",
				"app/Repositories/EloquentBillingInvoiceRepository.php",
				"app/Events/BillingInvoiceQuoted.php",
				"app/Jobs/AuditBillingInvoiceJob.php",
			},
			expectPoliciesInc: false,
			expectRepoInc:     false,
			expectQueuesInc:   false,
		},
		{
			name:          "standard",
			profile:       LayerProfileStandard,
			entity:        "SubscriptionKey",
			includeAPI:    true,
			includeAuth:   true,
			includeQueues: true,
			includeAI:     true,
			includeNginx:  true,
			expectFiles: []string{
				"app/Domain/SubscriptionKeyPolicyEngine.php",
				"app/Services/SubscriptionKeyPricingService.php",
				"app/Policies/SubscriptionKeyPolicy.php",
				"app/Events/SubscriptionKeyQuoted.php",
				"app/Jobs/AuditSubscriptionKeyJob.php",
				"database/migrations/2026_12_05_000001_create_subscription_keys_table.php",
				"tests/Feature/SubscriptionKeyApiTest.php",
				"tests/smoke_bootstrap.php",
			},
			forbidFiles: []string{
				".env",
				"app/Repositories/SubscriptionKeyRepositoryInterface.php",
				"app/Repositories/EloquentSubscriptionKeyRepository.php",
			},
			expectPoliciesInc: true,
			expectRepoInc:     false,
			expectQueuesInc:   true,
		},
		{
			name:          "enterprise",
			profile:       LayerProfileEnterprise,
			entity:        "LicenseOrder",
			includeAPI:    true,
			includeAuth:   true,
			includeQueues: true,
			includeAI:     true,
			includeNginx:  true,
			expectFiles: []string{
				"app/Domain/LicenseOrderPolicyEngine.php",
				"app/Services/LicenseOrderPricingService.php",
				"app/Policies/LicenseOrderPolicy.php",
				"app/Repositories/LicenseOrderRepositoryInterface.php",
				"app/Repositories/EloquentLicenseOrderRepository.php",
				"app/Events/LicenseOrderQuoted.php",
				"app/Jobs/AuditLicenseOrderJob.php",
				"app/Providers/AppServiceProvider.php",
				"database/migrations/2026_12_05_000001_create_license_orders_table.php",
				"tests/Feature/LicenseOrderApiTest.php",
				"tests/smoke_bootstrap.php",
			},
			forbidFiles: []string{
				".env",
			},
			expectPoliciesInc: true,
			expectRepoInc:     true,
			expectQueuesInc:   true,
		},
	}

	phpBin := ResolvePHPBinary("")
	compBin, compErr := ResolveComposerBinary("")

	for _, tc := range profiles {
		t.Run(tc.name, func(t *testing.T) {
			outDir := filepath.Join(t.TempDir(), "laravel-"+tc.name)
			spec := LaravelSpec{
				AppName:             "WALLPHP " + tc.entity + " Portal",
				VendorName:          "wallphp",
				PackageSlug:         "portal-" + tc.name,
				DomainEntity:        tc.entity,
				PHPConstraint:       DefaultPHPConstraint,
				LaravelConstraint:   DefaultLaravelConstraint,
				ScaffoldMode:        ScaffoldModeBlueprint,
				LayerProfile:        tc.profile,
				IncludeAPI:          tc.includeAPI,
				IncludeAuthPolicies: tc.includeAuth,
				IncludeQueuesEvents: tc.includeQueues,
				IncludeAIDirectives: tc.includeAI,
				IncludeNginxConfig:  tc.includeNginx,
				OutputDir:           outDir,
			}

			// 1. Dry-run planning must not create outputDir.
			plan, err := PlanLaravelProjectWithClock(ctx, spec, clk)
			if err != nil {
				t.Fatalf("PlanLaravelProjectWithClock failed: %v", err)
			}
			if plan.QualityLabel != QualityPlanned {
				t.Fatalf("expected QualityPlanned, got %q", plan.QualityLabel)
			}
			if plan.ComposerPackageName != "wallphp/portal-"+tc.name {
				t.Fatalf("unexpected composer package name %q", plan.ComposerPackageName)
			}
			if _, statErr := os.Lstat(outDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("PlanLaravelProject must be read-only; outputDir exists: %v", statErr)
			}
			if len(plan.Layers) != 14 {
				t.Fatalf("expected 14 logical layer summaries, got %d", len(plan.Layers))
			}
			if plan.Layers[6].Included != tc.expectPoliciesInc {
				t.Fatalf("layer 7 (Policies) included=%v, want %v", plan.Layers[6].Included, tc.expectPoliciesInc)
			}
			if plan.Layers[7].Included != tc.expectRepoInc {
				t.Fatalf("layer 8 (Repositories) included=%v, want %v", plan.Layers[7].Included, tc.expectRepoInc)
			}
			if plan.Layers[10].Included != tc.expectQueuesInc || plan.Layers[11].Included != tc.expectQueuesInc {
				t.Fatalf("layers 11/12 (Events/Jobs) included=(%v,%v), want %v", plan.Layers[10].Included, plan.Layers[11].Included, tc.expectQueuesInc)
			}

			// 2. Generate project.
			res, err := GenerateLaravelProjectWithClock(ctx, spec, clk)
			if err != nil {
				t.Fatalf("GenerateLaravelProjectWithClock failed: %v", err)
			}
			if res.QualityLabel != QualityScaffolded {
				t.Fatalf("expected QualityScaffolded, got %q", res.QualityLabel)
			}
			if res.ScaffoldModeUsed != ScaffoldModeBlueprint {
				t.Fatalf("expected blueprint scaffold mode, got %q", res.ScaffoldModeUsed)
			}
			if !res.GeneratedAt.Equal(fixedTime) {
				t.Fatalf("expected fixed timestamp %v, got %v", fixedTime, res.GeneratedAt)
			}
			if len(res.ProjectTreeSHA256) != 64 {
				t.Fatalf("expected 64-hex SHA-256 tree digest, got %q", res.ProjectTreeSHA256)
			}
			if res.AIDirectivesAttached != tc.includeAI {
				t.Fatalf("AIDirectivesAttached=%v, want %v", res.AIDirectivesAttached, tc.includeAI)
			}
			if res.HonestQualityNotice != HonestQualityNotice {
				t.Fatalf("missing HonestQualityNotice")
			}

			// 3. Verify expected files exist and forbidden files (especially .env!) do NOT exist.
			for _, rel := range tc.expectFiles {
				full := filepath.Join(outDir, filepath.FromSlash(rel))
				info, err := os.Lstat(full)
				if err != nil {
					t.Errorf("expected generated file %q missing: %v", rel, err)
					continue
				}
				if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
					t.Errorf("generated file %q is not a regular non-symlink file", rel)
				}
				if !slices.Contains(res.FilesWritten, rel) {
					t.Errorf("expected %q in FilesWritten inventory", rel)
				}
			}
			for _, rel := range tc.forbidFiles {
				full := filepath.Join(outDir, filepath.FromSlash(rel))
				if _, err := os.Lstat(full); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("forbidden file %q must not exist (stat err=%v)", rel, err)
				}
			}

			// 4. Verify Laravel Security Guard passes with 0 errors and AI directives present.
			if !res.SecurityAudit.Passed || res.SecurityAudit.ErrorCount != 0 {
				t.Fatalf("expected SecurityAudit Passed=true with 0 errors; got Passed=%v Errors=%d Findings=%+v",
					res.SecurityAudit.Passed, res.SecurityAudit.ErrorCount, res.SecurityAudit.Findings)
			}
			if !res.SecurityAudit.AIDirectivesPresent {
				t.Fatalf("expected SecurityAudit.AIDirectivesPresent=true")
			}
			if res.SecurityAudit.Score < 95 {
				t.Fatalf("expected SecurityAudit.Score >= 95 for blueprint project, got %d (findings=%+v)",
					res.SecurityAudit.Score, res.SecurityAudit.Findings)
			}

			// Confirm fresh AuditLaravelProject agrees and aipolicy reports 0 missing AI files.
			reAudit, err := AuditLaravelProjectWithClock(ctx, outDir, clk)
			if err != nil {
				t.Fatalf("AuditLaravelProjectWithClock failed: %v", err)
			}
			if !reAudit.Passed || reAudit.ErrorCount != 0 || !reAudit.AIDirectivesPresent {
				t.Fatalf("fresh AuditLaravelProject mismatch: %+v", reAudit)
			}
			aiFindings, err := aipolicy.AuditProjectAIProtection(outDir)
			if err != nil {
				t.Fatalf("aipolicy.AuditProjectAIProtection failed: %v", err)
			}
			if len(aiFindings) != 0 {
				t.Fatalf("expected 0 missing AI protection files, got %+v", aiFindings)
			}

			// 5. Verify proprietary domain/service markers and WALLPHP-ENV-V1 compatibility (no __DIR__/__FILE__/env() in app/).
			verifyAppProtectedSourcePurity(t, outDir, tc.entity)

			// 6. Verify .env.example contains safe production defaults and empty APP_KEY.
			envExampleBytes, err := os.ReadFile(filepath.Join(outDir, ".env.example"))
			if err != nil {
				t.Fatalf("read .env.example: %v", err)
			}
			envExample := string(envExampleBytes)
			for _, wantLine := range []string{"APP_ENV=production", "APP_DEBUG=false", "APP_KEY=\n", "DB_CONNECTION=sqlite"} {
				if !strings.Contains(envExample, wantLine) {
					t.Errorf(".env.example missing %q", wantLine)
				}
			}

			// 7. Verify hardened nginx config and DEPLOYMENT.md required directives.
			nginxBytes, err := os.ReadFile(filepath.Join(outDir, "deploy", "nginx.conf"))
			if err != nil {
				t.Fatalf("read deploy/nginx.conf: %v", err)
			}
			nginxStr := string(nginxBytes)
			for _, snippet := range []string{
				"/public;",
				`X-Frame-Options "SAMEORIGIN"`,
				`X-Content-Type-Options "nosniff"`,
				"fastcgi_hide_header X-Powered-By;",
				`location ~ /\.(?!well-known).*`,
			} {
				if !strings.Contains(nginxStr, snippet) {
					t.Errorf("deploy/nginx.conf missing %q", snippet)
				}
			}

			deployBytes, err := os.ReadFile(filepath.Join(outDir, "DEPLOYMENT.md"))
			if err != nil {
				t.Fatalf("read DEPLOYMENT.md: %v", err)
			}
			deployStr := string(deployBytes)
			for _, snippet := range []string{
				"php artisan optimize",
				"php artisan config:cache",
				"php artisan route:cache",
				"php artisan view:cache",
				"php artisan reload",
				"WALLPHP-ENV-V1",
			} {
				if !strings.Contains(deployStr, snippet) {
					t.Errorf("DEPLOYMENT.md missing %q", snippet)
				}
			}

			// 8. Verify real `php -l` syntax lint on EVERY generated .php file and artisan.
			if phpBin != "" {
				verifyAllPHPSyntax(t, phpBin, outDir)
				if missing := missingHostPHPExtensions(t, phpBin, "pdo_sqlite"); len(missing) == 0 {
					verifySmokeBootstrapLive(t, phpBin, outDir, tc.entity)
				} else {
					t.Logf("PHP CLI %s missing %v; skipping pdo_sqlite smoke_bootstrap execution", phpBin, missing)
				}
				verifyPublicIndexOfflineCLI(t, phpBin, outDir, tc.entity)
			} else {
				t.Log("PHP CLI unavailable on PATH; skipping live php -l and smoke_bootstrap execution")
			}

			// 9. Verify real `composer validate --strict` on generated composer.json.
			if compErr == nil && compBin != "" {
				verifyComposerValidateStrict(t, compBin, outDir)
			} else {
				t.Log("Composer unavailable on PATH; skipping composer validate --strict")
			}
		})
	}
}

func TestGenerateLaravelBlueprintDeterminismAndOptionalFlags(t *testing.T) {
	fixedTime := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	clk := clock.FixedClock{Current: fixedTime}
	ctx := context.Background()

	dirA := filepath.Join(t.TempDir(), "run-a")
	dirB := filepath.Join(t.TempDir(), "run-b")

	specA := DefaultLaravelSpec(dirA)
	specB := DefaultLaravelSpec(dirB)

	resA, err := GenerateLaravelProjectWithClock(ctx, specA, clk)
	if err != nil {
		t.Fatalf("GenerateLaravelProjectWithClock A failed: %v", err)
	}
	resB, err := GenerateLaravelProjectWithClock(ctx, specB, clk)
	if err != nil {
		t.Fatalf("GenerateLaravelProjectWithClock B failed: %v", err)
	}
	if resA.ProjectTreeSHA256 != resB.ProjectTreeSHA256 {
		t.Fatalf("expected deterministic tree hash across identical runs, got %s vs %s", resA.ProjectTreeSHA256, resB.ProjectTreeSHA256)
	}

	// Test toggling optional flags off (IncludeAPI=false, IncludeAIDirectives=false, IncludeNginxConfig=false).
	dirNoOpt := filepath.Join(t.TempDir(), "no-opt")
	specNoOpt := LaravelSpec{
		AppName:             "O'Reilly's Vault \\ Test",
		VendorName:          "wallphp",
		PackageSlug:         "minimal-no-opt",
		DomainEntity:        "QuotaRule",
		ScaffoldMode:        ScaffoldModeBlueprint,
		LayerProfile:        LayerProfileMinimal,
		IncludeAPI:          false,
		IncludeAuthPolicies: false,
		IncludeQueuesEvents: false,
		IncludeAIDirectives: false,
		IncludeNginxConfig:  false,
		OutputDir:           dirNoOpt,
	}

	resNoOpt, err := GenerateLaravelProjectWithClock(ctx, specNoOpt, clk)
	if err != nil {
		t.Fatalf("GenerateLaravelProjectWithClock (no optional features) failed: %v", err)
	}
	if resNoOpt.AIDirectivesAttached {
		t.Fatalf("expected AIDirectivesAttached=false when IncludeAIDirectives=false")
	}
	if !resNoOpt.SecurityAudit.Passed || resNoOpt.SecurityAudit.ErrorCount != 0 {
		t.Fatalf("expected 0 audit errors even without optional flags, got %+v", resNoOpt.SecurityAudit.Findings)
	}
	for _, absent := range []string{"routes/api.php", "deploy/nginx.conf", "public/robots.txt", "public/.well-known/ai.txt", ".aiignore", ".env"} {
		if _, statErr := os.Lstat(filepath.Join(dirNoOpt, filepath.FromSlash(absent))); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("expected %q to be omitted when flag disabled", absent)
		}
	}

	// Ensure AppName with apostrophe and backslash produced valid PHP syntax and valid composer.json.
	if phpBin := ResolvePHPBinary(""); phpBin != "" {
		verifyAllPHPSyntax(t, phpBin, dirNoOpt)
	}
	if compBin, err := ResolveComposerBinary(""); err == nil {
		verifyComposerValidateStrict(t, compBin, dirNoOpt)
	}
}

func TestGenerateLaravelProjectNegativeInputs(t *testing.T) {
	ctx := context.Background()

	t.Run("empty_output_dir", func(t *testing.T) {
		spec := DefaultLaravelSpec("")
		_, err := GenerateLaravelProject(ctx, spec)
		if !errors.Is(err, ErrUnsafeOutputDir) {
			t.Fatalf("expected ErrUnsafeOutputDir, got %v", err)
		}
	})

	t.Run("traversal_output_dir", func(t *testing.T) {
		for _, badPath := range []string{
			t.TempDir() + "/../escape-dir",
			"../escape-dir",
			`foo\..\escape-dir`,
		} {
			spec := DefaultLaravelSpec(badPath)
			_, err := GenerateLaravelProject(ctx, spec)
			if !errors.Is(err, ErrInvalidSpec) && !errors.Is(err, ErrUnsafeOutputDir) {
				t.Fatalf("path %q: expected ErrInvalidSpec or ErrUnsafeOutputDir for traversal, got %v", badPath, err)
			}
		}
	})

	t.Run("non_empty_output_dir", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "existing.txt"), []byte("keep"), 0o644); err != nil {
			t.Fatalf("seed non-empty dir: %v", err)
		}
		spec := DefaultLaravelSpec(dir)
		_, err := GenerateLaravelProject(ctx, spec)
		if !errors.Is(err, ErrUnsafeOutputDir) {
			t.Fatalf("expected ErrUnsafeOutputDir for non-empty dir, got %v", err)
		}
	})

	t.Run("symlinked_output_dir", func(t *testing.T) {
		base := t.TempDir()
		realTarget := filepath.Join(base, "real-empty")
		if err := os.MkdirAll(realTarget, 0o755); err != nil {
			t.Fatalf("mkdir realTarget: %v", err)
		}
		linkPath := filepath.Join(base, "symlink-out")
		if err := os.Symlink(realTarget, linkPath); err != nil {
			t.Skipf("symlink creation unsupported in environment: %v", err)
		}
		spec := DefaultLaravelSpec(linkPath)
		_, err := GenerateLaravelProject(ctx, spec)
		if !errors.Is(err, ErrUnsafeOutputDir) {
			t.Fatalf("expected ErrUnsafeOutputDir for symlinked dir, got %v", err)
		}
	})

	t.Run("output_path_is_file", func(t *testing.T) {
		filePath := filepath.Join(t.TempDir(), "regular-file")
		if err := os.WriteFile(filePath, []byte("x"), 0o644); err != nil {
			t.Fatalf("write file: %v", err)
		}
		spec := DefaultLaravelSpec(filePath)
		_, err := GenerateLaravelProject(ctx, spec)
		if !errors.Is(err, ErrUnsafeOutputDir) {
			t.Fatalf("expected ErrUnsafeOutputDir for file output path, got %v", err)
		}
	})

	invalidEntities := []string{"class", "Class", "Interface", "bad-name", "123Order", "lowerCase", "A"}
	for _, ent := range invalidEntities {
		t.Run("invalid_entity_"+ent, func(t *testing.T) {
			spec := DefaultLaravelSpec(filepath.Join(t.TempDir(), "out"))
			spec.DomainEntity = ent
			_, err := GenerateLaravelProject(ctx, spec)
			if !errors.Is(err, ErrInvalidSpec) {
				t.Fatalf("entity %q: expected ErrInvalidSpec, got %v", ent, err)
			}
		})
	}

	invalidVendors := []string{"../evil", "bad vendor", "-leading", "trailing-", "bad/vendor", "bad$vendor", strings.Repeat("a", 45)}
	for _, v := range invalidVendors {
		t.Run("invalid_vendor_"+v, func(t *testing.T) {
			spec := DefaultLaravelSpec(filepath.Join(t.TempDir(), "out"))
			spec.VendorName = v
			_, err := GenerateLaravelProject(ctx, spec)
			if !errors.Is(err, ErrInvalidSpec) {
				t.Fatalf("vendor %q: expected ErrInvalidSpec, got %v", v, err)
			}
		})
	}

	t.Run("invalid_scaffold_mode", func(t *testing.T) {
		spec := DefaultLaravelSpec(filepath.Join(t.TempDir(), "out"))
		spec.ScaffoldMode = ScaffoldMode("magic_shell")
		_, err := GenerateLaravelProject(ctx, spec)
		if !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for invalid scaffold mode, got %v", err)
		}
	})

	t.Run("invalid_layer_profile", func(t *testing.T) {
		spec := DefaultLaravelSpec(filepath.Join(t.TempDir(), "out"))
		spec.LayerProfile = LayerProfile("bloated")
		_, err := GenerateLaravelProject(ctx, spec)
		if !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for invalid layer profile, got %v", err)
		}
	})

	t.Run("invalid_app_name_injection", func(t *testing.T) {
		spec := DefaultLaravelSpec(filepath.Join(t.TempDir(), "out"))
		spec.AppName = "Evil $(id)"
		_, err := GenerateLaravelProject(ctx, spec)
		if !errors.Is(err, ErrInvalidSpec) {
			t.Fatalf("expected ErrInvalidSpec for shell-like AppName, got %v", err)
		}
	})

	t.Run("official_composer_rejects_non_allowlisted_binary", func(t *testing.T) {
		spec := DefaultLaravelSpec(filepath.Join(t.TempDir(), "out"))
		spec.ScaffoldMode = ScaffoldModeOfficialComposer
		spec.ComposerBinary = "/bin/sh"
		_, err := GenerateLaravelProject(ctx, spec)
		if !errors.Is(err, ErrToolUnavailable) {
			t.Fatalf("expected ErrToolUnavailable for non-allowlisted composer binary, got %v", err)
		}
	})

	t.Run("cancelled_context", func(t *testing.T) {
		cancelCtx, cancel := context.WithCancel(context.Background())
		cancel()
		spec := DefaultLaravelSpec(filepath.Join(t.TempDir(), "out"))
		_, err := GenerateLaravelProject(cancelCtx, spec)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})
}

func TestReadLaravelVersionFromLock(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "composer.lock")
	payload := `{"packages":[{"name":"symfony/console","version":"v7.2.0"},{"name":"laravel/framework","version":"v13.0.4"}]}`
	if err := os.WriteFile(lockPath, []byte(payload), 0o644); err != nil {
		t.Fatalf("write composer.lock: %v", err)
	}
	ver, ok := genReadLaravelVersionFromLock(lockPath)
	if !ok || ver != "v13.0.4" {
		t.Fatalf("expected v13.0.4, got (%q, %v)", ver, ok)
	}

	if _, ok := genReadLaravelVersionFromLock(filepath.Join(dir, "missing.lock")); ok {
		t.Fatalf("expected false for missing composer.lock")
	}

	badLock := filepath.Join(dir, "bad.lock")
	if err := os.WriteFile(badLock, []byte("{not-json"), 0o644); err != nil {
		t.Fatalf("write bad.lock: %v", err)
	}
	if _, ok := genReadLaravelVersionFromLock(badLock); ok {
		t.Fatalf("expected false for malformed composer.lock")
	}
}

// --- Test verification helpers ---

func verifyAppProtectedSourcePurity(t *testing.T, rootDir, entity string) {
	t.Helper()

	policyBytes, err := os.ReadFile(filepath.Join(rootDir, "app", "Domain", entity+"PolicyEngine.php"))
	if err != nil {
		t.Fatalf("read PolicyEngine: %v", err)
	}
	if !strings.Contains(string(policyBytes), "WALLPHP_PROPRIETARY_TIER_POLICY_V1") {
		t.Errorf("PolicyEngine missing proprietary constant WALLPHP_PROPRIETARY_TIER_POLICY_V1")
	}

	pricingBytes, err := os.ReadFile(filepath.Join(rootDir, "app", "Services", entity+"PricingService.php"))
	if err != nil {
		t.Fatalf("read PricingService: %v", err)
	}
	if !strings.Contains(string(pricingBytes), "WALLPHP_PROPRIETARY_PRICING_ENGINE_V1") {
		t.Errorf("PricingService missing proprietary constant WALLPHP_PROPRIETARY_PRICING_ENGINE_V1")
	}

	// All app/**/*.php files must be WALLPHP-ENV-V1 eval()-safe (no __DIR__/__FILE__) and config:cache-safe (no env()).
	appDir := filepath.Join(rootDir, "app")
	err = filepath.WalkDir(appDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() || !strings.HasSuffix(strings.ToLower(d.Name()), ".php") {
			return nil
		}
		raw, readErr := os.ReadFile(p)
		if readErr != nil {
			return readErr
		}
		text := string(raw)
		rel, _ := filepath.Rel(rootDir, p)
		if !strings.Contains(text, "declare(strict_types=1);") {
			t.Errorf("%s missing declare(strict_types=1);", rel)
		}
		if strings.Contains(text, "__DIR__") || strings.Contains(text, "__FILE__") {
			t.Errorf("%s uses __DIR__ or __FILE__ which breaks WALLPHP-ENV-V1 eval() stubs", rel)
		}
		if strings.Contains(text, "$guarded") {
			t.Errorf("%s must use explicit $fillable instead of $guarded", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk app/: %v", err)
	}
}

func verifyAllPHPSyntax(t *testing.T, phpBin, rootDir string) {
	t.Helper()

	var phpFiles []string
	err := filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if d.Name() == "vendor" || d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		lower := strings.ToLower(d.Name())
		if strings.HasSuffix(lower, ".php") && !strings.HasSuffix(lower, ".blade.php") {
			phpFiles = append(phpFiles, p)
		} else if p == filepath.Join(rootDir, "artisan") {
			phpFiles = append(phpFiles, p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk php files: %v", err)
	}
	if len(phpFiles) == 0 {
		t.Fatalf("expected generated PHP files in %s", rootDir)
	}

	for _, f := range phpFiles {
		cmd := exec.Command(phpBin, "-l", f)
		out, err := cmd.CombinedOutput()
		if err != nil {
			rel, _ := filepath.Rel(rootDir, f)
			t.Errorf("php -l failed on %s: %v\n%s", rel, err, string(out))
		}
	}
}

func verifyComposerValidateStrict(t *testing.T, compBin, rootDir string) {
	t.Helper()

	cmd := exec.Command(compBin, "validate", "--strict", "--no-interaction", "--no-ansi")
	cmd.Dir = rootDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("composer validate --strict failed: %v\n%s", err, string(out))
	}
}

func verifySmokeBootstrapLive(t *testing.T, phpBin, rootDir, entity string) {
	t.Helper()

	cmd := exec.Command(phpBin, filepath.Join(rootDir, "tests", "smoke_bootstrap.php"))
	cmd.Dir = rootDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("php tests/smoke_bootstrap.php failed: %v\n%s", err, string(out))
	}

	var parsed struct {
		Status           string `json:"status"`
		Mode             string `json:"mode"`
		Entity           string `json:"entity"`
		Tier             string `json:"tier"`
		Seats            int    `json:"seats"`
		TotalCents       int    `json:"total_cents"`
		Currency         string `json:"currency"`
		QuoteFingerprint string `json:"quote_fingerprint"`
		SQLiteRows       int    `json:"sqlite_rows"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal smoke_bootstrap JSON failed: %v\nraw=%s", err, string(out))
	}
	if parsed.Status != "ok" || parsed.Mode != "blueprint_offline_smoke" {
		t.Fatalf("unexpected smoke_bootstrap status/mode: %+v", parsed)
	}
	if parsed.Entity != entity || parsed.Tier != "pro-workstation" || parsed.Seats != 5 {
		t.Fatalf("unexpected smoke_bootstrap entity/tier/seats: %+v", parsed)
	}
	if parsed.TotalCents != 26550 || parsed.Currency != "USD" {
		t.Fatalf("unexpected smoke_bootstrap pricing: %+v", parsed)
	}
	if len(parsed.QuoteFingerprint) != 16 {
		t.Fatalf("expected 16-char quote_fingerprint, got %q", parsed.QuoteFingerprint)
	}
	if parsed.SQLiteRows != 1 {
		t.Fatalf("expected sqlite_rows=1, got %d", parsed.SQLiteRows)
	}
}

func verifyPublicIndexOfflineCLI(t *testing.T, phpBin, rootDir, entity string) {
	t.Helper()

	cmd := exec.Command(phpBin, filepath.Join(rootDir, "public", "index.php"))
	cmd.Dir = rootDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("php public/index.php offline CLI failed: %v\n%s", err, string(out))
	}

	var health struct {
		Status          string `json:"status"`
		Entity          string `json:"entity"`
		LaravelReady    bool   `json:"laravel_ready"`
		SecurityHeaders bool   `json:"security_headers"`
		Mode            string `json:"mode"`
	}
	if err := json.Unmarshal(out, &health); err != nil {
		t.Fatalf("unmarshal public/index.php output failed: %v\nraw=%s", err, string(out))
	}
	if health.Status != "ok" || health.Entity != entity || !health.LaravelReady || !health.SecurityHeaders {
		t.Fatalf("unexpected public/index.php health payload: %+v", health)
	}
}

func TestGenerateLaravelBlueprintLiveHTTPFallback(t *testing.T) {
	phpBin := ResolvePHPBinary("")
	if phpBin == "" {
		t.Skip("PHP CLI unavailable on PATH; skipping live HTTP fallback test")
	}

	outDir := filepath.Join(t.TempDir(), "http-fallback")
	spec := DefaultLaravelSpec(outDir)
	if _, err := GenerateLaravelProject(context.Background(), spec); err != nil {
		t.Fatalf("GenerateLaravelProject failed: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("allocate loopback port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	srvCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := exec.CommandContext(
		srvCtx,
		phpBin,
		"-S", addr,
		"-t", filepath.Join(outDir, "public"),
		filepath.Join(outDir, "public", "index.php"),
	)
	cmd.Dir = outDir
	if err := cmd.Start(); err != nil {
		t.Fatalf("start php built-in server: %v", err)
	}
	defer func() {
		cancel()
		_ = cmd.Wait()
	}()

	client := &http.Client{Timeout: 3 * time.Second}
	baseURL := "http://" + addr

	// Wait briefly until server accepts connections.
	var readyResp *http.Response
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, getErr := client.Get(baseURL + "/up")
		if getErr == nil {
			readyResp = resp
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if readyResp == nil {
		t.Fatalf("php -S loopback server did not become ready on %s", baseURL)
	}
	_, _ = io.ReadAll(readyResp.Body)
	_ = readyResp.Body.Close()
	if readyResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /up expected 200, got %d", readyResp.StatusCode)
	}

	assertSecHeaders := func(t *testing.T, resp *http.Response) {
		t.Helper()
		checks := map[string]string{
			"X-Frame-Options":        "SAMEORIGIN",
			"X-Content-Type-Options": "nosniff",
			"Referrer-Policy":        "strict-origin-when-cross-origin",
			"Content-Usage":          "train-ai=n, ai-use=n",
			"X-Robots-Tag":           "noai, noimageai, noindex",
		}
		for k, want := range checks {
			if got := resp.Header.Get(k); got != want {
				t.Errorf("header %s = %q, want %q", k, got, want)
			}
		}
	}

	// 1. GET /api/health
	healthResp, err := client.Get(baseURL + "/api/health")
	if err != nil {
		t.Fatalf("GET /api/health failed: %v", err)
	}
	healthBody, _ := io.ReadAll(healthResp.Body)
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/health status=%d body=%s", healthResp.StatusCode, string(healthBody))
	}
	assertSecHeaders(t, healthResp)

	// 2. GET /api/orders/quote?tier=pro-workstation&seats=5
	quoteResp, err := client.Get(baseURL + "/api/orders/quote?tier=pro-workstation&seats=5")
	if err != nil {
		t.Fatalf("GET /api/orders/quote failed: %v", err)
	}
	quoteBody, _ := io.ReadAll(quoteResp.Body)
	_ = quoteResp.Body.Close()
	if quoteResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/orders/quote status=%d body=%s", quoteResp.StatusCode, string(quoteBody))
	}
	assertSecHeaders(t, quoteResp)

	var quotePayload struct {
		PolicyAllowed    bool   `json:"policy_allowed"`
		TotalCents       int    `json:"total_cents"`
		Currency         string `json:"currency"`
		QuoteFingerprint string `json:"quote_fingerprint"`
	}
	if err := json.Unmarshal(quoteBody, &quotePayload); err != nil {
		t.Fatalf("decode quote JSON: %v", err)
	}
	if !quotePayload.PolicyAllowed || quotePayload.TotalCents != 26550 || quotePayload.Currency != "USD" || len(quotePayload.QuoteFingerprint) != 16 {
		t.Fatalf("unexpected GET quote payload: %+v", quotePayload)
	}

	// 3. POST /api/orders/quote with JSON body + invalid seats 422 check
	postResp, err := client.Post(baseURL+"/api/orders/quote", "application/json", bytes.NewBufferString(`{"tier":"enterprise-fleet","seats":10}`))
	if err != nil {
		t.Fatalf("POST /api/orders/quote failed: %v", err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/orders/quote status=%d body=%s", postResp.StatusCode, string(postBody))
	}
	assertSecHeaders(t, postResp)

	badResp, err := client.Post(baseURL+"/api/orders/quote", "application/json", bytes.NewBufferString(`{"tier":"pro-workstation","seats":0}`))
	if err != nil {
		t.Fatalf("POST invalid quote failed: %v", err)
	}
	_, _ = io.ReadAll(badResp.Body)
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for seats=0, got %d", badResp.StatusCode)
	}

	// 4. Static AI directives reachable under /robots.txt and /.well-known/ai.txt
	robotsResp, err := client.Get(baseURL + "/robots.txt")
	if err != nil {
		t.Fatalf("GET /robots.txt failed: %v", err)
	}
	robotsBody, _ := io.ReadAll(robotsResp.Body)
	_ = robotsResp.Body.Close()
	if robotsResp.StatusCode != http.StatusOK || !strings.Contains(string(robotsBody), aipolicy.IETFAIPREFToken) {
		t.Fatalf("GET /robots.txt missing IETF AIPREF token: status=%d", robotsResp.StatusCode)
	}

	aiTxtResp, err := client.Get(baseURL + "/.well-known/ai.txt")
	if err != nil {
		t.Fatalf("GET /.well-known/ai.txt failed: %v", err)
	}
	aiTxtBody, _ := io.ReadAll(aiTxtResp.Body)
	_ = aiTxtResp.Body.Close()
	if aiTxtResp.StatusCode != http.StatusOK || !strings.Contains(string(aiTxtBody), "Training: deny") {
		t.Fatalf("GET /.well-known/ai.txt invalid: status=%d", aiTxtResp.StatusCode)
	}
}
