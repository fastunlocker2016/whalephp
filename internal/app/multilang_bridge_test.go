package app

import (
	"path/filepath"
	"testing"
)

func TestDesktopAppMultiLangCodeStudioAndAutoProtectBytecode(t *testing.T) {
	desktop, _ := newTestDesktopApp(t)
	grantTestProLicense(t, desktop)

	// 1. Negative test: path traversal rejected
	if _, err := desktop.PlanProjectGeneration(MultiLangGenerateRequest{
		Language:    "go",
		ProjectName: "Bad",
		OutputDir:   "../escape",
	}); err == nil {
		t.Fatal("expected path traversal in PlanProjectGeneration to fail")
	}

	// 2. Pure Modern PHP generation + native verification + 1-click AutoProtectBytecode (WPHP02/Envelope)
	phpOut := filepath.Join(t.TempDir(), "modern-php-service")
	phpRes, err := desktop.GenerateMultiLangProject(MultiLangGenerateRequest{
		Language:            "php",
		ProjectName:         "WALLPHP Billing Core",
		VendorName:          "wallphp",
		PackageSlug:         "billing-core",
		DomainEntity:        "InvoiceQuote",
		LayerProfile:        "standard",
		OutputDir:           phpOut,
		IncludeDocker:       true,
		IncludeCI:           true,
		IncludeAIDirectives: true,
		RunNativeGates:      true,
		AutoProtectBytecode: true,
		RegisterProject:     true,
	})
	if err != nil {
		t.Fatalf("GenerateMultiLangProject(php) failed: %v", err)
	}
	if phpRes.FilesWrittenCount < 10 {
		t.Fatalf("expected >= 10 PHP files written, got %d", phpRes.FilesWrittenCount)
	}
	if phpRes.Verification == nil || !phpRes.Verification.AllPassed {
		t.Fatalf("expected PHP native verification gates to pass, got %+v", phpRes.Verification)
	}
	if phpRes.AutoProtection == nil || !phpRes.AutoProtection.ZeroPlaintextVerified || !phpRes.AutoProtection.ZipVerified {
		t.Fatalf("expected AutoProtectBytecode to produce verified zero-plaintext ZIP, got %+v", phpRes.AutoProtection)
	}
	if phpRes.RegisteredProjectID == "" {
		t.Fatal("expected generated PHP project to be auto-registered in SQLite")
	}

	// 3. Go & Rust read-only dry-run plan + live VerifyGeneratedProject
	for _, lang := range []string{"go", "rust"} {
		outDir := filepath.Join(t.TempDir(), "studio-"+lang)
		plan, err := desktop.PlanProjectGeneration(MultiLangGenerateRequest{
			Language:            lang,
			ProjectName:         "WALLPHP " + lang + " Core",
			VendorName:          "wallphp",
			PackageSlug:         "core-" + lang,
			ModulePath:          "github.com/wallphp/core-" + lang,
			DomainEntity:        "LicenseOrder",
			LayerProfile:        "standard",
			OutputDir:           outDir,
			IncludeDocker:       true,
			IncludeCI:           true,
			IncludeAIDirectives: true,
		})
		if err != nil {
			t.Fatalf("PlanProjectGeneration(%s) failed: %v", lang, err)
		}
		if len(plan.PlannedFiles) < 8 {
			t.Fatalf("expected >= 8 planned files for %s, got %d", lang, len(plan.PlannedFiles))
		}

		genRes, err := desktop.GenerateMultiLangProject(MultiLangGenerateRequest{
			Language:            lang,
			ProjectName:         "WALLPHP " + lang + " Core",
			VendorName:          "wallphp",
			PackageSlug:         "core-" + lang,
			ModulePath:          "github.com/wallphp/core-" + lang,
			DomainEntity:        "LicenseOrder",
			LayerProfile:        "standard",
			OutputDir:           outDir,
			IncludeDocker:       true,
			IncludeCI:           true,
			IncludeAIDirectives: true,
			RunNativeGates:      true,
		})
		if err != nil {
			t.Fatalf("GenerateMultiLangProject(%s) failed: %v", lang, err)
		}
		if genRes.Plan.ToolchainReady && (genRes.Verification == nil || !genRes.Verification.AllPassed) {
			t.Fatalf("expected %s native gates to pass, got %+v", lang, genRes.Verification)
		}

		reVerify, err := desktop.VerifyGeneratedProject(MultiLangVerifyRequest{
			Language:  lang,
			TargetDir: outDir,
		})
		if err != nil {
			t.Fatalf("VerifyGeneratedProject(%s) failed: %v", lang, err)
		}
		if genRes.Plan.ToolchainReady && !reVerify.AllPassed {
			t.Fatalf("re-verification failed for %s: %+v", lang, reVerify.Gates)
		}
	}
}
