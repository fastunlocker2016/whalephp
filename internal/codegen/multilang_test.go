package codegen

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestMultiLangValidationNegativeCases(t *testing.T) {
	ctx := context.Background()

	cases := []struct {
		name string
		spec MultiLangSpec
	}{
		{
			name: "unsupported language",
			spec: MultiLangSpec{Language: "python", ProjectName: "Demo", OutputDir: filepath.Join(t.TempDir(), "out")},
		},
		{
			name: "path traversal in output_dir",
			spec: MultiLangSpec{Language: LangGo, ProjectName: "Demo", OutputDir: "../escape"},
		},
		{
			name: "reserved PHP keyword entity",
			spec: MultiLangSpec{Language: LangPHP, ProjectName: "Demo", DomainEntity: "Class", OutputDir: filepath.Join(t.TempDir(), "out")},
		},
		{
			name: "invalid go module path",
			spec: MultiLangSpec{Language: LangGo, ProjectName: "Demo", ModulePath: "bad..mod/path", OutputDir: filepath.Join(t.TempDir(), "out")},
		},
		{
			name: "shell metacharacter in project name",
			spec: MultiLangSpec{Language: LangRust, ProjectName: "Demo`whoami`", OutputDir: filepath.Join(t.TempDir(), "out")},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := GenerateMultiLangProject(ctx, tc.spec); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}

	// Non-empty output directory must be rejected fail-closed
	nonEmpty := t.TempDir()
	if err := os.WriteFile(filepath.Join(nonEmpty, "existing.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	spec := DefaultMultiLangSpec(LangPHP, nonEmpty)
	if _, err := GenerateMultiLangProject(ctx, spec); err == nil {
		t.Fatal("expected non-empty output directory to be rejected")
	}
}

func TestMultiLangGenerateAndVerifyAllFourLanguages(t *testing.T) {
	ctx := context.Background()

	languages := []TargetLanguage{LangLaravel, LangPHP, LangGo, LangRust}
	for _, lang := range languages {
		t.Run(string(lang), func(t *testing.T) {
			outDir := filepath.Join(t.TempDir(), "gen-"+string(lang))
			spec := DefaultMultiLangSpec(lang, outDir)
			spec.ProjectName = "WALLPHP Studio " + string(lang)
			spec.PackageSlug = "studio-" + string(lang)
			spec.ModulePath = "github.com/wallphp/studio-" + string(lang)
			spec.DomainEntity = "LicenseOrder"
			spec.RunNativeGates = true

			res, err := GenerateMultiLangProject(ctx, spec)
			if err != nil {
				t.Fatalf("GenerateMultiLangProject(%s) failed: %v", lang, err)
			}
			if res.FilesWrittenCount < 6 {
				t.Fatalf("expected >= 6 files written for %s, got %d", lang, res.FilesWrittenCount)
			}
			if res.Verification == nil {
				t.Fatalf("expected Verification report for %s", lang)
			}
			if !res.Plan.ToolchainReady {
				t.Skipf("toolchain %s unavailable on this host; generation succeeded (%d files)", res.Plan.ToolchainName, res.FilesWrittenCount)
			}
			if !res.Verification.AllPassed {
				t.Fatalf("native verification failed for %s: gates=%+v", lang, res.Verification.Gates)
			}
			if res.QualityLabel != QualitySecurityReviewed {
				t.Fatalf("expected QualitySecurityReviewed for %s after all native gates pass, got %s (gates=%+v)", lang, res.QualityLabel, res.Verification.Gates)
			}
		})
	}
}
