package report_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/project"
	"github.com/fastunlocker2016/whalephp/internal/report"
	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
	"github.com/fastunlocker2016/whalephp/internal/scanner"
)

func sampleBuildInput(t *testing.T, sourceRoot string, withRuntime bool) report.BuildInput {
	t.Helper()
	fixed := time.Date(2026, 12, 5, 16, 0, 0, 0, time.UTC)

	var rt *runtimephp.RuntimeFingerprint
	if withRuntime {
		rt = &runtimephp.RuntimeFingerprint{
			InspectedAt: fixed,
			HostOS:      "linux",
			HostArch:    "amd64",
			CLI: runtimephp.CLIFacts{
				ExecutablePath: "/usr/bin/php8.3",
				Version:        "8.3.6",
				MajorMinor:     "8.3",
				VersionID:      80306,
				SAPI:           "cli",
				Architecture:   "x86_64",
				ThreadSafety:   "NTS",
				DebugMode:      "Unknown",
				LoadedIniFile:  "/etc/php/8.3/cli/php.ini",
				ScannedIniDir:  "/etc/php/8.3/cli/conf.d",
				LoadedModules:  []string{"Core", "json", "openssl"},
			},
			WebSAPI: runtimephp.WebSAPIFacts{
				Status: runtimephp.WebSAPIUnknownStatus,
				Note:   runtimephp.WebSAPIUnknownNote,
			},
		}
	}

	return report.BuildInput{
		ReportID: "rep_deterministic_1",
		Clock:    clock.FixedClock{Current: fixed},
		Project: project.Project{
			ID:            "proj_1",
			Name:          "Acme Laravel",
			RootPath:      sourceRoot,
			DetectedStack: "laravel",
			PHPConstraint: "^8.3",
			CreatedAt:     fixed,
			UpdatedAt:     fixed,
		},
		Scan: scanner.ScanResult{
			RootPath:  sourceRoot,
			ScannedAt: fixed,
			Files: []scanner.FileEntry{
				{RelPath: "public/index.php", SizeBytes: 20, SHA256: strings.Repeat("a", 64), Class: scanner.ClassPHP},
				{RelPath: "composer.json", SizeBytes: 40, SHA256: strings.Repeat("b", 64), Class: scanner.ClassComposer},
			},
			FileCount:  2,
			TotalBytes: 60,
			ClassCounts: map[scanner.FileClass]int{
				scanner.ClassPHP:      1,
				scanner.ClassComposer: 1,
			},
			ExcludedEntries:  []scanner.ExcludedEntry{{RelPath: "vendor", Reason: "excluded_dir"}},
			ExcludedCount:    1,
			TreeDigestSHA256: strings.Repeat("c", 64),
		},
		Runtime: rt,
	}
}

func TestBuildWriteDeterministicAndVerifyDigest(t *testing.T) {
	t.Parallel()
	sourceRoot := t.TempDir()
	outDir1 := filepath.Join(t.TempDir(), "reports", "run1")
	outDir2 := filepath.Join(t.TempDir(), "reports", "run2")

	rep1, err := report.BuildReport(sampleBuildInput(t, sourceRoot, true))
	if err != nil {
		t.Fatalf("BuildReport 1 failed: %v", err)
	}
	rep2, err := report.BuildReport(sampleBuildInput(t, sourceRoot, true))
	if err != nil {
		t.Fatalf("BuildReport 2 failed: %v", err)
	}

	w := report.NewWriter()
	res1, err := w.WriteArtifacts(outDir1, rep1)
	if err != nil {
		t.Fatalf("WriteArtifacts 1 failed: %v", err)
	}
	res2, err := w.WriteArtifacts(outDir2, rep2)
	if err != nil {
		t.Fatalf("WriteArtifacts 2 failed: %v", err)
	}

	// Determinism: identical inputs produce identical SHA-256 digests for JSON and Markdown.
	if res1.JSONArtifact.SHA256 != res2.JSONArtifact.SHA256 {
		t.Fatalf("JSON artifact not deterministic: %s vs %s", res1.JSONArtifact.SHA256, res2.JSONArtifact.SHA256)
	}
	if res1.MarkdownArtifact.SHA256 != res2.MarkdownArtifact.SHA256 {
		t.Fatalf("Markdown artifact not deterministic: %s vs %s", res1.MarkdownArtifact.SHA256, res2.MarkdownArtifact.SHA256)
	}

	// Verify both artifacts validate cleanly against their recorded digests.
	if err := report.VerifyReportDigest(res1.JSONArtifact.Path, res1.JSONArtifact.SHA256); err != nil {
		t.Fatalf("VerifyReportDigest JSON failed: %v", err)
	}
	if err := report.VerifyReportDigest(res1.MarkdownArtifact.Path, res1.MarkdownArtifact.SHA256); err != nil {
		t.Fatalf("VerifyReportDigest Markdown failed: %v", err)
	}

	// Verify JSON unmarshals back and preserves WebSAPI Unknown separation.
	rawJSON, err := os.ReadFile(res1.JSONArtifact.Path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded report.InspectionReport
	if err := json.Unmarshal(rawJSON, &decoded); err != nil {
		t.Fatalf("unmarshal written report.json failed: %v", err)
	}
	if decoded.Mode != report.ModeReadOnlyDryRun || decoded.Runtime == nil || decoded.Runtime.WebSAPI.Status != "Unknown" {
		t.Fatalf("unexpected decoded report: %+v", decoded)
	}

	rawMD, err := os.ReadFile(res1.MarkdownArtifact.Path)
	if err != nil {
		t.Fatal(err)
	}
	md := string(rawMD)
	if !strings.Contains(md, "Web / FPM SAPI") || !strings.Contains(md, "Unknown") || !strings.Contains(md, "Proposed Read-Only Action Plan") {
		t.Fatalf("markdown report missing required sections:\n%s", md)
	}

	// Verify source directory had zero files written into it.
	entries, err := os.ReadDir(sourceRoot)
	if err != nil || len(entries) != 0 {
		t.Fatalf("source directory must remain empty/untouched; entries=%v err=%v", entries, err)
	}
}

func TestVerifyReportDigestDetectsTampering(t *testing.T) {
	t.Parallel()
	sourceRoot := t.TempDir()
	outDir := filepath.Join(t.TempDir(), "reports")

	rep, err := report.BuildReport(sampleBuildInput(t, sourceRoot, false))
	if err != nil {
		t.Fatalf("BuildReport failed: %v", err)
	}
	res, err := report.NewWriter().WriteArtifacts(outDir, rep)
	if err != nil {
		t.Fatalf("WriteArtifacts failed: %v", err)
	}

	// Tamper with a single byte of report.json.
	raw, err := os.ReadFile(res.JSONArtifact.Path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-2] = 'X'
	if err := os.WriteFile(res.JSONArtifact.Path, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := report.VerifyReportDigest(res.JSONArtifact.Path, res.JSONArtifact.SHA256); !errors.Is(err, report.ErrDigestMismatch) {
		t.Fatalf("expected ErrDigestMismatch after tampering, got %v", err)
	}

	// Invalid digest format must be rejected.
	if err := report.VerifyReportDigest(res.MarkdownArtifact.Path, "short-bad-digest"); !errors.Is(err, report.ErrInvalidDigest) {
		t.Fatalf("expected ErrInvalidDigest, got %v", err)
	}
}

func TestWriterRejectsOutputDirInsideSourceTree(t *testing.T) {
	t.Parallel()
	sourceRoot := t.TempDir()
	rep, err := report.BuildReport(sampleBuildInput(t, sourceRoot, false))
	if err != nil {
		t.Fatalf("BuildReport failed: %v", err)
	}
	w := report.NewWriter()

	t.Run("exact source root rejected", func(t *testing.T) {
		if _, err := w.WriteArtifacts(sourceRoot, rep); !errors.Is(err, report.ErrOutputInsideSourceTree) {
			t.Fatalf("expected ErrOutputInsideSourceTree for sourceRoot, got %v", err)
		}
	})

	t.Run("nested subdir inside source root rejected", func(t *testing.T) {
		nested := filepath.Join(sourceRoot, "wallphp-reports", "run1")
		if _, err := w.WriteArtifacts(nested, rep); !errors.Is(err, report.ErrOutputInsideSourceTree) {
			t.Fatalf("expected ErrOutputInsideSourceTree for nested subdir, got %v", err)
		}
	})

	t.Run("symlink escaping into source root rejected", func(t *testing.T) {
		outside := t.TempDir()
		link := filepath.Join(outside, "sneaky-link")
		if err := os.Symlink(sourceRoot, link); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		target := filepath.Join(link, "reports")
		if _, err := w.WriteArtifacts(target, rep); !errors.Is(err, report.ErrOutputInsideSourceTree) {
			t.Fatalf("expected ErrOutputInsideSourceTree for symlink into sourceRoot, got %v", err)
		}
	})

	t.Run("empty or NUL outputDir rejected", func(t *testing.T) {
		if _, err := w.WriteArtifacts("", rep); !errors.Is(err, report.ErrInvalidOutputDir) {
			t.Fatalf("expected ErrInvalidOutputDir for empty path, got %v", err)
		}
		if _, err := w.WriteArtifacts("/tmp/\x00bad", rep); !errors.Is(err, report.ErrInvalidOutputDir) {
			t.Fatalf("expected ErrInvalidOutputDir for NUL path, got %v", err)
		}
	})
}
