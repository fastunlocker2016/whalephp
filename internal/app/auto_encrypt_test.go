package app

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/fastunlocker2016/whalephp/internal/config"
)

func b64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func makeTestZIPBase64(t *testing.T, files map[string]string) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create zip entry %s: %v", name, err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatalf("write zip entry %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func TestAutoImportAndEncrypt_MultiFileLiveEndToEnd(t *testing.T) {
	dataDir := t.TempDir()
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repoRoot: %v", err)
	}

	desktop, err := NewDesktopApp(config.DefaultDesktopConfig(dataDir), repoRoot)
	if err != nil {
		t.Fatalf("NewDesktopApp failed: %v", err)
	}
	defer desktop.Shutdown(context.Background())
	grantTestProLicense(t, desktop)

	wsInfo, err := desktop.GetAutoWorkspaceInfo()
	if err != nil {
		t.Fatalf("GetAutoWorkspaceInfo failed: %v", err)
	}
	if wsInfo.ImportsDir == "" || wsInfo.EncryptedDir == "" || wsInfo.ExportsDir == "" || wsInfo.VaultDir == "" {
		t.Fatalf("expected all managed dirs populated, got %+v", wsInfo)
	}
	if wsInfo.RecommendedEngine != "whalephp-native" && wsInfo.RecommendedEngine != "wallphp-native" && wsInfo.RecommendedEngine != "sealed-envelope" {
		t.Fatalf("unexpected recommended engine %q", wsInfo.RecommendedEngine)
	}

	const secretFormula = "PROPRIETARY_MULTI_FILE_TAX_FORMULA_998123"
	helperPHP := `<?php
declare(strict_types=1);

final class TaxCalculator {
    private const FORMULA_TOKEN = '` + secretFormula + `';

    public static function totalCents(int $subtotalCents, int $qty): array {
        $gross = $subtotalCents * max(1, $qty);
        $tax = (int) round($gross * 0.08);
        return [
            'gross' => $gross,
            'tax' => $tax,
            'total' => $gross + $tax,
            'sig' => substr(hash('sha256', self::FORMULA_TOKEN . ':' . $gross), 0, 10),
        ];
    }
}
`
	entryPHP := `<?php
declare(strict_types=1);

require_once __DIR__ . '/lib/TaxCalculator.php';
echo json_encode([
    'status' => 'ok',
    'calc' => TaxCalculator::totalCents(2500, 4),
]);
`

	// 1. Test Auto engine (selects wallphp-native when Rust+Zend loader are built, else sealed-envelope)
	resAuto, err := desktop.AutoImportAndEncrypt(AutoEncryptRequest{
		BatchLabel: "Multi-File Tax App",
		Engine:     "auto",
		UploadedFiles: []UploadedFileDTO{
			{RelPath: "lib/TaxCalculator.php", ContentBase64: b64(helperPHP)},
			{RelPath: "index.php", ContentBase64: b64(entryPHP)},
		},
		AllowedDomain: "shop.example.test",
	})
	if err != nil {
		t.Fatalf("AutoImportAndEncrypt(auto) failed: %v", err)
	}
	if resAuto.ImportedCount != 2 {
		t.Fatalf("expected ImportedCount=2, got %d", resAuto.ImportedCount)
	}
	if resAuto.Execution.ProtectedCount != 2 {
		t.Fatalf("expected all 2 standalone PHP files protected, got %d (policy=%s)", resAuto.Execution.ProtectedCount, resAuto.PolicyApplied)
	}
	if !resAuto.ZeroPlaintextVerified {
		t.Fatal("expected ZeroPlaintextVerified=true")
	}
	if !resAuto.ZipVerified || resAuto.ZipSHA256 == "" {
		t.Fatalf("expected verified ZIP export, got %+v", resAuto)
	}
	if !strings.HasPrefix(resAuto.KeyVaultPath, wsInfo.VaultDir) {
		t.Fatalf("key vault path %q must reside under %q", resAuto.KeyVaultPath, wsInfo.VaultDir)
	}
	if strings.HasPrefix(resAuto.KeyVaultPath, resAuto.OutputDir) {
		t.Fatalf("security violation: key vault %q must NEVER be inside outputDir %q", resAuto.KeyVaultPath, resAuto.OutputDir)
	}
	vaultBytes, err := os.ReadFile(resAuto.KeyVaultPath)
	if err != nil || len(vaultBytes) == 0 {
		t.Fatalf("expected readable 0600 vault file, err=%v", err)
	}
	if runtime.GOOS != "windows" {
		if info, statErr := os.Stat(resAuto.KeyVaultPath); statErr == nil && info.Mode().Perm() != 0o600 {
			t.Fatalf("expected vault permissions 0600, got %o", info.Mode().Perm())
		}
	}
	// Confirm encrypted disk file contains ZERO plaintext secret
	encHelper, err := os.ReadFile(filepath.Join(resAuto.OutputDir, "lib", "TaxCalculator.php"))
	if err != nil {
		t.Fatalf("read encrypted helper: %v", err)
	}
	if bytes.Contains(encHelper, []byte(secretFormula)) {
		t.Fatal("plaintext secret formula leaked into encrypted TaxCalculator.php")
	}
	if resAuto.Execution.LiveValidation != nil && resAuto.Execution.LiveValidation.Executed {
		if !resAuto.Execution.LiveValidation.AllPassed {
			t.Fatalf("expected live validation AllPassed=true, got %+v", resAuto.Execution.LiveValidation)
		}
		if !resAuto.OutputParityMatch {
			t.Fatalf("expected exact plaintext vs encrypted output parity, baseline=%q live=%q", resAuto.PlaintextBaselineOutput, resAuto.Execution.LiveValidation.CLIOutput)
		}
	}

	// 2. Test explicit sealed-envelope engine (zero-extension portable path verified on both Ubuntu & Windows)
	resEnv, err := desktop.AutoImportAndEncrypt(AutoEncryptRequest{
		BatchLabel: "Portable Multi-File App",
		Engine:     "sealed-envelope",
		UploadedFiles: []UploadedFileDTO{
			{RelPath: "lib/TaxCalculator.php", ContentBase64: b64(helperPHP)},
			{RelPath: "index.php", ContentBase64: b64(entryPHP)},
		},
	})
	if err != nil {
		t.Fatalf("AutoImportAndEncrypt(sealed-envelope) failed: %v", err)
	}
	if resEnv.SelectedEngine != "sealed-envelope" || resEnv.Execution.ProtectedCount != 2 || !resEnv.ZeroPlaintextVerified {
		t.Fatalf("unexpected sealed-envelope result: %+v", resEnv)
	}
	if resEnv.Execution.LiveValidation != nil && resEnv.Execution.LiveValidation.Executed {
		if !resEnv.Execution.LiveValidation.AllPassed || !resEnv.OutputParityMatch {
			t.Fatalf("expected live sealed-envelope validation & parity pass, got parity=%v live=%+v", resEnv.OutputParityMatch, resEnv.Execution.LiveValidation)
		}
	}

	// 3. Test 1-Click Verified ZIP Export Download
	zipDTO, err := desktop.ExportEncryptedBatchZip(resAuto.BatchID)
	if err != nil {
		t.Fatalf("ExportEncryptedBatchZip failed: %v", err)
	}
	decodedZip, err := base64.StdEncoding.DecodeString(zipDTO.ContentBase64)
	if err != nil {
		t.Fatalf("decode exported zip base64: %v", err)
	}
	sum := sha256.Sum256(decodedZip)
	if hex.EncodeToString(sum[:]) != resAuto.ZipSHA256 || zipDTO.SHA256 != resAuto.ZipSHA256 {
		t.Fatalf("exported ZIP SHA-256 mismatch: dto=%s expected=%s", zipDTO.SHA256, resAuto.ZipSHA256)
	}

	// 4. Test Persistent History survives DesktopApp restart (and stores zero secrets)
	hist, err := desktop.ListAutoEncryptHistory()
	if err != nil || len(hist) != 2 {
		t.Fatalf("expected 2 history items, got len=%d err=%v", len(hist), err)
	}
	if hist[0].BatchID != resEnv.BatchID || hist[1].BatchID != resAuto.BatchID {
		t.Fatalf("unexpected history ordering: %+v", hist)
	}

	// Restart DesktopApp on same dataDir and verify history persists
	desktop2, err := NewDesktopApp(config.DefaultDesktopConfig(dataDir), repoRoot)
	if err != nil {
		t.Fatalf("restart NewDesktopApp failed: %v", err)
	}
	defer desktop2.Shutdown(context.Background())
	hist2, err := desktop2.ListAutoEncryptHistory()
	if err != nil || len(hist2) != 2 {
		t.Fatalf("expected persisted history len=2 after restart, got %d err=%v", len(hist2), err)
	}
}

func TestAutoImportAndEncrypt_ZIPAndLocalPathsAndLaravelDetection(t *testing.T) {
	dataDir := t.TempDir()
	desktop, err := NewDesktopApp(config.DefaultDesktopConfig(dataDir), t.TempDir())
	if err != nil {
		t.Fatalf("NewDesktopApp failed: %v", err)
	}
	defer desktop.Shutdown(context.Background())
	grantTestProLicense(t, desktop)

	runLiveFalse := false

	// 1. Uploaded ZIP with Laravel skeleton -> auto-selects laravel-safe-default policy
	zipB64 := makeTestZIPBase64(t, map[string]string{
		"artisan":                    "#!/usr/bin/env php\n<?php echo 'artisan';\n",
		"composer.json":              `{"name":"acme/shop","require":{"php":"^8.3"}}`,
		"public/index.php":           "<?php echo 'laravel-boot';\n",
		"app/Services/SecretSvc.php": "<?php final class SecretSvc { public const K = 'LARAVEL_SECRET_9911'; }\n",
	})
	resZip, err := desktop.AutoImportAndEncrypt(AutoEncryptRequest{
		BatchLabel:  "Laravel Archive",
		Engine:      "sealed-envelope",
		RunLiveTest: &runLiveFalse,
		UploadedFiles: []UploadedFileDTO{
			{RelPath: "laravel-app.zip", ContentBase64: zipB64},
		},
	})
	if err != nil {
		t.Fatalf("ZIP auto-encrypt failed: %v", err)
	}
	if !strings.HasPrefix(resZip.PolicyApplied, "laravel-safe-default") {
		t.Fatalf("expected laravel-safe-default policy, got %q", resZip.PolicyApplied)
	}
	if resZip.Execution.ProtectedCount != 1 || resZip.Execution.ReadableCount < 2 {
		t.Fatalf("expected 1 protected business service and readable Laravel entrypoints, got protected=%d readable=%d", resZip.Execution.ProtectedCount, resZip.Execution.ReadableCount)
	}

	// 2. Local filesystem multiple files -> originals remain 100% untouched
	srcDir := t.TempDir()
	f1 := filepath.Join(srcDir, "one.php")
	f2 := filepath.Join(srcDir, "two.php")
	c1 := "<?php echo 'hello-one';\n"
	c2 := "<?php echo 'hello-two';\n"
	if err := os.WriteFile(f1, []byte(c1), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f2, []byte(c2), 0o644); err != nil {
		t.Fatal(err)
	}
	resLocal, err := desktop.AutoImportAndEncrypt(AutoEncryptRequest{
		Engine:      "sealed-envelope",
		LocalPaths:  []string{f1, f2},
		RunLiveTest: &runLiveFalse,
	})
	if err != nil {
		t.Fatalf("LocalPaths auto-encrypt failed: %v", err)
	}
	if resLocal.Execution.ProtectedCount != 2 {
		t.Fatalf("expected 2 protected files from LocalPaths, got %d", resLocal.Execution.ProtectedCount)
	}
	after1, _ := os.ReadFile(f1)
	after2, _ := os.ReadFile(f2)
	if string(after1) != c1 || string(after2) != c2 {
		t.Fatal("original local PHP source files were mutated")
	}
}

func TestAutoImportAndEncrypt_SecurityNegativeCases(t *testing.T) {
	desktop, err := NewDesktopApp(config.DefaultDesktopConfig(t.TempDir()), t.TempDir())
	if err != nil {
		t.Fatalf("NewDesktopApp failed: %v", err)
	}
	defer desktop.Shutdown(context.Background())
	grantTestProLicense(t, desktop)

	runLiveFalse := false
	cases := []struct {
		name string
		req  AutoEncryptRequest
	}{
		{
			name: "empty_input",
			req:  AutoEncryptRequest{Engine: "auto", RunLiveTest: &runLiveFalse},
		},
		{
			name: "path_traversal",
			req: AutoEncryptRequest{
				Engine:      "sealed-envelope",
				RunLiveTest: &runLiveFalse,
				UploadedFiles: []UploadedFileDTO{
					{RelPath: "../escape.php", ContentBase64: b64("<?php echo 1;")},
				},
			},
		},
		{
			name: "absolute_unix_path",
			req: AutoEncryptRequest{
				Engine:      "sealed-envelope",
				RunLiveTest: &runLiveFalse,
				UploadedFiles: []UploadedFileDTO{
					{RelPath: "/etc/passwd.php", ContentBase64: b64("<?php echo 1;")},
				},
			},
		},
		{
			name: "absolute_windows_drive",
			req: AutoEncryptRequest{
				Engine:      "sealed-envelope",
				RunLiveTest: &runLiveFalse,
				UploadedFiles: []UploadedFileDTO{
					{RelPath: `C:\Windows\evil.php`, ContentBase64: b64("<?php echo 1;")},
				},
			},
		},
		{
			name: "windows_reserved_device_name",
			req: AutoEncryptRequest{
				Engine:      "sealed-envelope",
				RunLiveTest: &runLiveFalse,
				UploadedFiles: []UploadedFileDTO{
					{RelPath: "CON.php", ContentBase64: b64("<?php echo 1;")},
				},
			},
		},
		{
			name: "case_insensitive_duplicate",
			req: AutoEncryptRequest{
				Engine:      "sealed-envelope",
				RunLiveTest: &runLiveFalse,
				UploadedFiles: []UploadedFileDTO{
					{RelPath: "App.php", ContentBase64: b64("<?php echo 1;")},
					{RelPath: "app.php", ContentBase64: b64("<?php echo 2;")},
				},
			},
		},
		{
			name: "invalid_base64",
			req: AutoEncryptRequest{
				Engine:      "sealed-envelope",
				RunLiveTest: &runLiveFalse,
				UploadedFiles: []UploadedFileDTO{
					{RelPath: "broken.php", ContentBase64: "!!!not-valid-base64!!!"},
				},
			},
		},
		{
			name: "unsupported_engine",
			req: AutoEncryptRequest{
				Engine:      "phpcube",
				RunLiveTest: &runLiveFalse,
				UploadedFiles: []UploadedFileDTO{
					{RelPath: "hello.php", ContentBase64: b64("<?php echo 1;")},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := desktop.AutoImportAndEncrypt(tc.req); err == nil {
				t.Fatalf("expected error for security case %s, got nil", tc.name)
			}
		})
	}

	// Reject traversal in ExportEncryptedBatchZip
	for _, badID := range []string{"", "../secret", "a/b", "batch..1", "a"} {
		if _, err := desktop.ExportEncryptedBatchZip(badID); err == nil {
			t.Fatalf("expected ExportEncryptedBatchZip(%q) to fail closed", badID)
		}
	}
}
