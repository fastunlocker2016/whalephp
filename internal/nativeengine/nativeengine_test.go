package nativeengine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/protection"
)

func repoRootForTest(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func TestDiscoverAndNegativeMissingEncoder(t *testing.T) {
	ctx := context.Background()
	st := Discover(ctx, t.TempDir(), "")
	if st.Format == "" || st.UsesUserlandEval {
		t.Fatalf("unexpected default status: %+v", st)
	}

	adapter := &Adapter{EncoderPath: filepath.Join(t.TempDir(), "does-not-exist-encoder")}
	_, err := adapter.Encode(ctx, protection.VendorEncodeRequest{
		Engine:       protection.EngineWALLPHPNative,
		WorkInputDir: t.TempDir(),
		WorkOutDir:   t.TempDir(),
		Files:        []string{"index.php"},
		Options: map[string]string{
			"master_key_hex":   "0000000000000000000000000000000000000000000000000000000000000000",
			"signing_seed_hex": "1111111111111111111111111111111111111111111111111111111111111111",
		},
	})
	if err == nil {
		t.Fatal("expected error for missing encoder binary")
	}
}

func TestLiveNativeServerDemoAndPipelineIntegration(t *testing.T) {
	ctx := context.Background()
	root := repoRootForTest(t)
	st := Discover(ctx, root, "")
	if !st.Ready {
		t.Skipf("native binaries not built in this runner (%s); skipping live Zend loader execution", st.Notes)
	}

	demo, err := RunLiveNativeDemo(ctx, root, "")
	if err != nil {
		t.Fatalf("RunLiveNativeDemo failed: %v", err)
	}
	if !demo.Passed {
		t.Fatalf("expected live native demo Passed=true, got: %+v", demo)
	}
	if !demo.SourceUnchanged || !demo.ZeroPlaintextOnDisk || demo.UsesUserlandEval {
		t.Fatalf("native invariants failed: sourceUnchanged=%v zeroPlain=%v eval=%v", demo.SourceUnchanged, demo.ZeroPlaintextOnDisk, demo.UsesUserlandEval)
	}
	if demo.HTTPStatus != 200 || !demo.OPcacheCompatible {
		t.Fatalf("HTTP=%d OPcache=%v", demo.HTTPStatus, demo.OPcacheCompatible)
	}
	if demo.SecurityChecksPassed != 6 || demo.SecurityChecksTotal != 6 {
		t.Fatalf("expected 6/6 security checks passed, got %d/%d: %+v", demo.SecurityChecksPassed, demo.SecurityChecksTotal, demo.SecurityChecks)
	}

	// Also prove full protection.Pipeline integration with EngineWALLPHPNative + Ed25519 manifest + AN-001..AN-006
	srcDir := t.TempDir()
	outDir := filepath.Join(t.TempDir(), "protected-out")
	if err := os.WriteFile(filepath.Join(srcDir, "index.php"), []byte("<?php\ndeclare(strict_types=1);\necho 'pipeline-native-ok';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aesKey := make([]byte, 32)
	_, _ = rand.Read(aesKey)

	pipe := protection.NewPipeline(protection.WithVendorEncoder(NewAdapter(root)))
	res, err := pipe.Execute(ctx, protection.BuildRequest{
		SourcePath:          srcDir,
		OutputDir:           outDir,
		InputMode:           protection.InputModeDirectory,
		Engine:              protection.EngineWALLPHPNative,
		ProductID:           "wallphp-native-pipeline-test",
		KeyID:               "native-k1",
		EnvelopeKey:         aesKey,
		SigningPrivateKey:   priv,
		IncludeAIDirectives: true,
		VendorOptions: map[string]string{
			"allowed_domain": "localhost,127.0.0.1",
			"strict_runtime": "true",
		},
	})
	if err != nil {
		t.Fatalf("protection.Pipeline with EngineWALLPHPNative failed: %v", err)
	}
	if !res.SourceUnchanged || !res.IntegrityReport.Valid || len(res.AntiNullingFindings) != 0 {
		t.Fatalf("pipeline invariants failed: sourceUnchanged=%v manifest=%v antiNullFindings=%d", res.SourceUnchanged, res.IntegrityReport.Valid, len(res.AntiNullingFindings))
	}
}

func TestLiveNativeKeyRotationAndCommentStripping(t *testing.T) {
	ctx := context.Background()
	root := repoRootForTest(t)
	st := Discover(ctx, root, "")
	if !st.Ready {
		t.Skipf("native binaries not built in this runner (%s); skipping live key rotation test", st.Notes)
	}

	workDir := t.TempDir()
	srcDir := filepath.Join(workDir, "src")
	outDir := filepath.Join(workDir, "out")
	if err := os.MkdirAll(filepath.Join(srcDir, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(outDir, "app"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Generate two distinct key pairs for zero-downtime key rotation
	genKey := func(keyID string) keygenJSON {
		t.Helper()
		out, stderr, code, err := runBounded(ctx, 10*time.Second, "", cleanEnv(nil), st.EncoderPath, "keygen", "--key-id", keyID)
		if err != nil || code != 0 {
			t.Fatalf("keygen %s failed (code=%d): %s %v", keyID, code, stderr, err)
		}
		var kg keygenJSON
		if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &kg); err != nil {
			t.Fatalf("parse keygen %s JSON: %v", keyID, err)
		}
		return kg
	}
	keyOld := genKey("rot-2026-q4")
	keyNew := genKey("rot-2027-q1")

	legacySrc := `<?php
declare(strict_types=1);

/**
 * CONFIDENTIAL_INTERNAL_DOCBLOCK_MUST_BE_STRIPPED
 * @author Internal Core Team
 */
#[\Attribute(\Attribute::TARGET_CLASS)]
final class WallphpTag {
    public function __construct(public string $tier) {}
}

#[WallphpTag('enterprise')]
final class LegacyVault {
    // INTERNAL_LINE_NOTE_DROP_ME
    public static function code(): string {
        return 'LEGACY-KEY-OK:' . 'https://wallphp.example/#keep';
    }
}
`
	modernSrc := `<?php
declare(strict_types=1);

final class ModernVault {
    # HASH_NOTE_DROP_ME
    public static function code(): string {
        return/*inline-drop*/'MODERN-KEY-OK';
    }
}
`
	indexSrc := `<?php
declare(strict_types=1);

require_once __DIR__ . '/app/LegacyVault.php';
require_once __DIR__ . '/app/ModernVault.php';

$rc = new ReflectionClass('LegacyVault');
$attrs = $rc->getAttributes('WallphpTag');
$tagTier = count($attrs) === 1 ? $attrs[0]->newInstance()->tier : 'missing';

echo json_encode([
    'legacy' => LegacyVault::code(),
    'modern' => ModernVault::code(),
    'docblock_stripped' => ($rc->getDocComment() === false),
    'attribute_tier' => $tagTier,
    'loader' => wallphp_loader_info(),
]);
`
	if err := os.WriteFile(filepath.Join(srcDir, "app", "LegacyVault.php"), []byte(legacySrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "app", "ModernVault.php"), []byte(modernSrc), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "index.php"), []byte(indexSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	adapter := &Adapter{EncoderPath: st.EncoderPath}
	// Encrypt LegacyVault with keyOld (rot-2026-q4)
	if _, err := adapter.Encode(ctx, protection.VendorEncodeRequest{
		Engine:       protection.EngineWALLPHPNative,
		WorkInputDir: srcDir,
		WorkOutDir:   outDir,
		Files:        []string{"app/LegacyVault.php"},
		Options: map[string]string{
			"master_key_hex":   keyOld.MasterKeyHex,
			"signing_seed_hex": keyOld.SigningSeedHex,
			"product_id":       "wallphp-rotation-test",
			"key_id":           keyOld.KeyID,
			"allowed_domain":   "localhost,127.0.0.1",
			"strict_runtime":   "true",
		},
	}); err != nil {
		t.Fatalf("encode LegacyVault with old key: %v", err)
	}
	// Encrypt ModernVault & index.php with keyNew (rot-2027-q1)
	if _, err := adapter.Encode(ctx, protection.VendorEncodeRequest{
		Engine:       protection.EngineWALLPHPNative,
		WorkInputDir: srcDir,
		WorkOutDir:   outDir,
		Files:        []string{"app/ModernVault.php", "index.php"},
		Options: map[string]string{
			"master_key_hex":   keyNew.MasterKeyHex,
			"signing_seed_hex": keyNew.SigningSeedHex,
			"product_id":       "wallphp-rotation-test",
			"key_id":           keyNew.KeyID,
			"allowed_domain":   "localhost,127.0.0.1",
			"strict_runtime":   "true",
		},
	}); err != nil {
		t.Fatalf("encode ModernVault/index with new key: %v", err)
	}

	// Write single 0600 multi-key keyring file supporting BOTH rot-2026-q4 and rot-2027-q1
	keyringPath := filepath.Join(workDir, "wallphp.keyring")
	keyringBody := "# WALLPHP Production Keyring (Zero-Downtime Key Rotation)\n" +
		"key." + keyOld.KeyID + ".master=" + keyOld.MasterKeyHex + "\n" +
		"key." + keyOld.KeyID + ".public=" + keyOld.PublicKeyHex + "\n" +
		"key." + keyNew.KeyID + ".master=" + keyNew.MasterKeyHex + "\n" +
		"key." + keyNew.KeyID + ".public=" + keyNew.PublicKeyHex + "\n"
	if err := os.WriteFile(keyringPath, []byte(keyringBody), 0o600); err != nil {
		t.Fatal(err)
	}

	runEnv := cleanEnv(map[string]string{
		"WALLPHP_SERVER_HOST": "127.0.0.1",
	})
	stdout, stderr, code, err := runBounded(
		ctx,
		10*time.Second,
		outDir,
		runEnv,
		st.PHPBinary,
		"-d", "extension="+st.LoaderPath,
		"-d", "wallphp.key_file="+keyringPath,
		"-d", "wallphp.disable_core_dumps=1",
		filepath.Join(outDir, "index.php"),
	)
	if err != nil || code != 0 {
		t.Fatalf("dual-key rotation PHP run failed (code=%d): stdout=%s stderr=%s err=%v", code, stdout, stderr, err)
	}

	var result struct {
		Legacy           string `json:"legacy"`
		Modern           string `json:"modern"`
		DocblockStripped bool   `json:"docblock_stripped"`
		AttributeTier    string `json:"attribute_tier"`
		Loader           struct {
			Version              string `json:"version"`
			DisableCoreDumps     bool   `json:"disable_core_dumps"`
			KeyRotationSupported bool   `json:"key_rotation_supported"`
			UsesUserlandEval     bool   `json:"uses_userland_eval"`
			HasMasterKey         bool   `json:"has_master_key"`
			HasPublicKey         bool   `json:"has_public_key"`
			ProtectedFilesLoaded int    `json:"protected_files_loaded"`
		} `json:"loader"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(stdout)), &result); err != nil {
		t.Fatalf("parse rotation PHP output %q: %v", stdout, err)
	}
	if result.Legacy != "LEGACY-KEY-OK:https://wallphp.example/#keep" {
		t.Fatalf("unexpected legacy module result: %q", result.Legacy)
	}
	if result.Modern != "MODERN-KEY-OK" {
		t.Fatalf("unexpected modern module result: %q", result.Modern)
	}
	if !result.DocblockStripped {
		t.Fatal("expected PHP docblock to be stripped from Zend runtime ReflectionClass::getDocComment()")
	}
	if result.AttributeTier != "enterprise" {
		t.Fatalf("expected PHP 8 #[WallphpTag('enterprise')] attribute to be preserved, got %q", result.AttributeTier)
	}
	if !result.Loader.DisableCoreDumps || !result.Loader.KeyRotationSupported || result.Loader.UsesUserlandEval {
		t.Fatalf("unexpected loader hardening posture: %+v", result.Loader)
	}
	if !result.Loader.HasMasterKey || !result.Loader.HasPublicKey || result.Loader.ProtectedFilesLoaded != 3 {
		t.Fatalf("unexpected loader key/count state: %+v", result.Loader)
	}

	// Verify wallphp.hide_error_paths=1 redacts filesystem paths on tampered artifact error
	tamperedPath := filepath.Join(outDir, "app", "ModernVault.php")
	rawBytes, err := os.ReadFile(tamperedPath)
	if err != nil {
		t.Fatal(err)
	}
	rawBytes[len(rawBytes)-1] ^= 0xff
	if err := os.WriteFile(tamperedPath, rawBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	tOut, tErr, tCode, _ := runBounded(
		ctx,
		10*time.Second,
		outDir,
		runEnv,
		st.PHPBinary,
		"-d", "extension="+st.LoaderPath,
		"-d", "wallphp.key_file="+keyringPath,
		"-d", "wallphp.hide_error_paths=1",
		filepath.Join(outDir, "index.php"),
	)
	combined := tOut + "\n" + tErr
	if tCode == 0 {
		t.Fatalf("expected tampered ModernVault.php to fail closed")
	}
	if !strings.Contains(combined, "[protected-script]") {
		t.Fatalf("expected [protected-script] redacted marker under wallphp.hide_error_paths=1, got: %s", combined)
	}
}
