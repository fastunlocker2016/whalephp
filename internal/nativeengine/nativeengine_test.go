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
	if demo.SecurityChecksPassed != 12 || demo.SecurityChecksTotal != 12 {
		t.Fatalf("expected 12/12 security checks passed, got %d/%d: %+v", demo.SecurityChecksPassed, demo.SecurityChecksTotal, demo.SecurityChecks)
	}
	if !strings.Contains(demo.ProtectedPreviewHeader, "/* WHALEPHP:B64:") {
		t.Fatalf("expected WPHP04 armored preview header, got: %s", demo.ProtectedPreviewHeader)
	}

	// Also prove full protection.Pipeline integration with EngineWhalePHPNative + Ed25519 manifest + AN-001..AN-006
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
		Engine:              protection.EngineWhalePHPNative,
		ProductID:           "whalephp-native-pipeline-test",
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
		t.Fatalf("protection.Pipeline with EngineWhalePHPNative failed: %v", err)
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
    'loader' => whalephp_info(),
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

	adapter := &Adapter{WorkspaceRoot: root, EncoderPath: st.EncoderPath, PHPBinary: st.PHPBinary, LoaderPath: st.LoaderPath}
	// Encrypt LegacyVault with keyOld (rot-2026-q4)
	if _, err := adapter.Encode(ctx, protection.VendorEncodeRequest{
		Engine:       protection.EngineWhalePHPNative,
		WorkInputDir: srcDir,
		WorkOutDir:   outDir,
		Files:        []string{"app/LegacyVault.php"},
		Options: map[string]string{
			"master_key_hex":   keyOld.MasterKeyHex,
			"signing_seed_hex": keyOld.SigningSeedHex,
			"product_id":       "whalephp-rotation-test",
			"key_id":           keyOld.KeyID,
			"allowed_domain":   "localhost,127.0.0.1",
			"strict_runtime":   "true",
		},
	}); err != nil {
		t.Fatalf("encode LegacyVault with old key: %v", err)
	}
	// Encrypt ModernVault & index.php with keyNew (rot-2027-q1)
	if _, err := adapter.Encode(ctx, protection.VendorEncodeRequest{
		Engine:       protection.EngineWhalePHPNative,
		WorkInputDir: srcDir,
		WorkOutDir:   outDir,
		Files:        []string{"app/ModernVault.php", "index.php"},
		Options: map[string]string{
			"master_key_hex":   keyNew.MasterKeyHex,
			"signing_seed_hex": keyNew.SigningSeedHex,
			"product_id":       "whalephp-rotation-test",
			"key_id":           keyNew.KeyID,
			"allowed_domain":   "localhost,127.0.0.1",
			"strict_runtime":   "true",
		},
	}); err != nil {
		t.Fatalf("encode ModernVault/index with new key: %v", err)
	}

	// Write single 0600 multi-key keyring file supporting BOTH rot-2026-q4 and rot-2027-q1
	keyringPath := filepath.Join(workDir, "whalephp.keyring")
	keyringBody := "# WhalePHP Production Keyring (Zero-Downtime Key Rotation)\n" +
		"key." + keyOld.KeyID + ".master=" + keyOld.MasterKeyHex + "\n" +
		"key." + keyOld.KeyID + ".public=" + keyOld.PublicKeyHex + "\n" +
		"key." + keyNew.KeyID + ".master=" + keyNew.MasterKeyHex + "\n" +
		"key." + keyNew.KeyID + ".public=" + keyNew.PublicKeyHex + "\n"
	if err := os.WriteFile(keyringPath, []byte(keyringBody), 0o600); err != nil {
		t.Fatal(err)
	}

	runEnv := cleanEnv(map[string]string{
		"WHALEPHP_SERVER_HOST": "127.0.0.1",
	})
	stdout, stderr, code, err := runBounded(
		ctx,
		10*time.Second,
		outDir,
		runEnv,
		st.PHPBinary,
		"-d", "extension="+st.LoaderPath,
		"-d", "whalephp.key_file="+keyringPath,
		"-d", "whalephp.disable_core_dumps=1",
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
			RevocationSupported  bool   `json:"revocation_supported"`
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
	if !result.Loader.DisableCoreDumps || !result.Loader.KeyRotationSupported || !result.Loader.RevocationSupported || result.Loader.UsesUserlandEval {
		t.Fatalf("unexpected loader hardening posture: %+v", result.Loader)
	}
	if !result.Loader.HasMasterKey || !result.Loader.HasPublicKey || result.Loader.ProtectedFilesLoaded != 3 {
		t.Fatalf("unexpected loader key/count state: %+v", result.Loader)
	}

	// Verify keyring file `revoked.<key_id>=1` instantly blocks keyOld fail-closed
	revokedKeyringPath := filepath.Join(workDir, "whalephp-revoked.keyring")
	if err := os.WriteFile(revokedKeyringPath, []byte(keyringBody+"revoked."+keyOld.KeyID+"=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rOut, rErr, rCode, _ := runBounded(
		ctx,
		10*time.Second,
		outDir,
		runEnv,
		st.PHPBinary,
		"-d", "extension="+st.LoaderPath,
		"-d", "whalephp.key_file="+revokedKeyringPath,
		filepath.Join(outDir, "index.php"),
	)
	if rCode == 0 || !strings.Contains(rOut+rErr, "has been revoked") {
		t.Fatalf("expected keyring revoked.%s=1 to reject fail-closed, got code=%d out=%s err=%s", keyOld.KeyID, rCode, rOut, rErr)
	}

	// Verify whalephp.hide_error_paths=1 redacts filesystem paths on tampered artifact error
	tamperedPath := filepath.Join(outDir, "app", "ModernVault.php")
	rawBytes, err := os.ReadFile(tamperedPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tamperedPath, tamperProtectedBytes(rawBytes), 0o644); err != nil {
		t.Fatal(err)
	}
	tOut, tErr, tCode, _ := runBounded(
		ctx,
		10*time.Second,
		outDir,
		runEnv,
		st.PHPBinary,
		"-d", "extension="+st.LoaderPath,
		"-d", "whalephp.key_file="+keyringPath,
		"-d", "whalephp.hide_error_paths=1",
		filepath.Join(outDir, "index.php"),
	)
	combined := tOut + "\n" + tErr
	if tCode == 0 {
		t.Fatalf("expected tampered ModernVault.php to fail closed")
	}
	if !strings.Contains(combined, "[protected-script]") {
		t.Fatalf("expected [protected-script] redacted marker under whalephp.hide_error_paths=1, got: %s", combined)
	}
}

func TestLiveNativeBytecodeWPHP03AndABIMismatch(t *testing.T) {
	ctx := context.Background()
	root := repoRootForTest(t)
	st := Discover(ctx, root, "")
	if !st.Ready {
		t.Skipf("native binaries not built in this runner (%s); skipping WPHP03 bytecode test", st.Notes)
	}
	if !st.BytecodeSupported || st.BytecodeFormat != "WPHPBC04" {
		t.Fatalf("expected BytecodeSupported=true and BytecodeFormat=WPHPBC04, got %+v", st)
	}
	if !st.BuilderReady || st.BuilderPath == "" || st.BuildProfile != "runtime-only" {
		t.Fatalf("expected runtime-only loader + ready builder extension, got profile=%q builderReady=%v builderPath=%q", st.BuildProfile, st.BuilderReady, st.BuilderPath)
	}

	workDir := t.TempDir()
	srcDir := filepath.Join(workDir, "src")
	outBC := filepath.Join(workDir, "out-bc")
	outV1 := filepath.Join(workDir, "out-v1")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Complex PHP 8.1+ source using strict_types, enum, trait, attribute, match, arrow fn, docblock, local vars
	sampleSrc := `<?php
declare(strict_types=1);

/** TOP_SECRET_INTERNAL_DOCBLOCK_ZERO_SOURCE */
#[\Attribute]
final class BcMeta { public function __construct(public string $tag) {} }

enum Mode: string { case Fast = 'fast'; case Safe = 'safe'; }
trait HelperTrait {
    private function mul(int $a): int {
        $secretMultiplierLocal = 7;
        return $a * $secretMultiplierLocal;
    }
}

#[BcMeta('wphp04')]
final class BytecodeProbe {
    use HelperTrait;
    public function run(Mode $m): array {
        $base = match ($m) { Mode::Fast => 6, Mode::Safe => 9 };
        $f = fn(int $x): int => $this->mul($x);
        return ['val' => $f($base), 'doc' => (new \ReflectionClass(self::class))->getDocComment(), 'loader' => whalephp_info()];
    }
}
echo json_encode((new BytecodeProbe())->run(Mode::Safe));
`
	srcFile := filepath.Join(srcDir, "probe.php")
	if err := os.WriteFile(srcFile, []byte(sampleSrc), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Verify raw WPHPBC04 binary bytecode (String Vault) contains ZERO PHP source, ZERO docblocks, ZERO plaintext strings
	bcFile := filepath.Join(workDir, "probe.bc")
	if err := CompileFileToBytecode(ctx, st.PHPBinary, st.BuilderPath, srcFile, bcFile); err != nil {
		t.Fatalf("CompileFileToBytecode failed: %v", err)
	}
	bcBytes, err := os.ReadFile(bcFile)
	if err != nil {
		t.Fatal(err)
	}
	if len(bcBytes) < 36 || string(bcBytes[:8]) != "WPHPBC04" {
		t.Fatalf("expected WPHPBC04 magic, got len=%d prefix=%q", len(bcBytes), string(bcBytes[:min(8, len(bcBytes))]))
	}
	for _, forbidden := range []string{"<?php", "TOP_SECRET_INTERNAL_DOCBLOCK", "final class BytecodeProbe", "match ($m)", "secretMultiplierLocal", "wphp04"} {
		if strings.Contains(string(bcBytes), forbidden) {
			t.Fatalf("WPHPBC04 bytecode unexpectedly contained raw source/plaintext string %q", forbidden)
		}
	}

	// 2. Generate keys and test BOTH WPHP04 armored bytecode AND WPHP01 explicit backward-compat mode
	kgOut, kgErr, kgCode, err := runBounded(ctx, 10*time.Second, "", cleanEnv(nil), st.EncoderPath, "keygen", "--key-id", "bc-abi-k1")
	if err != nil || kgCode != 0 {
		t.Fatalf("keygen failed: %s %v", kgErr, err)
	}
	var keys keygenJSON
	if err := json.Unmarshal([]byte(strings.TrimSpace(kgOut)), &keys); err != nil {
		t.Fatal(err)
	}
	runEnv := cleanEnv(map[string]string{
		"WHALEPHP_MASTER_KEY": keys.MasterKeyHex,
		"WHALEPHP_PUBLIC_KEY": keys.PublicKeyHex,
	})

	adapter := &Adapter{WorkspaceRoot: root, EncoderPath: st.EncoderPath, PHPBinary: st.PHPBinary, LoaderPath: st.LoaderPath, BuilderPath: st.BuilderPath}
	if _, err := adapter.Encode(ctx, protection.VendorEncodeRequest{
		Engine:       protection.EngineWhalePHPNative,
		WorkInputDir: srcDir,
		WorkOutDir:   outBC,
		Files:        []string{"probe.php"},
		Options: map[string]string{
			"master_key_hex":   keys.MasterKeyHex,
			"signing_seed_hex": keys.SigningSeedHex,
			"product_id":       "bc-probe",
			"key_id":           keys.KeyID,
			"bytecode":         "true",
			"armored":          "true",
			"opaque_path_hash": "true",
		},
	}); err != nil {
		t.Fatalf("WPHP03 encode failed: %v", err)
	}

	sealedProbe, err := os.ReadFile(filepath.Join(outBC, "probe.php"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sealedProbe), "/* WHALEPHP:B64:") || strings.Contains(string(sealedProbe), "probe.php") {
		t.Fatalf("expected WPHP03 armored ASCII file with zero disk filename leakage, got: %s", string(sealedProbe[:min(300, len(sealedProbe))]))
	}

	outJSON, stderr, code, err := runBounded(ctx, 10*time.Second, outBC, runEnv, st.PHPBinary, "-d", "extension="+st.LoaderPath, filepath.Join(outBC, "probe.php"))
	if err != nil || code != 0 {
		t.Fatalf("WPHP03 live run failed (code=%d): %s %s", code, outJSON, stderr)
	}
	if !strings.Contains(outJSON, `"val":63`) || !strings.Contains(outJSON, `"doc":false`) || !strings.Contains(outJSON, `"bytecode_files_loaded":1`) {
		t.Fatalf("unexpected WPHP03 output: %s", outJSON)
	}

	// Explicit WPHP01 backward compatibility check (bytecode=false, armored=false)
	if _, err := adapter.Encode(ctx, protection.VendorEncodeRequest{
		Engine:       protection.EngineWhalePHPNative,
		WorkInputDir: srcDir,
		WorkOutDir:   outV1,
		Files:        []string{"probe.php"},
		Options: map[string]string{
			"master_key_hex":   keys.MasterKeyHex,
			"signing_seed_hex": keys.SigningSeedHex,
			"product_id":       "bc-probe",
			"key_id":           keys.KeyID,
			"bytecode":         "false",
			"armored":          "false",
			"opaque_path_hash": "false",
		},
	}); err != nil {
		t.Fatalf("WPHP01 encode failed: %v", err)
	}
	v1Out, v1Err, v1Code, err := runBounded(ctx, 10*time.Second, outV1, runEnv, st.PHPBinary, "-d", "extension="+st.LoaderPath, filepath.Join(outV1, "probe.php"))
	if err != nil || v1Code != 0 {
		t.Fatalf("WPHP01 live run failed (code=%d): %s %s", v1Code, v1Out, v1Err)
	}
	if !strings.Contains(v1Out, `"val":63`) || !strings.Contains(v1Out, `"bytecode_files_loaded":0`) || !strings.Contains(v1Out, `"protected_files_loaded":1`) {
		t.Fatalf("unexpected WPHP01 backward-compat output: %s", v1Out)
	}

	// 3. Negative fail-closed test: wrong ZEND_MODULE_API_NO inside WPHPBC03 header must fail closed cleanly
	wrongABI := append([]byte(nil), bcBytes...)
	wrongABI[8] ^= 0x01 // corrupt zend_module_api_no LE low byte
	wrongBCPath := filepath.Join(workDir, "wrong-abi.bc")
	wrongOutPath := filepath.Join(workDir, "wrong-abi.php")
	if err := os.WriteFile(wrongBCPath, wrongABI, 0o600); err != nil {
		t.Fatal(err)
	}
	encEnv := cleanEnv(map[string]string{
		"WHALEPHP_ENCODER_MASTER_KEY":   keys.MasterKeyHex,
		"WHALEPHP_ENCODER_SIGNING_SEED": keys.SigningSeedHex,
	})
	_, encErr, encCode, _ := runBounded(ctx, 10*time.Second, "", encEnv, st.EncoderPath,
		"encrypt", "--bytecode", "--armored", "--opaque-path-hash", "--semantic-stripped",
		"--in", wrongBCPath, "--out", wrongOutPath,
		"--rel-path", "wrong-abi.php", "--product", "bc-probe", "--key-id", keys.KeyID)
	if encCode != 0 {
		t.Fatalf("sealing wrong-abi test fixture failed: %s", encErr)
	}
	abiOut, abiErr, abiCode, _ := runBounded(ctx, 10*time.Second, workDir, runEnv, st.PHPBinary, "-d", "extension="+st.LoaderPath, wrongOutPath)
	if abiCode == 0 || !strings.Contains(abiOut+abiErr, "ABI mismatch") {
		t.Fatalf("expected WPHPBC03 ABI mismatch to fail closed, got code=%d out=%s err=%s", abiCode, abiOut, abiErr)
	}
}
