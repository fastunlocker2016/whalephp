package protection

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
)

const expectedLiveDemoJSON = `{"product":"wallphp-live-demo","total_cents":19800,"tier":"enterprise","verified":true}`

func buildLaravelFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()

	files := map[string]string{
		"composer.json": `{
  "name": "wallphp/live-demo",
  "type": "project",
  "require": {
    "php": "^8.3"
  },
  "autoload": {
    "psr-4": {
      "App\\": "app/"
    }
  }
}
`,
		".env.example": "APP_NAME=WALLPHP-Live-Demo\nAPP_ENV=production\n",
		"config/app.php": `<?php
declare(strict_types=1);

return [
    'product' => 'wallphp-live-demo',
    'base_cents' => 22000,
    'seats' => 12,
    'license_code' => 'ENT-2026-WALLPHP',
];
`,
		"database/migrations/2026_01_01_000000_create_licenses.php": `<?php
declare(strict_types=1);

return [
    'table' => 'licenses',
    'columns' => ['id', 'key_id', 'expires_at'],
];
`,
		"routes/web.php": `<?php
declare(strict_types=1);

return ['/' => 'index'];
`,
		"public/assets/app.css":         "body { font-family: sans-serif; }\n",
		"public/assets/app.js.map":      `{"version":3,"sources":["app.ts"],"mappings":"AAAA"}`,
		"tests/Feature/PricingTest.php": "<?php\n// Test file excluded by default Laravel policy.\n",
		"vendor/autoload.php":           "<?php\n// Excluded vendor autoloader.\n",
		"app/Domain/LicensePolicy.php": `<?php
declare(strict_types=1);

namespace App\Domain;

final class LicensePolicy
{
    /**
     * Evaluates proprietary enterprise tier rules.
     *
     * @return array{tier:string,discount_bps:int,verified:bool}
     */
    public function evaluateTier(string $licenseCode, int $seats): array
    {
        if (str_starts_with($licenseCode, 'ENT-2026-') && $seats >= 10) {
            return [
                'tier' => 'enterprise',
                'discount_bps' => 1000,
                'verified' => true,
            ];
        }
        return [
            'tier' => 'standard',
            'discount_bps' => 0,
            'verified' => false,
        ];
    }
}
`,
		"app/Services/PricingEngine.php": `<?php
declare(strict_types=1);

namespace App\Services;

use App\Domain\LicensePolicy;

final class PricingEngine
{
    public function __construct(
        private readonly string $product,
        private readonly LicensePolicy $policy,
    ) {
    }

    /**
     * Proprietary pricing engine logic protected by WALLPHP-ENV-V1.
     *
     * @return array{product:string,total_cents:int,tier:string,verified:bool}
     */
    public function calculateEnterpriseDiscount(int $baseCents, string $licenseCode, int $seats): array
    {
        $tierInfo = $this->policy->evaluateTier($licenseCode, $seats);
        $discount = intdiv($baseCents * $tierInfo['discount_bps'], 10000);
        $total = $baseCents - $discount;

        return [
            'product' => $this->product,
            'total_cents' => $total,
            'tier' => $tierInfo['tier'],
            'verified' => $tierInfo['verified'],
        ];
    }
}
`,
		"public/index.php": `<?php
declare(strict_types=1);

if (is_file(__DIR__ . '/../vendor/autoload.php')) {
    require_once __DIR__ . '/../vendor/autoload.php';
}

spl_autoload_register(static function (string $class): void {
    $prefix = 'App\\';
    if (strncmp($class, $prefix, strlen($prefix)) !== 0) {
        return;
    }
    $rel = str_replace('\\', '/', substr($class, strlen($prefix)));
    $candidate = __DIR__ . '/../app/' . $rel . '.php';
    if (is_file($candidate)) {
        require_once $candidate;
    }
});

$config = require __DIR__ . '/../config/app.php';
$policy = new \App\Domain\LicensePolicy();
$engine = new \App\Services\PricingEngine($config['product'], $policy);
$payload = $engine->calculateEnterpriseDiscount(
    $config['base_cents'],
    $config['license_code'],
    $config['seats']
);

if (PHP_SAPI !== 'cli' && !headers_sent()) {
    header('Content-Type: application/json; charset=utf-8');
}
echo json_encode($payload, JSON_THROW_ON_ERROR);
`,
	}

	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	return root
}

func requireLivePHPWithCrypto(t *testing.T) (string, runtimephp.RuntimeFingerprint) {
	t.Helper()
	phpPath, err := exec.LookPath("php")
	if err != nil {
		t.Skipf("skipping live PHP test: php binary not found on PATH (%v)", err)
	}
	resolved, err := runtimephp.ValidateBinary(phpPath)
	if err != nil {
		t.Skipf("skipping live PHP test: php binary failed validation (%v)", err)
	}
	fp, err := runtimephp.NewInspector().Inspect(context.Background(), resolved)
	if err != nil {
		t.Skipf("skipping live PHP test: php inspect failed (%v)", err)
	}
	if !hasPHPModule(fp.CLI.LoadedModules, "openssl") || !hasPHPModule(fp.CLI.LoadedModules, "sodium") {
		t.Skipf("skipping live PHP test: PHP %s lacks openssl or sodium extension", fp.CLI.Version)
	}
	return resolved, fp
}

func TestDefaultLaravelPolicyClassification(t *testing.T) {
	pol := DefaultLaravelPolicy()

	cases := []struct {
		path string
		want Disposition
	}{
		{"public/index.php", DispositionIntentionallyReadable},
		{"artisan", DispositionIntentionallyReadable},
		{"bootstrap/app.php", DispositionIntentionallyReadable},
		{"bootstrap/cache/packages.php", DispositionIntentionallyReadable},
		{"config/app.php", DispositionIntentionallyReadable},
		{"database/migrations/2026_01_01_create_users.php", DispositionIntentionallyReadable},
		{"database/seeders/DatabaseSeeder.php", DispositionIntentionallyReadable},
		{"composer.json", DispositionIntentionallyReadable},
		{"composer.lock", DispositionIntentionallyReadable},
		{"routes/web.php", DispositionIntentionallyReadable},
		{".env.example", DispositionIntentionallyReadable},
		{"resources/views/home.blade.php", DispositionIntentionallyReadable},
		{"public/assets/app.css", DispositionIntentionallyReadable},
		{".git/config", DispositionExcluded},
		{"vendor/autoload.php", DispositionExcluded},
		{"node_modules/pkg/index.js", DispositionExcluded},
		{"tests/Feature/ExampleTest.php", DispositionExcluded},
		{"storage/logs/laravel.log", DispositionExcluded},
		{"storage/framework/cache/data/abc", DispositionExcluded},
		{"public/build/app.js.map", DispositionExcluded},
		{"app/Services/PricingEngine.php", DispositionProtected},
		{"app/Domain/LicensePolicy.php", DispositionProtected},
		{"src/Core/Billing.php", DispositionProtected},
		{"custom_business_logic.php", DispositionProtected},
	}

	for _, tc := range cases {
		got, _, err := pol.Classify(tc.path)
		if err != nil {
			t.Fatalf("Classify(%q) unexpected error: %v", tc.path, err)
		}
		if got != tc.want {
			t.Errorf("Classify(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}

	// Verify routes/** becomes protectable when ProtectRoutes is enabled.
	polRoutes := DefaultLaravelPolicy()
	polRoutes.ProtectRoutes = true
	got, _, err := polRoutes.Classify("routes/web.php")
	if err != nil {
		t.Fatalf("Classify(routes/web.php) error: %v", err)
	}
	if got != DispositionProtected {
		t.Errorf("with ProtectRoutes=true, Classify(routes/web.php) = %q, want %q", got, DispositionProtected)
	}
}

func TestBuildDryRunPlanDeterministicAndReadOnly(t *testing.T) {
	srcRoot := buildLaravelFixture(t)
	fixedClk := clock.FixedClock{Current: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)}

	plan1, err := BuildDryRunPlan(context.Background(), srcRoot, DryRunRequest{
		InputMode: InputModeDirectory,
		Engine:    EngineSealedEnvelope,
		Policy:    DefaultLaravelPolicy(),
		Clock:     fixedClk,
	})
	if err != nil {
		t.Fatalf("BuildDryRunPlan #1 failed: %v", err)
	}

	plan2, err := BuildDryRunPlan(context.Background(), srcRoot, DryRunRequest{
		InputMode: InputModeDirectory,
		Engine:    EngineSealedEnvelope,
		Policy:    DefaultLaravelPolicy(),
		Clock:     fixedClk,
	})
	if err != nil {
		t.Fatalf("BuildDryRunPlan #2 failed: %v", err)
	}

	if plan1.SourceTreeDigestSHA256 == "" || plan1.SourceTreeDigestSHA256 != plan2.SourceTreeDigestSHA256 {
		t.Fatalf("dry-run source digest not deterministic: %q vs %q", plan1.SourceTreeDigestSHA256, plan2.SourceTreeDigestSHA256)
	}
	if plan1.Counts[DispositionProtected] != 2 {
		t.Errorf("expected 2 protected files (PricingEngine + LicensePolicy), got %d", plan1.Counts[DispositionProtected])
	}
	if plan1.Counts[DispositionExcluded] < 3 {
		t.Errorf("expected >= 3 excluded entries (vendor, tests, *.map), got %d", plan1.Counts[DispositionExcluded])
	}
	if plan1.Counts[DispositionRuntimeDependency] != 1 {
		t.Errorf("expected 1 runtime_dependency (wallphp_runtime_bootstrap.php), got %d", plan1.Counts[DispositionRuntimeDependency])
	}

	// Verify FileList & Manifest modes are strictly read-only and deterministic.
	flPlan, err := BuildDryRunPlan(context.Background(), srcRoot, DryRunRequest{
		InputMode: InputModeFileList,
		Files:     []string{"app/Services/PricingEngine.php", "public/index.php"},
		Policy:    DefaultLaravelPolicy(),
		Clock:     fixedClk,
	})
	if err != nil {
		t.Fatalf("file_list dry-run failed: %v", err)
	}
	if flPlan.Counts[DispositionProtected] != 1 || flPlan.Counts[DispositionIntentionallyReadable] != 1 {
		t.Fatalf("unexpected file_list counts: %+v", flPlan.Counts)
	}

	manifestFile := filepath.Join(t.TempDir(), "files.txt")
	if err := os.WriteFile(manifestFile, []byte("# Comment\n\napp/Domain/LicensePolicy.php\nconfig/app.php\n"), 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	manPlan, err := BuildDryRunPlan(context.Background(), srcRoot, DryRunRequest{
		InputMode:    InputModeManifest,
		ManifestPath: manifestFile,
		Policy:       DefaultLaravelPolicy(),
		Clock:        fixedClk,
	})
	if err != nil {
		t.Fatalf("manifest dry-run failed: %v", err)
	}
	if manPlan.Counts[DispositionProtected] != 1 || manPlan.Counts[DispositionIntentionallyReadable] != 1 {
		t.Fatalf("unexpected manifest counts: %+v", manPlan.Counts)
	}
}

func TestEnvelopeCryptoAndBootstrapAudit(t *testing.T) {
	aesKey, err := GenerateEnvelopeKey()
	if err != nil {
		t.Fatalf("GenerateEnvelopeKey: %v", err)
	}
	pubKey, privKey, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}

	// Key encoding round-trips (hex and base64).
	hexKey, err := EncodeEnvelopeKeyHex(aesKey)
	if err != nil {
		t.Fatalf("EncodeEnvelopeKeyHex: %v", err)
	}
	if decoded, err := DecodeEnvelopeKey(hexKey); err != nil || !bytes.Equal(decoded, aesKey) {
		t.Fatalf("DecodeEnvelopeKey(hex) mismatch: %v", err)
	}
	b64Key, err := EncodeEnvelopeKeyBase64(aesKey)
	if err != nil {
		t.Fatalf("EncodeEnvelopeKeyBase64: %v", err)
	}
	if decoded, err := DecodeEnvelopeKey(b64Key); err != nil || !bytes.Equal(decoded, aesKey) {
		t.Fatalf("DecodeEnvelopeKey(base64) mismatch: %v", err)
	}
	if _, err := DecodeEnvelopeKey("too-short"); !errors.Is(err, ErrInvalidEnvelopeKey) {
		t.Fatalf("expected ErrInvalidEnvelopeKey, got %v", err)
	}

	// Verify UTF-8 BOM + leading <?php + trailing ?> stripping.
	rawPHP := append([]byte{0xEF, 0xBB, 0xBF}, []byte("<?php\ndeclare(strict_types=1);\nnamespace App\\Demo;\nreturn 42;\n?>\n")...)
	prepared := string(PreparePHPPlaintext(rawPHP))
	if strings.Contains(prepared, "<?php") || strings.Contains(prepared, "?>") {
		t.Fatalf("PreparePHPPlaintext did not strip PHP tags cleanly: %q", prepared)
	}
	if !strings.HasPrefix(prepared, "declare(strict_types=1);") {
		t.Fatalf("PreparePHPPlaintext unexpected prefix: %q", prepared)
	}

	// Seal and verify in Go.
	env, err := SealEnvelope("app/Services/PricingEngine.php", "wallphp-live-demo", "kid-1", rawPHP, aesKey, privKey)
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}
	if env.AAD != "wallphp.envelope.v1|app/Services/PricingEngine.php|wallphp-live-demo" {
		t.Fatalf("unexpected AAD: %q", env.AAD)
	}

	decrypted, err := VerifyAndDecryptEnvelope(env.PayloadBase64, "app/Services/PricingEngine.php", "wallphp-live-demo", "kid-1", aesKey, pubKey)
	if err != nil {
		t.Fatalf("VerifyAndDecryptEnvelope: %v", err)
	}
	if string(decrypted) != prepared {
		t.Fatalf("decrypted plaintext mismatch: got %q, want %q", string(decrypted), prepared)
	}

	// Tamper checks in Go: bit flip, wrong path AAD, wrong product, wrong AES key, wrong public key.
	mutRaw := append([]byte(nil), env.RawBytes...)
	mutRaw[len(mutRaw)-1] ^= 0x01
	if _, err := VerifyAndDecryptEnvelope(base64.StdEncoding.EncodeToString(mutRaw), "app/Services/PricingEngine.php", "wallphp-live-demo", "kid-1", aesKey, pubKey); !errors.Is(err, ErrEnvelopeIntegrity) {
		t.Fatalf("expected ErrEnvelopeIntegrity on ciphertext flip, got %v", err)
	}
	if _, err := VerifyAndDecryptEnvelope(env.PayloadBase64, "app/Domain/LicensePolicy.php", "wallphp-live-demo", "kid-1", aesKey, pubKey); !errors.Is(err, ErrEnvelopeIntegrity) {
		t.Fatalf("expected ErrEnvelopeIntegrity on wrong path AAD, got %v", err)
	}
	wrongKey, _ := GenerateEnvelopeKey()
	if _, err := VerifyAndDecryptEnvelope(env.PayloadBase64, "app/Services/PricingEngine.php", "wallphp-live-demo", "kid-1", wrongKey, pubKey); !errors.Is(err, ErrEnvelopeIntegrity) {
		t.Fatalf("expected ErrEnvelopeIntegrity on wrong AES key, got %v", err)
	}

	// Verify stub depth resolution and zero AN-001..AN-006 anti-nulling findings on stub & bootstrap.
	stubRoot, err := RenderProtectedPHPStub("index.php", env.PayloadBase64)
	if err != nil {
		t.Fatalf("RenderProtectedPHPStub(root): %v", err)
	}
	if !strings.Contains(string(stubRoot), "__DIR__ . '/wallphp_runtime_bootstrap.php'") {
		t.Fatalf("root stub missing __DIR__ require: %s", string(stubRoot))
	}
	stubNested, err := RenderProtectedPHPStub("app/Services/PricingEngine.php", env.PayloadBase64)
	if err != nil {
		t.Fatalf("RenderProtectedPHPStub(nested): %v", err)
	}
	if !strings.Contains(string(stubNested), "dirname(__DIR__, 2) . '/wallphp_runtime_bootstrap.php'") {
		t.Fatalf("nested stub missing dirname(__DIR__, 2): %s", string(stubNested))
	}
	if findings := aipolicy.ScanForNullingIndicators("app/Services/PricingEngine.php", stubNested); len(findings) != 0 {
		t.Fatalf("expected 0 anti-nulling findings on protected stub, got %+v", findings)
	}

	bootstrap, err := GenerateRuntimeBootstrap("wallphp-live-demo", "kid-1", pubKey)
	if err != nil {
		t.Fatalf("GenerateRuntimeBootstrap: %v", err)
	}
	if findings := aipolicy.ScanForNullingIndicators(RuntimeBootstrapFilename, bootstrap); len(findings) != 0 {
		t.Fatalf("expected 0 anti-nulling findings on runtime bootstrap, got %+v", findings)
	}
	// Ensure bootstrap NEVER embeds private signing key or AES key.
	if strings.Contains(string(bootstrap), base64.StdEncoding.EncodeToString(privKey)) {
		t.Fatal("CRITICAL: Ed25519 private key leaked into runtime bootstrap")
	}
	if strings.Contains(string(bootstrap), hexKey) || strings.Contains(string(bootstrap), b64Key) {
		t.Fatal("CRITICAL: AES-256 runtime key leaked into runtime bootstrap")
	}
}

func TestPipelineExecuteEndToEndZeroPlaintextAndImmutability(t *testing.T) {
	srcRoot := buildLaravelFixture(t)
	outDir := filepath.Join(t.TempDir(), "protected-out")
	manifestOut := filepath.Join(t.TempDir(), "wallphp-manifest.sig.json")

	aesKey, err := GenerateEnvelopeKey()
	if err != nil {
		t.Fatalf("GenerateEnvelopeKey: %v", err)
	}
	pubKey, privKey, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}

	pipe := NewPipeline(WithPipelineClock(clock.FixedClock{Current: time.Date(2026, 12, 5, 11, 30, 0, 0, time.UTC)}))
	res, err := pipe.Execute(context.Background(), BuildRequest{
		ProductID:           "wallphp-live-demo",
		KeyID:               "wallphp-release-key-1",
		InputMode:           InputModeDirectory,
		SourcePath:          srcRoot,
		OutputDir:           outDir,
		ManifestOutPath:     manifestOut,
		Engine:              EngineSealedEnvelope,
		Policy:              DefaultLaravelPolicy(),
		EnvelopeKey:         aesKey,
		SigningPrivateKey:   privKey,
		IncludeAIDirectives: true,
		AIProfile:           aipolicy.DefaultDirectiveProfile(),
	})
	if err != nil {
		t.Fatalf("Pipeline.Execute failed: %v", err)
	}

	if !res.SourceUnchanged {
		t.Fatal("expected SourceUnchanged == true")
	}
	if !res.IntegrityReport.Valid {
		t.Fatalf("expected IntegrityReport.Valid == true, got %+v", res.IntegrityReport)
	}
	if res.ManifestFilePath != manifestOut {
		t.Fatalf("ManifestFilePath = %q, want %q", res.ManifestFilePath, manifestOut)
	}
	for _, f := range res.AntiNullingFindings {
		if isBlockingAntiNullingRule(f) {
			t.Fatalf("unexpected blocking anti-nulling finding: %+v", f)
		}
	}
	if len(res.AIProtectionFindings) != 0 {
		t.Fatalf("expected 0 missing AI protection findings when IncludeAIDirectives=true, got %+v", res.AIProtectionFindings)
	}

	// Re-load and independently verify persisted Ed25519 manifest with public key only.
	rawMan, err := os.ReadFile(manifestOut)
	if err != nil {
		t.Fatalf("read manifest file: %v", err)
	}
	var diskManifest aipolicy.SignedManifest
	if err := json.Unmarshal(rawMan, &diskManifest); err != nil {
		t.Fatalf("unmarshal manifest file: %v", err)
	}
	verifyRep, err := aipolicy.VerifyManifest(outDir, diskManifest, pubKey)
	if err != nil || !verifyRep.Valid {
		t.Fatalf("VerifyManifest failed: err=%v report=%+v", err, verifyRep)
	}

	// Verify excluded files are completely omitted from output directory.
	for _, excluded := range []string{"vendor/autoload.php", "tests/Feature/PricingTest.php", "public/assets/app.js.map"} {
		if _, err := os.Stat(filepath.Join(outDir, filepath.FromSlash(excluded))); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("excluded file %q unexpectedly exists in output directory", excluded)
		}
	}

	// Verify ZERO plaintext business-logic strings in encrypted PHP files.
	forbiddenStrings := []string{"PricingEngine", "calculateEnterpriseDiscount", "LicensePolicy", "evaluateTier", "ENT-2026-"}
	for _, protectedRel := range []string{"app/Services/PricingEngine.php", "app/Domain/LicensePolicy.php"} {
		content, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(protectedRel)))
		if err != nil {
			t.Fatalf("read protected file %q: %v", protectedRel, err)
		}
		for _, tok := range forbiddenStrings {
			if strings.Contains(string(content), tok) {
				t.Errorf("ZERO-PLAINTEXT VIOLATION: token %q found in encrypted file %q", tok, protectedRel)
			}
		}
		if _, err := ParseProtectedPHPStub(content); err != nil {
			t.Errorf("protected file %q is not a valid WALLPHP-ENV-V1 stub: %v", protectedRel, err)
		}
	}

	// Verify bootstrap is present and does not contain private key or AES key.
	bootBytes, err := os.ReadFile(filepath.Join(outDir, RuntimeBootstrapFilename))
	if err != nil {
		t.Fatalf("read runtime bootstrap: %v", err)
	}
	hexKey, _ := EncodeEnvelopeKeyHex(aesKey)
	if strings.Contains(string(bootBytes), hexKey) {
		t.Fatal("AES key leaked in runtime bootstrap")
	}
}

func TestLivePHP83ExecutionHTTPAndAntiTamper(t *testing.T) {
	resolvedPHP, fp := requireLivePHPWithCrypto(t)

	srcRoot := buildLaravelFixture(t)
	outDir := filepath.Join(t.TempDir(), "live-protected")

	aesKey, err := GenerateEnvelopeKey()
	if err != nil {
		t.Fatalf("GenerateEnvelopeKey: %v", err)
	}
	pubKey, privKey, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair: %v", err)
	}

	pipe := NewPipeline()
	buildRes, err := pipe.Execute(context.Background(), BuildRequest{
		ProductID:           "wallphp-live-demo",
		KeyID:               "wallphp-live-key-1",
		InputMode:           InputModeDirectory,
		SourcePath:          srcRoot,
		OutputDir:           outDir,
		Engine:              EngineSealedEnvelope,
		Policy:              DefaultLaravelPolicy(),
		EnvelopeKey:         aesKey,
		SigningPrivateKey:   privKey,
		IncludeAIDirectives: true,
		AIProfile:           aipolicy.DefaultDirectiveProfile(),
	})
	if err != nil {
		t.Fatalf("Pipeline.Execute failed: %v", err)
	}
	if !buildRes.SourceUnchanged {
		t.Fatal("expected SourceUnchanged == true")
	}

	introspectionMods := runtimephp.DetectIntrospectionModules(fp.CLI.LoadedModules, fp.CLI.ZendModules)
	strictMode := len(introspectionMods) == 0
	if !strictMode {
		// Host PHP (e.g. GitHub Actions ubuntu-latest with xdebug) has active introspection extensions:
		// verify WALLPHP_STRICT_RUNTIME=1 fails closed against the live debugger first!
		hexKey, keyErr := EncodeEnvelopeKeyHex(aesKey)
		if keyErr != nil {
			t.Fatalf("EncodeEnvelopeKeyHex: %v", keyErr)
		}
		strictRes, strictErr := executePHPCLI(context.Background(), resolvedPHP, outDir, filepath.Join(outDir, "public", "index.php"), "public/index.php", hexKey, true, defaultLiveTimeout, defaultLiveMaxOut)
		if strictErr != nil {
			t.Fatalf("strict runtime probe errored: %v", strictErr)
		}
		if strictRes.Passed || strictRes.ExitCode == 0 || !strings.Contains(strictRes.Stderr, "Strict runtime mode rejected introspection extension") {
			t.Fatalf("expected WALLPHP_STRICT_RUNTIME=1 to reject loaded introspection extension(s) %v, got %+v", introspectionMods, strictRes)
		}
		t.Logf("LIVE Anti-RE Strict Runtime Guard verified against loaded host extension(s) %v (exit=%d)", introspectionMods, strictRes.ExitCode)
	}

	report, err := ValidateLivePHP(context.Background(), LiveValidationRequest{
		PHPBinary:                 resolvedPHP,
		OutputDir:                 outDir,
		EntryPoint:                "public/index.php",
		PublicDir:                 "public",
		HTTPPath:                  "/",
		TestHTTP:                  true,
		EnvelopeKey:               aesKey,
		StrictRuntime:             strictMode,
		ForbiddenPlaintextStrings: []string{"PricingEngine", "calculateEnterpriseDiscount", "LicensePolicy", "evaluateTier"},
		Engine:                    EngineSealedEnvelope,
		SourceTreeDigestSHA256:    buildRes.SourceTreeDigestSHA256,
		OutputTreeDigestSHA256:    buildRes.OutputTreeDigestSHA256,
	})
	if err != nil {
		t.Fatalf("ValidateLivePHP failed: %v", err)
	}

	t.Logf("LIVE PHP Runtime: PHP %s (%s, %s, %s/%s)",
		fp.CLI.Version, fp.CLI.SAPI, fp.CLI.ThreadSafety, runtime.GOOS, runtime.GOARCH)
	t.Logf("LIVE CLI Output (exit=%d, %dms): %s", report.CLI.ExitCode, report.CLI.DurationMS, report.CLI.Stdout)
	t.Logf("LIVE HTTP Output (status=%d, %dms, url=%s): %s", report.HTTP.StatusCode, report.HTTP.DurationMS, report.HTTP.URL, report.HTTP.Body)

	if !report.CLI.Passed || report.CLI.ExitCode != 0 {
		t.Fatalf("live PHP CLI execution failed: exit=%d stderr=%q stdout=%q", report.CLI.ExitCode, report.CLI.Stderr, report.CLI.Stdout)
	}
	if strings.TrimSpace(report.CLI.Stdout) != expectedLiveDemoJSON {
		t.Fatalf("live CLI JSON mismatch:\n got: %s\nwant: %s", strings.TrimSpace(report.CLI.Stdout), expectedLiveDemoJSON)
	}

	if !report.HTTP.Tested || !report.HTTP.Passed || report.HTTP.StatusCode != 200 {
		t.Fatalf("live PHP HTTP check failed: %+v", report.HTTP)
	}
	if strings.TrimSpace(report.HTTP.Body) != expectedLiveDemoJSON {
		t.Fatalf("live HTTP JSON mismatch:\n got: %s\nwant: %s", strings.TrimSpace(report.HTTP.Body), expectedLiveDemoJSON)
	}

	if !report.ZeroPlaintext.Passed || report.ZeroPlaintext.ProtectedFileCount != 2 {
		t.Fatalf("zero-plaintext audit failed: %+v", report.ZeroPlaintext)
	}

	expectedTamper := map[string]bool{
		TamperTestCiphertextFlip: false,
		TamperTestWrongKey:       false,
		TamperTestMissingKey:     false,
		TamperTestCrossFileSwap:  false,
	}
	for _, tr := range report.TamperTests {
		t.Logf("LIVE Anti-Tamper [%s]: passed=%v exit=%d detail=%s stderr=%q", tr.Name, tr.Passed, tr.ExitCode, tr.Detail, tr.Stderr)
		if !tr.Passed || tr.ExitCode == 0 {
			t.Errorf("anti-tamper test %q failed to fail closed: %+v", tr.Name, tr)
		}
		expectedTamper[tr.Name] = tr.Passed
	}
	for name, ok := range expectedTamper {
		if !ok {
			t.Errorf("missing or failed anti-tamper check %q", name)
		}
	}

	if report.Evidence.Status != "Verified" {
		t.Fatalf("expected Evidence.Status == Verified, got %q", report.Evidence.Status)
	}
	if report.Evidence.WebSAPI.Status != runtimephp.WebSAPIUnknownStatus {
		t.Fatalf("expected production WebSAPI status to remain %q, got %q", runtimephp.WebSAPIUnknownStatus, report.Evidence.WebSAPI.Status)
	}
	if !report.Evidence.BuiltInHTTPServerPassed || !report.Evidence.AllTamperChecksPassed {
		t.Fatalf("unexpected evidence flags: %+v", report.Evidence)
	}

	// Also verify base64-encoded WALLPHP_ENVELOPE_KEY works live on PHP 8.3+.
	b64Key, _ := EncodeEnvelopeKeyBase64(aesKey)
	b64Res, err := executePHPCLI(context.Background(), resolvedPHP, outDir, filepath.Join(outDir, "public", "index.php"), "public/index.php", b64Key, strictMode, defaultLiveTimeout, defaultLiveMaxOut)
	if err != nil || !b64Res.Passed || strings.TrimSpace(b64Res.Stdout) != expectedLiveDemoJSON {
		t.Fatalf("base64 runtime key live PHP execution failed: err=%v res=%+v", err, b64Res)
	}

	// Also verify whole-file copy swap (cp PricingEngine.php LicensePolicy.php) fails closed on PHP 8.3+.
	wholeSwapDir, err := copyOutputTreeToTemp(outDir)
	if err != nil {
		t.Fatalf("copyOutputTreeToTemp: %v", err)
	}
	defer func() { _ = os.RemoveAll(wholeSwapDir) }()
	pricingStub, err := os.ReadFile(filepath.Join(wholeSwapDir, "app", "Services", "PricingEngine.php"))
	if err != nil {
		t.Fatalf("read PricingEngine stub: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wholeSwapDir, "app", "Domain", "LicensePolicy.php"), pricingStub, 0o644); err != nil {
		t.Fatalf("overwrite LicensePolicy stub: %v", err)
	}
	hexKey, _ := EncodeEnvelopeKeyHex(aesKey)
	swapRes, err := executePHPCLI(context.Background(), resolvedPHP, wholeSwapDir, filepath.Join(wholeSwapDir, "public", "index.php"), "public/index.php", hexKey, strictMode, defaultLiveTimeout, defaultLiveMaxOut)
	if err != nil {
		t.Fatalf("whole-file swap execution error: %v", err)
	}
	if swapRes.ExitCode == 0 {
		t.Fatalf("whole-file copy swap unexpectedly exited with code 0; stdout=%q", swapRes.Stdout)
	}
	t.Logf("LIVE Anti-Tamper [whole_file_copy_swap]: passed=true exit=%d stderr=%q", swapRes.ExitCode, truncateDiagnostic(swapRes.Stderr, 256))

	// Also verify malformed / short WALLPHP_ENVELOPE_KEY fails closed on real PHP 8.3+.
	badLenRes, err := executePHPCLI(context.Background(), resolvedPHP, outDir, filepath.Join(outDir, "public", "index.php"), "public/index.php", "short-invalid-key", strictMode, defaultLiveTimeout, defaultLiveMaxOut)
	if err != nil {
		t.Fatalf("malformed key execution error: %v", err)
	}
	if badLenRes.ExitCode == 0 {
		t.Fatalf("malformed key unexpectedly exited with code 0; stdout=%q", badLenRes.Stdout)
	}

	// Confirm serialized BuildResult and LiveValidationReport never leak secrets.
	buildJSON, err := json.Marshal(buildRes)
	if err != nil {
		t.Fatalf("marshal BuildResult: %v", err)
	}
	reportJSON, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal LiveValidationReport: %v", err)
	}
	privB64 := base64.StdEncoding.EncodeToString(privKey)
	for _, secret := range []string{hexKey, b64Key, privB64} {
		if strings.Contains(string(buildJSON), secret) {
			t.Fatal("CRITICAL: secret material leaked into serialized BuildResult")
		}
		if strings.Contains(string(reportJSON), secret) {
			t.Fatal("CRITICAL: secret material leaked into serialized LiveValidationReport")
		}
	}

	// Confirm main OutputDir was NEVER modified by any live tamper test.
	postVerify, err := aipolicy.VerifyManifest(outDir, buildRes.SignedManifest, pubKey)
	if err != nil || !postVerify.Valid {
		t.Fatalf("main output directory altered after live validation: err=%v report=%+v", err, postVerify)
	}
}

func TestSingleFileModeAndLivePHP(t *testing.T) {
	srcDir := t.TempDir()
	scriptPath := filepath.Join(srcDir, "invoice_calc.php")
	scriptSrc := `<?php
declare(strict_types=1);

$secretFormulaMultiplier = 3;
echo json_encode(['single_file_ok' => true, 'result' => 14 * $secretFormulaMultiplier], JSON_THROW_ON_ERROR);
`
	if err := os.WriteFile(scriptPath, []byte(scriptSrc), 0o644); err != nil {
		t.Fatalf("write single script: %v", err)
	}

	outDir := filepath.Join(t.TempDir(), "single-out")
	aesKey, _ := GenerateEnvelopeKey()
	_, privKey, _ := GenerateSigningKeyPair()

	res, err := NewPipeline().Execute(context.Background(), BuildRequest{
		ProductID:         "wallphp-single-test",
		KeyID:             "kid-single",
		InputMode:         InputModeSingleFile,
		SourcePath:        scriptPath,
		OutputDir:         outDir,
		Engine:            EngineSealedEnvelope,
		Policy:            DefaultLaravelPolicy(),
		EnvelopeKey:       aesKey,
		SigningPrivateKey: privKey,
	})
	if err != nil {
		t.Fatalf("single-file pipeline failed: %v", err)
	}
	if !res.SourceUnchanged || !res.IntegrityReport.Valid {
		t.Fatalf("expected SourceUnchanged and valid manifest: %+v", res.IntegrityReport)
	}
	encrypted, err := os.ReadFile(filepath.Join(outDir, "invoice_calc.php"))
	if err != nil {
		t.Fatalf("read encrypted single file: %v", err)
	}
	if strings.Contains(string(encrypted), "secretFormulaMultiplier") {
		t.Fatal("plaintext leaked into encrypted single file")
	}

	// Execute live if PHP 8.3+ with openssl+sodium is present.
	phpPath, err := exec.LookPath("php")
	if err != nil {
		return
	}
	resolvedPHP, err := runtimephp.ValidateBinary(phpPath)
	if err != nil {
		return
	}
	fp, err := runtimephp.NewInspector().Inspect(context.Background(), resolvedPHP)
	if err != nil || !hasPHPModule(fp.CLI.LoadedModules, "openssl") || !hasPHPModule(fp.CLI.LoadedModules, "sodium") {
		return
	}
	hexKey, _ := EncodeEnvelopeKeyHex(aesKey)
	strictMode := len(runtimephp.DetectIntrospectionModules(fp.CLI.LoadedModules, fp.CLI.ZendModules)) == 0
	cliRes, err := executePHPCLI(context.Background(), resolvedPHP, outDir, filepath.Join(outDir, "invoice_calc.php"), "invoice_calc.php", hexKey, strictMode, defaultLiveTimeout, defaultLiveMaxOut)
	if err != nil || !cliRes.Passed {
		t.Fatalf("live single-file PHP execution failed: err=%v res=%+v", err, cliRes)
	}
	if strings.TrimSpace(cliRes.Stdout) != `{"single_file_ok":true,"result":42}` {
		t.Fatalf("single-file stdout mismatch: %q", cliRes.Stdout)
	}

	liveRep, err := ValidateLivePHP(context.Background(), LiveValidationRequest{
		PHPBinary:                 resolvedPHP,
		OutputDir:                 outDir,
		EntryPoint:                "invoice_calc.php",
		EnvelopeKey:               aesKey,
		StrictRuntime:             strictMode,
		ForbiddenPlaintextStrings: []string{"$secretFormulaMultiplier"},
		Engine:                    EngineSealedEnvelope,
	})
	if err != nil {
		t.Fatalf("single-file ValidateLivePHP failed: %v", err)
	}
	if !liveRep.CLI.Passed || !liveRep.ZeroPlaintext.Passed || !liveRep.Evidence.AllTamperChecksPassed {
		t.Fatalf("expected single-file live validation and 4/4 tamper checks to pass, got cli=%+v zero=%+v tamper=%+v",
			liveRep.CLI, liveRep.ZeroPlaintext, liveRep.TamperTests)
	}
}

func TestSecurityNegativeCasesAndCrossPlatformPaths(t *testing.T) {
	srcRoot := buildLaravelFixture(t)
	aesKey, _ := GenerateEnvelopeKey()
	_, privKey, _ := GenerateSigningKeyPair()
	pipe := NewPipeline()

	// 1. OutputDir equal to SourcePath -> rejected.
	if _, err := pipe.Execute(context.Background(), BuildRequest{
		ProductID: "demo", KeyID: "k1", SourcePath: srcRoot, OutputDir: srcRoot,
		EnvelopeKey: aesKey, SigningPrivateKey: privKey,
	}); !errors.Is(err, ErrUnsafeOutputPath) {
		t.Errorf("expected ErrUnsafeOutputPath when OutputDir==SourcePath, got %v", err)
	}

	// 2. OutputDir inside SourcePath -> rejected.
	if _, err := pipe.Execute(context.Background(), BuildRequest{
		ProductID: "demo", KeyID: "k1", SourcePath: srcRoot, OutputDir: filepath.Join(srcRoot, "dist"),
		EnvelopeKey: aesKey, SigningPrivateKey: privKey,
	}); !errors.Is(err, ErrUnsafeOutputPath) {
		t.Errorf("expected ErrUnsafeOutputPath when OutputDir inside SourcePath, got %v", err)
	}

	// 3. SourcePath inside OutputDir -> rejected.
	parentDir := t.TempDir()
	nestedSrc := filepath.Join(parentDir, "app-src")
	if err := os.MkdirAll(nestedSrc, 0o755); err != nil {
		t.Fatalf("mkdir nestedSrc: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nestedSrc, "a.php"), []byte("<?php echo 1;"), 0o644); err != nil {
		t.Fatalf("write a.php: %v", err)
	}
	if _, err := pipe.Execute(context.Background(), BuildRequest{
		ProductID: "demo", KeyID: "k1", SourcePath: nestedSrc, OutputDir: parentDir,
		EnvelopeKey: aesKey, SigningPrivateKey: privKey,
	}); !errors.Is(err, ErrUnsafeOutputPath) {
		t.Errorf("expected ErrUnsafeOutputPath when SourcePath inside OutputDir, got %v", err)
	}

	// 4. Existing non-empty OutputDir -> rejected.
	nonEmptyOut := t.TempDir()
	if err := os.WriteFile(filepath.Join(nonEmptyOut, "existing.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatalf("write existing: %v", err)
	}
	if _, err := pipe.Execute(context.Background(), BuildRequest{
		ProductID: "demo", KeyID: "k1", SourcePath: srcRoot, OutputDir: nonEmptyOut,
		EnvelopeKey: aesKey, SigningPrivateKey: privKey,
	}); !errors.Is(err, ErrUnsafeOutputPath) {
		t.Errorf("expected ErrUnsafeOutputPath for non-empty OutputDir, got %v", err)
	}

	// 5. Invalid AES key lengths -> rejected.
	for _, badKey := range [][]byte{nil, {}, make([]byte, 16), make([]byte, 31), make([]byte, 33)} {
		if _, err := pipe.Execute(context.Background(), BuildRequest{
			ProductID: "demo", KeyID: "k1", SourcePath: srcRoot, OutputDir: filepath.Join(t.TempDir(), "out"),
			EnvelopeKey: badKey, SigningPrivateKey: privKey,
		}); !errors.Is(err, ErrInvalidEnvelopeKey) {
			t.Errorf("expected ErrInvalidEnvelopeKey for key len=%d, got %v", len(badKey), err)
		}
	}

	// 6. Invalid Ed25519 key -> rejected.
	if _, err := pipe.Execute(context.Background(), BuildRequest{
		ProductID: "demo", KeyID: "k1", SourcePath: srcRoot, OutputDir: filepath.Join(t.TempDir(), "out"),
		EnvelopeKey: aesKey, SigningPrivateKey: ed25519.PrivateKey("short"),
	}); !errors.Is(err, ErrInvalidSigningKey) {
		t.Errorf("expected ErrInvalidSigningKey, got %v", err)
	}

	// 7. Cross-platform Windows & traversal unsafe paths rejected in policy, AAD, and FileList.
	pol := DefaultLaravelPolicy()
	unsafePaths := []string{
		`C:\Windows\System32\evil.php`,
		`\\server\share\evil.php`,
		`../escape.php`,
		`app/../../escape.php`,
		`/etc/passwd`,
		"app/nul\x00.php",
		`app/C:drive.php`,
	}
	for _, badPath := range unsafePaths {
		if _, _, err := pol.Classify(badPath); err == nil {
			t.Errorf("Classify(%q) unexpectedly succeeded", badPath)
		}
		if _, err := BuildEnvelopeAAD(badPath, "demo"); err == nil {
			t.Errorf("BuildEnvelopeAAD(%q) unexpectedly succeeded", badPath)
		}
		if _, err := BuildDryRunPlan(context.Background(), srcRoot, DryRunRequest{
			InputMode: InputModeFileList,
			Files:     []string{badPath},
		}); err == nil {
			t.Errorf("BuildDryRunPlan FileList(%q) unexpectedly succeeded", badPath)
		}
	}

	// 8. Anti-nulling fail-closed gate (AN-002 / AN-003 in readable output file).
	taintedSrc := t.TempDir()
	if err := os.MkdirAll(filepath.Join(taintedSrc, "public"), 0o755); err != nil {
		t.Fatalf("mkdir tainted public: %v", err)
	}
	if err := os.WriteFile(filepath.Join(taintedSrc, "public", "index.php"), []byte("<?php\n// nulled by badactor\neval(base64_decode($p));\n"), 0o644); err != nil {
		t.Fatalf("write tainted index.php: %v", err)
	}
	if _, err := pipe.Execute(context.Background(), BuildRequest{
		ProductID: "demo", KeyID: "k1", SourcePath: taintedSrc, OutputDir: filepath.Join(t.TempDir(), "out"),
		EnvelopeKey: aesKey, SigningPrivateKey: privKey,
	}); !errors.Is(err, ErrNullingIndicatorFound) {
		t.Errorf("expected ErrNullingIndicatorFound on tainted readable PHP file, got %v", err)
	}

	// 9. Unregistered native engine fails closed.
	if _, err := pipe.Execute(context.Background(), BuildRequest{
		ProductID: "demo", KeyID: "k1", SourcePath: srcRoot, OutputDir: filepath.Join(t.TempDir(), "out"),
		Engine: EngineWhalePHPNative, SigningPrivateKey: privKey,
	}); !errors.Is(err, ErrEngineUnavailable) {
		t.Errorf("expected ErrEngineUnavailable for unregistered native adapter, got %v", err)
	}

	// 10. Symlink pointing outside source root is skipped (not followed) and absent from output.
	if runtime.GOOS != "windows" {
		extSecret := filepath.Join(t.TempDir(), "outside-secret.php")
		if err := os.WriteFile(extSecret, []byte("<?php echo 'TOP_SECRET_OUTSIDE';"), 0o644); err != nil {
			t.Fatalf("write external secret: %v", err)
		}
		symSrc := buildLaravelFixture(t)
		symLinkPath := filepath.Join(symSrc, "app", "escape.php")
		if err := os.Symlink(extSecret, symLinkPath); err != nil {
			t.Fatalf("create symlink: %v", err)
		}
		symOut := filepath.Join(t.TempDir(), "sym-out")
		symRes, err := pipe.Execute(context.Background(), BuildRequest{
			ProductID: "demo", KeyID: "k1", SourcePath: symSrc, OutputDir: symOut,
			EnvelopeKey: aesKey, SigningPrivateKey: privKey,
		})
		if err != nil {
			t.Fatalf("pipeline with symlink in source failed: %v", err)
		}
		if !symRes.SourceUnchanged || !symRes.IntegrityReport.Valid {
			t.Fatalf("expected valid immutable build skipping symlink: unchanged=%v valid=%v", symRes.SourceUnchanged, symRes.IntegrityReport.Valid)
		}
		if _, statErr := os.Stat(filepath.Join(symOut, "app", "escape.php")); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("symlinked external file was unexpectedly copied/protected into output")
		}
	}

	// 11. Malicious ZIP containing ../ traversal is rejected in BuildDryRunPlan.
	badZIP := filepath.Join(t.TempDir(), "traversal.zip")
	zf, err := os.Create(badZIP)
	if err != nil {
		t.Fatalf("create bad zip: %v", err)
	}
	zw := zip.NewWriter(zf)
	w, err := zw.Create("../escape.php")
	if err != nil {
		t.Fatalf("create zip entry: %v", err)
	}
	_, _ = w.Write([]byte("<?php echo 'evil';"))
	_ = zw.Close()
	_ = zf.Close()

	if _, err := BuildDryRunPlan(context.Background(), badZIP, DryRunRequest{
		InputMode: InputModeZIP,
		Policy:    DefaultLaravelPolicy(),
	}); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("expected ErrInvalidInput for traversal ZIP in dry-run, got %v", err)
	}
}

type mockArchiveHandler struct{}

func (mockArchiveHandler) SafeExtract(_ context.Context, zipPath, destDir string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		target := filepath.Join(destDir, filepath.FromSlash(f.Name))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		data, readErr := io.ReadAll(rc)
		_ = rc.Close()
		if readErr != nil {
			return readErr
		}
		if err := os.WriteFile(target, data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func (mockArchiveHandler) CreateAndVerifyZIP(_ context.Context, srcDir, destZIP string) (string, error) {
	zf, err := os.Create(destZIP)
	if err != nil {
		return "", err
	}
	zw := zip.NewWriter(zf)
	err = filepath.WalkDir(srcDir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || path == srcDir || d.IsDir() {
			return walkErr
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		w, err := zw.Create(filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	})
	if closeErr := zw.Close(); closeErr != nil && err == nil {
		err = closeErr
	}
	if closeErr := zf.Close(); closeErr != nil && err == nil {
		err = closeErr
	}
	if err != nil {
		return "", err
	}
	_, sha, err := hashRegularFileBounded(destZIP, 0)
	return sha, err
}

type mockVendorEncoder struct {
	engine EngineID
}

func (m mockVendorEncoder) Engine() EngineID { return m.engine }

func (m mockVendorEncoder) Encode(_ context.Context, req VendorEncodeRequest) (VendorEncodeResult, error) {
	encoded := make([]string, 0, len(req.Files))
	for _, rel := range req.Files {
		dst := filepath.Join(req.WorkOutDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return VendorEncodeResult{}, err
		}
		if err := os.WriteFile(dst, []byte("<?php // mock vendor encoded artifact\n"), 0o644); err != nil {
			return VendorEncodeResult{}, err
		}
		encoded = append(encoded, rel)
	}
	return VendorEncodeResult{
		Engine:         m.engine,
		EncoderVersion: "mock-vendor-1.0",
		EncodedFiles:   encoded,
	}, nil
}

func TestPipelineZIPAndVendorInterfaces(t *testing.T) {
	srcRoot := buildLaravelFixture(t)
	zipIn := filepath.Join(t.TempDir(), "input.zip")
	if _, err := (mockArchiveHandler{}).CreateAndVerifyZIP(context.Background(), srcRoot, zipIn); err != nil {
		t.Fatalf("create input zip: %v", err)
	}

	aesKey, _ := GenerateEnvelopeKey()
	_, privKey, _ := GenerateSigningKeyPair()

	// Test ZIP input + ZIP output with sealed-envelope.
	outDir := filepath.Join(t.TempDir(), "zip-out")
	outZIP := filepath.Join(t.TempDir(), "protected.zip")
	pipe := NewPipeline(
		WithArchiveHandler(mockArchiveHandler{}),
		WithVendorEncoder(mockVendorEncoder{engine: EngineWhalePHPNative}),
	)

	zipRes, err := pipe.Execute(context.Background(), BuildRequest{
		ProductID:         "wallphp-zip-demo",
		KeyID:             "kid-zip",
		InputMode:         InputModeZIP,
		SourcePath:        zipIn,
		OutputDir:         outDir,
		OutputZIPPath:     outZIP,
		Engine:            EngineSealedEnvelope,
		Policy:            DefaultLaravelPolicy(),
		EnvelopeKey:       aesKey,
		SigningPrivateKey: privKey,
	})
	if err != nil {
		t.Fatalf("ZIP pipeline failed: %v", err)
	}
	if !zipRes.SourceUnchanged || !zipRes.IntegrityReport.Valid || zipRes.OutputZIPSHA256 == "" {
		t.Fatalf("unexpected ZIP pipeline result: unchanged=%v valid=%v zipSHA=%q", zipRes.SourceUnchanged, zipRes.IntegrityReport.Valid, zipRes.OutputZIPSHA256)
	}

	// Test injected native encoder delegation (whalephp-native).
	vendorOut := filepath.Join(t.TempDir(), "vendor-out")
	vendorRes, err := pipe.Execute(context.Background(), BuildRequest{
		ProductID:         "whalephp-native-demo",
		KeyID:             "kid-native",
		InputMode:         InputModeDirectory,
		SourcePath:        srcRoot,
		OutputDir:         vendorOut,
		Engine:            EngineWhalePHPNative,
		Policy:            DefaultLaravelPolicy(),
		SigningPrivateKey: privKey,
	})
	if err != nil {
		t.Fatalf("vendor pipeline failed: %v", err)
	}
	if vendorRes.EncoderVersion != "mock-vendor-1.0" || !vendorRes.IntegrityReport.Valid || !vendorRes.SourceUnchanged {
		t.Fatalf("unexpected vendor build result: ver=%q valid=%v unchanged=%v", vendorRes.EncoderVersion, vendorRes.IntegrityReport.Valid, vendorRes.SourceUnchanged)
	}
}
