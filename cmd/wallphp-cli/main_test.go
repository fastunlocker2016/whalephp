package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
	"github.com/fastunlocker2016/whalephp/internal/app"
	"github.com/fastunlocker2016/whalephp/internal/config"
	"github.com/fastunlocker2016/whalephp/internal/licensing"
)

func repoRootForCLITest(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func TestCLIInspectReadOnlyAndImmutability(t *testing.T) {
	srcDir := t.TempDir()
	outDir := t.TempDir()

	files := map[string]string{
		"composer.json":                   `{"name":"acme/smoke","require":{"php":"^8.3","laravel/framework":"^11.0"}}`,
		"app/Services/BillingService.php": "<?php\nclass BillingService {}\n",
	}
	origHashes := make(map[string]string, len(files))
	for rel, content := range files {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
		sum := sha256.Sum256([]byte(content))
		origHashes[rel] = hex.EncodeToString(sum[:])
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"inspect", "--root", srcDir, "--out", outDir, "--json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("inspect exit=%d stderr=%s", code, stderr.String())
	}

	var parsed map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &parsed); err != nil {
		t.Fatalf("parse inspect json: %v\nraw=%s", err, stdout.String())
	}
	if parsed["digest_verified"] != true || parsed["source_mutated"] != false || parsed["web_sapi_status"] != "Unknown" {
		t.Fatalf("unexpected inspect output: %+v", parsed)
	}
	if _, err := os.Stat(filepath.Join(outDir, "report.json")); err != nil {
		t.Fatalf("report.json missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "report.md")); err != nil {
		t.Fatalf("report.md missing: %v", err)
	}

	// Verify source tree hashes are 100% identical after inspection.
	for rel, want := range origHashes {
		raw, err := os.ReadFile(filepath.Join(srcDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s after inspect: %v", rel, err)
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Fatalf("source file %s mutated: got %s want %s", rel, got, want)
		}
	}

	// Negative test: --out inside --root MUST be rejected!
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"inspect", "--root", srcDir, "--out", filepath.Join(srcDir, "reports")}, &stdout, &stderr); code == 0 {
		t.Fatalf("expected non-zero exit when --out is inside --root")
	}
}

func TestCLIAIDirectives(t *testing.T) {
	outDir := filepath.Join(t.TempDir(), "directives")
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"ai-directives",
		"--out", outDir,
		"--site-name", "WALLPHP",
		"--site-url", "https://wallphp.example",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("ai-directives exit=%d stderr=%s", code, stderr.String())
	}

	robots, err := os.ReadFile(filepath.Join(outDir, "robots.txt"))
	if err != nil || !strings.Contains(string(robots), "__usage_ai-training") {
		t.Fatalf("robots.txt invalid: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, ".well-known", "ai.txt")); err != nil {
		t.Fatalf(".well-known/ai.txt missing: %v", err)
	}
	for _, jsonRel := range []string{".well-known/ai.json", ".well-known/tdmrep.json"} {
		raw, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(jsonRel)))
		if err != nil {
			t.Fatalf("read %s: %v", jsonRel, err)
		}
		if !json.Valid(raw) {
			t.Fatalf("%s is not valid JSON", jsonRel)
		}
	}
	if _, err := os.Stat(filepath.Join(outDir, ".aiignore")); err != nil {
		t.Fatalf(".aiignore missing: %v", err)
	}
}

func TestCLIAntiNullCleanTamperAndSignedManifest(t *testing.T) {
	cleanDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cleanDir, "index.php"), []byte("<?php echo 'clean';\n"), 0o644); err != nil {
		t.Fatalf("write clean index.php: %v", err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"anti-null", "--root", cleanDir}, &stdout, &stderr); code != 0 {
		t.Fatalf("expected clean anti-null pass (exit 0), got %d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// Sign manifest and verify cleanly
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	man, err := aipolicy.BuildAndSignManifest(cleanDir, "smoke-app", "kid-1", priv)
	if err != nil {
		t.Fatalf("BuildAndSignManifest: %v", err)
	}
	manFile := filepath.Join(t.TempDir(), "manifest.json")
	manJSON, _ := json.MarshalIndent(man, "", "  ")
	if err := os.WriteFile(manFile, manJSON, 0o644); err != nil {
		t.Fatalf("write manifest: %v", err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"anti-null", "--root", cleanDir, "--manifest", manFile, "--pubkey", pubB64}, &stdout, &stderr); code != 0 {
		t.Fatalf("expected signed manifest anti-null PASS, got exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	// Tamper file and verify non-zero exit
	if err := os.WriteFile(filepath.Join(cleanDir, "index.php"), []byte("<?php echo 'tampered';\n"), 0o644); err != nil {
		t.Fatalf("tamper index.php: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"anti-null", "--root", cleanDir, "--manifest", manFile, "--pubkey", pubB64}, &stdout, &stderr); code == 0 {
		t.Fatalf("expected non-zero exit on manifest tamper")
	}

	// Static anti-nulling findings (eval(base64_decode( + NUL byte) MUST exit non-zero
	badDir := t.TempDir()
	badPayload := []byte("<?php\x00\neval(base64_decode('dGVzdA=='));\n")
	if err := os.WriteFile(filepath.Join(badDir, "injected.php"), badPayload, 0o644); err != nil {
		t.Fatalf("write injected.php: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"anti-null", "--root", badDir}, &stdout, &stderr); code == 0 {
		t.Fatalf("expected non-zero exit for eval(base64_decode + NUL byte findings")
	}
}

func TestCLIPluginsSkillsPrivacyVersionAndVerifyLicense(t *testing.T) {
	root := repoRootForCLITest(t)

	// plugins
	var stdout, stderr bytes.Buffer
	if code := run([]string{"plugins"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "core.scanner.readonly") {
		t.Fatalf("plugins failed: code=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}

	// skills
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{
		"skills",
		"--workspace", filepath.Join(root, ".agents", "skills"),
		"--packs", filepath.Join(root, "skills"),
	}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "wallphp-architecture") || !strings.Contains(stdout.String(), "pack.laravel-architecture") {
		t.Fatalf("skills failed: code=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}

	// privacy
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"privacy"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "GDPR") || !strings.Contains(stdout.String(), "CCPA") {
		t.Fatalf("privacy failed: code=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}

	// version
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"version"}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "wallphp-cli") {
		t.Fatalf("version failed: code=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}

	// verify-license (valid + tampered)
	signer, pub, err := licensing.GenerateEphemeralSigner("cli-test-key-1")
	if err != nil {
		t.Fatalf("GenerateEphemeralSigner: %v", err)
	}
	ent := licensing.Entitlement{
		LicenseID:      "lic_cli_001",
		KeyID:          "cli-test-key-1",
		ProductCode:    "wallphp-desktop",
		PlanCode:       "pro-workstation",
		CustomerHash:   licensing.HashCustomer("cli@example.com", "salt"),
		Skills:         []string{"pack.laravel-architecture"},
		MaxActivations: 3,
		IssuedAt:       time.Now().UTC().Add(-1 * time.Hour),
		ExpiresAt:      time.Now().UTC().Add(24 * time.Hour),
		Status:         licensing.StatusActive,
	}
	signed, err := signer.Sign(ent)
	if err != nil {
		t.Fatalf("signer.Sign: %v", err)
	}
	payloadPath := filepath.Join(t.TempDir(), "entitlement.walllic")
	raw, _ := json.MarshalIndent(signed, "", "  ")
	if err := os.WriteFile(payloadPath, raw, 0o644); err != nil {
		t.Fatalf("write entitlement: %v", err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-license", "--payload", payloadPath, "--pubkey", pubB64}, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "VALID") {
		t.Fatalf("verify-license valid failed: code=%d out=%s err=%s", code, stdout.String(), stderr.String())
	}

	// Tamper entitlement plan and verify fail-closed non-zero exit
	tampered := signed
	tampered.Payload.PlanCode = "tampered-enterprise"
	tRaw, _ := json.MarshalIndent(tampered, "", "  ")
	tamperedPath := filepath.Join(t.TempDir(), "tampered.walllic")
	if err := os.WriteFile(tamperedPath, tRaw, 0o644); err != nil {
		t.Fatalf("write tampered: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify-license", "--payload", tamperedPath, "--pubkey", pubB64}, &stdout, &stderr); code == 0 {
		t.Fatalf("expected non-zero exit for tampered entitlement")
	}
}

func TestCLIPHPInfo(t *testing.T) {
	if _, err := exec.LookPath("php"); err != nil {
		t.Skip("php CLI not installed in test environment")
	}
	var stdout, stderr bytes.Buffer
	code := run([]string{"php-info", "--bin", "php"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("php-info failed: code=%d stderr=%s", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "CLI Version:") || !strings.Contains(out, "Web/FPM SAPI:    Unknown") {
		t.Fatalf("unexpected php-info output:\n%s", out)
	}
}

func cliHostHasPHPWithCrypto(t *testing.T) bool {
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

func createCLIProtectFixture(t *testing.T) (string, map[string]string) {
	t.Helper()
	srcDir := t.TempDir()
	files := map[string]string{
		"composer.json":       `{"name":"acme/cli-demo","require":{"php":"^8.3","laravel/framework":"^11.0"}}`,
		"config/app.php":      "<?php\nreturn ['name' => 'CLI Demo', 'factor' => 7];\n",
		"vendor/autoload.php": "<?php\n// excluded third-party vendor file\n",
		"app/Domain/Guard.php": `<?php
namespace Acme\Domain;
final class Guard {
    public function check(int $v): bool { return $v > 0; }
}
`,
		"app/Services/MathSvc.php": `<?php
namespace Acme\Services;
final class MathSvc {
    public function multiply(int $a, int $b): int { return $a * $b; }
}
`,
		"public/index.php": `<?php
if (file_exists(__DIR__ . '/../vendor/autoload.php')) {
    require_once __DIR__ . '/../vendor/autoload.php';
}
$cfg = require __DIR__ . '/../config/app.php';
require_once __DIR__ . '/../app/Domain/Guard.php';
require_once __DIR__ . '/../app/Services/MathSvc.php';
$g = new \Acme\Domain\Guard();
$m = new \Acme\Services\MathSvc();
echo json_encode(['ok' => $g->check(6), 'result' => $m->multiply(6, (int) $cfg['factor'])]);
`,
	}
	hashes := make(map[string]string, len(files))
	for rel, content := range files {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatalf("write: %v", err)
		}
		sum := sha256.Sum256([]byte(content))
		hashes[rel] = hex.EncodeToString(sum[:])
	}
	return srcDir, hashes
}

func TestCLIProtectSubcommand(t *testing.T) {
	srcDir, origHashes := createCLIProtectFixture(t)
	workParent := t.TempDir()
	outDir := filepath.Join(workParent, "protected")
	zipOut := filepath.Join(workParent, "protected.zip")
	hasPHP := cliHostHasPHPWithCrypto(t)

	args := []string{
		"protect",
		"--src", srcDir,
		"--out", outDir,
		"--zip-out", zipOut,
		"--engine", "sealed-envelope",
		"--mode", "directory",
		"--product", "acme-cli-demo",
		"--attach-ai-directives",
		"--entry", "public/index.php",
		"--php-bin", "php",
		"--json",
	}
	if hasPHP {
		args = append(args, "--live-test", "--http-test")
	}

	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("protect failed: exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	var res app.ProtectionExecuteResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("decode protect json: %v\nraw=%s", err, stdout.String())
	}
	if res.Engine != "sealed-envelope" || res.ProductID != "acme-cli-demo" {
		t.Fatalf("unexpected metadata: %+v", res)
	}
	if !res.SourceUnchanged || !res.ManifestVerified || !res.ZipVerified || res.ZipSHA256 == "" || res.AntiNullErrorCount != 0 || !res.AIDirectivesAttached {
		t.Fatalf("unexpected verification fields: %+v", res)
	}
	if res.ProtectedCount != 2 {
		t.Fatalf("expected 2 protected files, got %d", res.ProtectedCount)
	}
	if hasPHP {
		if res.LiveValidation == nil || !res.LiveValidation.Executed || !res.LiveValidation.AllPassed || !res.LiveValidation.HTTPSuccess {
			t.Fatalf("expected live PHP validation to pass, got: %+v", res.LiveValidation)
		}
		if len(res.LiveValidation.TamperTests) != 4 {
			t.Fatalf("expected 4 tamper tests, got %d", len(res.LiveValidation.TamperTests))
		}
	}

	// Verify source tree hashes remain 100% identical
	for rel, want := range origHashes {
		raw, err := os.ReadFile(filepath.Join(srcDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s after protect: %v", rel, err)
		}
		sum := sha256.Sum256(raw)
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Fatalf("source file %s mutated during protect", rel)
		}
	}

	// Text output mode without --json
	stdout.Reset()
	stderr.Reset()
	textOutDir := filepath.Join(workParent, "protected-text")
	if code := run([]string{"protect", "--src", srcDir, "--out", textOutDir, "--engine", "sealed-envelope"}, &stdout, &stderr); code != 0 {
		t.Fatalf("protect text mode failed: code=%d stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "WALLPHP Protection Build Complete") {
		t.Fatalf("unexpected protect text output: %s", stdout.String())
	}

	// Negative tests: missing args, overlapping output dir, traversal
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"protect", "--src", srcDir}, &stdout, &stderr); code == 0 {
		t.Fatalf("expected non-zero exit when --out is missing")
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"protect", "--src", srcDir, "--out", filepath.Join(srcDir, "sub")}, &stdout, &stderr); code == 0 {
		t.Fatalf("expected non-zero exit when --out overlaps --src")
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"protect", "--src", filepath.Join(srcDir, "..", "escape"), "--out", filepath.Join(workParent, "x")}, &stdout, &stderr); code == 0 {
		t.Fatalf("expected non-zero exit on traversal --src")
	}
}

func TestCLIDemoLivePHPSubcommand(t *testing.T) {
	hasPHP := cliHostHasPHPWithCrypto(t)

	var stdout, stderr bytes.Buffer
	code := run([]string{"demo-live-php", "--php-bin", "php", "--json"}, &stdout, &stderr)
	if hasPHP && code != 0 {
		t.Fatalf("demo-live-php --json failed: exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}

	var res app.ProtectionExecuteResult
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("decode demo-live-php json: %v\nraw=%s", err, stdout.String())
	}
	if !res.SourceUnchanged || !res.ManifestVerified || !res.ZipVerified || res.ProtectedCount != 2 || !res.AIDirectivesAttached {
		t.Fatalf("unexpected demo-live-php result: %+v", res)
	}
	if hasPHP {
		if res.LiveValidation == nil || !res.LiveValidation.Executed || !res.LiveValidation.AllPassed || res.LiveValidation.HTTPStatus != 200 || res.LiveValidation.WebSAPIStatus != "Unknown" {
			t.Fatalf("unexpected demo-live-php live validation: %+v", res.LiveValidation)
		}
		if len(res.LiveValidation.TamperTests) != 4 {
			t.Fatalf("expected 4 tamper tests in demo, got %d", len(res.LiveValidation.TamperTests))
		}
	}

	// Text mode
	stdout.Reset()
	stderr.Reset()
	textCode := run([]string{"demo-live-php", "--php-bin", "php"}, &stdout, &stderr)
	if hasPHP && textCode != 0 {
		t.Fatalf("demo-live-php text failed: exit=%d stderr=%s", textCode, stderr.String())
	}
	if !strings.Contains(stdout.String(), "WALLPHP Live PHP Encryption Demo Complete") {
		t.Fatalf("unexpected text output:\n%s", stdout.String())
	}
}

func TestCLIServePreviewLoopbackAndRPCEndpoints(t *testing.T) {
	// 1. Strict loopback address enforcement
	for _, bad := range []string{"", "0.0.0.0:4173", ":4173", "[::]:4173", "[::1]:4173", "192.168.1.50:4173", "example.com:4173", "127.0.0.1:99999"} {
		if err := validateLoopbackAddr(bad); err == nil {
			t.Fatalf("expected validateLoopbackAddr to reject %q", bad)
		}
	}
	for _, good := range []string{"127.0.0.1:4173", "localhost:4173", "127.0.0.1:0", "LOCALHOST:8080"} {
		if err := validateLoopbackAddr(good); err != nil {
			t.Fatalf("expected validateLoopbackAddr to accept %q, got %v", good, err)
		}
	}

	// CLI subcommand MUST refuse 0.0.0.0 bind!
	var stdout, stderr bytes.Buffer
	if code := run([]string{"serve-preview", "--addr", "0.0.0.0:4173", "--dist", t.TempDir()}, &stdout, &stderr); code == 0 {
		t.Fatalf("expected serve-preview to refuse 0.0.0.0 bind")
	}

	// 2. Prepare DesktopApp + dist directory for httptest server
	dataDir := t.TempDir()
	distDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(distDir, "index.html"), []byte("<!doctype html><html><body>WALLPHP SPA</body></html>"), 0o644); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(distDir, "assets"), 0o755); err != nil {
		t.Fatalf("mkdir assets: %v", err)
	}
	if err := os.WriteFile(filepath.Join(distDir, "assets", "app.js"), []byte("console.log('wallphp');"), 0o644); err != nil {
		t.Fatalf("write app.js: %v", err)
	}

	cfg := config.DefaultDesktopConfig(dataDir)
	desktop, err := app.NewDesktopApp(cfg, repoRootForCLITest(t))
	if err != nil {
		t.Fatalf("NewDesktopApp: %v", err)
	}
	desktop.Startup(context.Background())
	defer desktop.Shutdown(context.Background())

	ts := httptest.NewServer(newPreviewHandler(desktop, distDir))
	defer ts.Close()

	assertAIHeaders := func(t *testing.T, resp *http.Response) {
		t.Helper()
		if got := resp.Header.Get(aipolicy.HeaderContentUsage); got != aipolicy.ValueContentUsage {
			t.Fatalf("missing/wrong Content-Usage header: got %q want %q", got, aipolicy.ValueContentUsage)
		}
		if got := resp.Header.Get(aipolicy.HeaderXRobotsTag); got != aipolicy.ValueXRobotsTag {
			t.Fatalf("missing/wrong X-Robots-Tag header: got %q want %q", got, aipolicy.ValueXRobotsTag)
		}
	}

	callRPC := func(t *testing.T, method string, body string) (*http.Response, []byte) {
		t.Helper()
		resp, err := http.Post(ts.URL+"/api/rpc/"+method, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("POST /api/rpc/%s: %v", method, err)
		}
		raw, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read response /api/rpc/%s: %v", method, err)
		}
		assertAIHeaders(t, resp)
		return resp, raw
	}

	// 3. GET /api/health
	healthResp, err := http.Get(ts.URL + "/api/health")
	if err != nil {
		t.Fatalf("GET /api/health: %v", err)
	}
	healthBody, _ := io.ReadAll(healthResp.Body)
	_ = healthResp.Body.Close()
	assertAIHeaders(t, healthResp)
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/health status=%d body=%s", healthResp.StatusCode, string(healthBody))
	}
	var healthJSON map[string]any
	if err := json.Unmarshal(healthBody, &healthJSON); err != nil || healthJSON["ok"] != true || healthJSON["mode"] != "live-rpc" {
		t.Fatalf("unexpected /api/health payload: %s", string(healthBody))
	}

	// 4. Negative HTTP method, unknown method, unknown API route, malformed JSON, >1 MiB body
	if resp, err := http.Get(ts.URL + "/api/rpc/GetOverview"); err != nil || resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on GET /api/rpc/GetOverview, got resp=%v err=%v", resp, err)
	} else {
		_ = resp.Body.Close()
	}
	if resp, _ := callRPC(t, "UnknownMethod", `{}`); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown rpc method, got %d", resp.StatusCode)
	}
	if resp, _ := callRPC(t, "AddProject", `{not-valid-json`); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on malformed JSON, got %d", resp.StatusCode)
	}
	oversized := `{"name":"` + strings.Repeat("a", maxPreviewRPCBodyBytes+1024) + `"}`
	if resp, _ := callRPC(t, "AddProject", oversized); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on >1 MiB RPC body, got %d", resp.StatusCode)
	}
	if resp, err := http.Get(ts.URL + "/api/does-not-exist"); err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on unknown /api/ route, got resp=%v err=%v", resp, err)
	} else {
		_ = resp.Body.Close()
	}

	// 5. Exercise ALL 22 DesktopApp RPC methods!
	// Zero-arg methods
	for _, m := range []string{"GetOverview", "ListProjects", "ListJobs", "ListPluginsAndSkills", "GetBillingStatus", "GetPrivacyPolicy", "GetVendorPreflight"} {
		resp, raw := callRPC(t, m, `{}`)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("RPC %s failed: status=%d body=%s", m, resp.StatusCode, string(raw))
		}
	}

	// AddProject -> RenameProject (using "name" alias!) -> RunInspection -> CancelJob -> RemoveProject
	srcDir, _ := createCLIProtectFixture(t)
	addBody, _ := json.Marshal(app.AddProjectRequest{Name: "Preview Project", RootPath: srcDir})
	resp, raw := callRPC(t, "AddProject", string(addBody))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("AddProject RPC failed: status=%d body=%s", resp.StatusCode, string(raw))
	}
	var proj app.ProjectRecord
	if err := json.Unmarshal(raw, &proj); err != nil || proj.ID == "" {
		t.Fatalf("decode AddProject: %v body=%s", err, string(raw))
	}

	renamePayload, _ := json.Marshal(map[string]string{"id": proj.ID, "name": "Renamed Via RPC"})
	resp, raw = callRPC(t, "RenameProject", string(renamePayload))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), "Renamed Via RPC") {
		t.Fatalf("RenameProject RPC failed: status=%d body=%s", resp.StatusCode, string(raw))
	}

	inspPayload, _ := json.Marshal(app.RunInspectionRequest{
		ProjectID: proj.ID,
		OutputDir: "",
		Profile: app.ScanProfile{
			MaxFiles: 1000, MaxFileBytes: 1024 * 1024, MaxTotalBytes: 10 * 1024 * 1024, MaxDepth: 12, TimeoutSeconds: 15, FollowSymlinks: false,
		},
	})
	resp, raw = callRPC(t, "RunInspection", string(inspPayload))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("RunInspection RPC failed: status=%d body=%s", resp.StatusCode, string(raw))
	}
	var jobRec app.JobRecord
	if err := json.Unmarshal(raw, &jobRec); err != nil || jobRec.ID == "" {
		t.Fatalf("decode RunInspection: %v", err)
	}

	cancelPayload, _ := json.Marshal(map[string]string{"jobId": jobRec.ID})
	resp, raw = callRPC(t, "CancelJob", string(cancelPayload))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CancelJob RPC failed: status=%d body=%s", resp.StatusCode, string(raw))
	}

	// GenerateAIDirectives
	aiPayload, _ := json.Marshal(app.AIDirectiveProfile{
		Domain:           "rpc.example",
		OutputDir:        filepath.Join(dataDir, "rpc-ai"),
		IncludeRobotsTxt: true,
	})
	resp, raw = callRPC(t, "GenerateAIDirectives", string(aiPayload))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GenerateAIDirectives RPC failed: status=%d body=%s", resp.StatusCode, string(raw))
	}

	// RunAntiNullingAudit (also test rootPath alias fallback!)
	anPayload, _ := json.Marshal(map[string]any{"rootPath": srcDir})
	resp, raw = callRPC(t, "RunAntiNullingAudit", string(anPayload))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"verdict":"PASS"`) {
		t.Fatalf("RunAntiNullingAudit RPC failed: status=%d body=%s", resp.StatusCode, string(raw))
	}

	// TogglePlugin (using pluginId alias!)
	togPayload, _ := json.Marshal(map[string]any{"pluginId": "core.scanner.readonly", "enabled": false})
	resp, raw = callRPC(t, "TogglePlugin", string(togPayload))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"enabled":false`) {
		t.Fatalf("TogglePlugin RPC failed: status=%d body=%s", resp.StatusCode, string(raw))
	}

	// VerifyLicensePayload (malformed JSON returns valid=false result with HTTP 200)
	verPayload, _ := json.Marshal(map[string]string{"payloadJson": "{bad"})
	resp, raw = callRPC(t, "VerifyLicensePayload", string(verPayload))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"valid":false`) {
		t.Fatalf("VerifyLicensePayload RPC failed: status=%d body=%s", resp.StatusCode, string(raw))
	}

	// UpdateConsentPreferences
	_, privRaw := callRPC(t, "GetPrivacyPolicy", `{}`)
	var privResp app.PrivacyPolicyResponse
	if err := json.Unmarshal(privRaw, &privResp); err != nil {
		t.Fatalf("decode GetPrivacyPolicy: %v", err)
	}
	privResp.Preferences.OfflineMode = true
	updBytes, _ := json.Marshal(privResp.Preferences)
	resp, raw = callRPC(t, "UpdateConsentPreferences", string(updBytes))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"offlineMode":true`) {
		t.Fatalf("UpdateConsentPreferences RPC failed: status=%d body=%s", resp.StatusCode, string(raw))
	}

	// InspectPHPRuntime (if php is installed)
	if _, err := exec.LookPath("php"); err == nil {
		phpPayload, _ := json.Marshal(map[string]string{"phpPath": "php"})
		resp, raw = callRPC(t, "InspectPHPRuntime", string(phpPayload))
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"webSapi"`) {
			t.Fatalf("InspectPHPRuntime RPC failed: status=%d body=%s", resp.StatusCode, string(raw))
		}
	}

	// Phase 3 RPC methods: PlanProtection -> ExecuteProtection -> RunLivePHPValidation -> RunLiveProtectionDemo
	planPayload, _ := json.Marshal(app.ProtectionPlanRequest{
		SourcePath: srcDir,
		InputMode:  "directory",
		Engine:     "sealed-envelope",
		ProductID:  "rpc-product",
	})
	resp, raw = callRPC(t, "PlanProtection", string(planPayload))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"protectedCount":2`) {
		t.Fatalf("PlanProtection RPC failed: status=%d body=%s", resp.StatusCode, string(raw))
	}

	rpcOutDir := filepath.Join(dataDir, "rpc-protected")
	execPayload, _ := json.Marshal(app.ProtectionExecuteRequest{
		SourcePath:         srcDir,
		OutputDir:          rpcOutDir,
		InputMode:          "directory",
		Engine:             "sealed-envelope",
		ProductID:          "rpc-product",
		AttachAIDirectives: true,
		RunLiveTest:        false,
	})
	resp, raw = callRPC(t, "ExecuteProtection", string(execPayload))
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"manifestVerified":true`) {
		t.Fatalf("ExecuteProtection RPC failed: status=%d body=%s", resp.StatusCode, string(raw))
	}

	valPayload, _ := json.Marshal(app.LivePHPValidationRequest{
		OutputDir:     rpcOutDir,
		EntryRelPath:  "public/index.php",
		PHPBinaryPath: "php",
		RunHTTPTest:   true,
		ProductID:     "rpc-product",
	})
	resp, raw = callRPC(t, "RunLivePHPValidation", string(valPayload))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("RunLivePHPValidation RPC failed: status=%d body=%s", resp.StatusCode, string(raw))
	}
	if cliHostHasPHPWithCrypto(t) && !strings.Contains(string(raw), `"allPassed":true`) {
		t.Fatalf("expected RunLivePHPValidation RPC allPassed=true, got: %s", string(raw))
	}

	resp, raw = callRPC(t, "RunLiveProtectionDemo", `{}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"sourceUnchanged":true`) {
		t.Fatalf("RunLiveProtectionDemo RPC failed: status=%d body=%s", resp.StatusCode, string(raw))
	}

	// RemoveProject returns 200 OK with {}
	remPayload, _ := json.Marshal(map[string]string{"id": proj.ID})
	resp, raw = callRPC(t, "RemoveProject", string(remPayload))
	if resp.StatusCode != http.StatusOK || strings.TrimSpace(string(raw)) != "{}" {
		t.Fatalf("RemoveProject RPC failed: status=%d body=%s", resp.StatusCode, string(raw))
	}

	// 6. Static SPA asset + SPA fallback + traversal defense
	jsResp, err := http.Get(ts.URL + "/assets/app.js")
	if err != nil {
		t.Fatalf("GET /assets/app.js: %v", err)
	}
	jsBody, _ := io.ReadAll(jsResp.Body)
	_ = jsResp.Body.Close()
	assertAIHeaders(t, jsResp)
	if jsResp.StatusCode != http.StatusOK || !strings.Contains(string(jsBody), "console.log('wallphp')") {
		t.Fatalf("unexpected /assets/app.js response: status=%d body=%s", jsResp.StatusCode, string(jsBody))
	}

	spaResp, err := http.Get(ts.URL + "/protection")
	if err != nil {
		t.Fatalf("GET /protection: %v", err)
	}
	spaBody, _ := io.ReadAll(spaResp.Body)
	_ = spaResp.Body.Close()
	assertAIHeaders(t, spaResp)
	if spaResp.StatusCode != http.StatusOK || !strings.Contains(string(spaBody), "WALLPHP SPA") {
		t.Fatalf("expected SPA index.html fallback on /protection: status=%d body=%s", spaResp.StatusCode, string(spaBody))
	}

	// Symlink inside distDir pointing outside MUST NEVER be served!
	outsideSecret := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("TOP_SECRET_OUTSIDE_DIST"), 0o644); err != nil {
		t.Fatalf("write outside secret: %v", err)
	}
	if err := os.Symlink(outsideSecret, filepath.Join(distDir, "escape.txt")); err != nil {
		t.Fatalf("create dist symlink: %v", err)
	}
	symResp, err := http.Get(ts.URL + "/escape.txt")
	if err != nil {
		t.Fatalf("GET /escape.txt: %v", err)
	}
	symBody, _ := io.ReadAll(symResp.Body)
	_ = symResp.Body.Close()
	if strings.Contains(string(symBody), "TOP_SECRET_OUTSIDE_DIST") {
		t.Fatalf("symlink inside distDir leaked outside file content!")
	}
}
