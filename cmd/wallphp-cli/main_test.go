package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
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
