package licensing

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVerifyWithOptionsDeviceRollbackGraceAndCRL(t *testing.T) {
	ctx := context.Background()
	signer, pub, err := GenerateEphemeralSigner("k-v2-opt")
	if err != nil {
		t.Fatal(err)
	}
	ring := NewKeyRing()
	if err := ring.AddPublicKey("k-v2-opt", pub, KeyStatusActive); err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(ring)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	devA := HashDeviceID("workstation-a", DefaultDeviceSalt)
	devB := HashDeviceID("workstation-b", DefaultDeviceSalt)

	signed, err := signer.Sign(Entitlement{
		LicenseID:      "LIC-OPT-001",
		ProductCode:    "wallphp-desktop",
		PlanCode:       "pro_yearly",
		CustomerHash:   HashCustomer("dev@acme.test", DefaultDeviceSalt),
		DeviceIDHash:   devA,
		Skills:         []string{FeatureNativeProtect, FeatureAutoEncrypt},
		MaxActivations: 2,
		IssuedAt:       now.Add(-time.Hour),
		ExpiresAt:      now.Add(30 * 24 * time.Hour),
		Status:         StatusActive,
	})
	if err != nil {
		t.Fatal(err)
	}

	cleanCRL, err := SignCRL(ctx, signer, RevocationListPayload{
		CRLVersion:     1,
		IssuedAtUnix:   now.Add(-time.Minute).Unix(),
		ValidUntilUnix: now.Add(24 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Positive: matching device, fresh watermark, clean CRL, within grace
	if err := verifier.VerifyWithOptions(signed, VerifyOptions{
		Now:                  now,
		ExpectedDeviceIDHash: devA,
		MinWatermarkUTC:      now.Add(-10 * time.Minute),
		CRL:                  &cleanCRL,
		LastOnlineSyncAt:     now.Add(-24 * time.Hour),
		OfflineGraceHours:    336,
		RequiredFeatures:     []string{FeatureNativeProtect, FeatureAutoEncrypt},
	}); err != nil {
		t.Fatalf("expected valid VerifyWithOptions, got: %v", err)
	}

	// Negative 1: cross-device copy must fail closed
	if err := verifier.VerifyWithOptions(signed, VerifyOptions{
		Now:                  now,
		ExpectedDeviceIDHash: devB,
	}); !errors.Is(err, ErrDeviceMismatch) {
		t.Fatalf("expected ErrDeviceMismatch, got: %v", err)
	}

	// Negative 2: OS clock rollback > 5m behind watermark must fail closed
	if err := verifier.VerifyWithOptions(signed, VerifyOptions{
		Now:             now,
		MinWatermarkUTC: now.Add(2 * time.Hour),
	}); !errors.Is(err, ErrClockRollback) {
		t.Fatalf("expected ErrClockRollback, got: %v", err)
	}

	// Negative 3: Offline grace exceeded must fail closed
	if err := verifier.VerifyWithOptions(signed, VerifyOptions{
		Now:               now,
		LastOnlineSyncAt:  now.Add(-400 * time.Hour),
		OfflineGraceHours: 336,
	}); !errors.Is(err, ErrOfflineGraceExceeded) {
		t.Fatalf("expected ErrOfflineGraceExceeded, got: %v", err)
	}

	// Negative 4: Signed CRL revoking LIC-OPT-001 must fail closed
	revCRL, err := SignCRL(ctx, signer, RevocationListPayload{
		CRLVersion:        1,
		IssuedAtUnix:      now.Add(-time.Minute).Unix(),
		RevokedLicenseIDs: []string{"LIC-OPT-001"},
		ValidUntilUnix:    now.Add(24 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyWithOptions(signed, VerifyOptions{
		Now: now,
		CRL: &revCRL,
	}); !errors.Is(err, ErrLicenseRevoked) {
		t.Fatalf("expected ErrLicenseRevoked via CRL, got: %v", err)
	}
}

func TestEvaluateFeatureGateLimitedEvaluationMode(t *testing.T) {
	// Evaluation mode allows inspect, audit, and demo_eval
	for _, freeFeat := range []string{FeatureInspect, FeatureAudit, FeatureDemoEval} {
		dec := EvaluateFeatureGate(false, nil, freeFeat)
		if !dec.Allowed || !dec.EvaluationMode || dec.Tier != TierEvaluation {
			t.Fatalf("expected evaluation mode to allow %s, got %+v", freeFeat, dec)
		}
	}

	// Evaluation mode MUST block production encryption, auto-encrypt, codegen, and .whalelic minting
	for _, paidFeat := range []string{FeatureNativeProtect, FeatureAutoEncrypt, FeatureCodegenMultiLang, FeatureWPHP04Hardening, FeatureAppLicenseMint, FeatureCRLMint} {
		dec := EvaluateFeatureGate(false, nil, paidFeat)
		if dec.Allowed || !dec.EvaluationMode {
			t.Fatalf("expected evaluation mode to block %s, got %+v", paidFeat, dec)
		}
	}

	// Verified Pro license unlocks production features
	proEnt := Entitlement{
		LicenseID: "LIC-PRO-1",
		PlanCode:  "pro_yearly",
		Status:    StatusActive,
	}
	for _, paidFeat := range []string{FeatureNativeProtect, FeatureAutoEncrypt, FeatureCodegenMultiLang, FeatureWPHP04Hardening, FeatureAppLicenseMint, FeatureCRLMint} {
		dec := EvaluateFeatureGate(true, &proEnt, paidFeat)
		if !dec.Allowed || dec.EvaluationMode || dec.Tier != TierPro {
			t.Fatalf("expected Pro tier to allow %s, got %+v", paidFeat, dec)
		}
	}

	// Watermark HMAC tamper detection
	dev := CurrentDeviceIDHash(DefaultDeviceSalt)
	mac := ComputeWatermarkMAC(dev, 1790000000)
	if !VerifyWatermarkMAC(dev, 1790000000, mac) {
		t.Fatal("expected valid watermark MAC")
	}
	if VerifyWatermarkMAC(dev, 1780000000, mac) {
		t.Fatal("expected tampered timestamp to fail watermark MAC")
	}
}

func TestGoToRustCrossLanguageRuntimeLicenseAndCRLInterop(t *testing.T) {
	ctx := context.Background()
	signer, pub, err := GenerateEphemeralSigner("k-interop-2026")
	if err != nil {
		t.Fatal(err)
	}
	ring := NewKeyRing()
	if err := ring.AddPublicKey("k-interop-2026", pub, KeyStatusActive); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	lic, err := SignRuntimeLicense(ctx, signer, RuntimeLicensePayload{
		AllowedDomains:           []string{"*.Acme.Example", "shop.acme.example"},
		AllowedServerIPs:         []string{"10.0.0.5"},
		CustomerHash:             "cust-interop-hash",
		ExpiresAtUnix:            now.Add(48 * time.Hour).Unix(),
		Features:                 []string{"multi-tenant", "erp-billing"},
		IssuedAtUnix:             now.Add(-time.Minute).Unix(),
		LicenseID:                "WLIC-INTEROP-001",
		MachineFingerprintSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		MaxPHPID:                 80599,
		MinPHPID:                 80100,
		NotBeforeUnix:            now.Add(-time.Minute).Unix(),
		PlanCode:                 "enterprise",
		ProductID:                "acme-erp",
	})
	if err != nil {
		t.Fatal(err)
	}

	crl, err := SignCRL(ctx, signer, RevocationListPayload{
		CRLVersion:        1,
		IssuedAtUnix:      now.Add(-time.Minute).Unix(),
		RevokedKeyIDs:     []string{"old-compromised-k0"},
		RevokedLicenseIDs: []string{"WLIC-REVOKED-999"},
		ValidUntilUnix:    now.Add(48 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Verify in Go first
	if err := VerifyRuntimeLicense(ring, lic, RuntimeLicenseVerifyContext{
		PHPVersionID:             80306,
		Now:                      now,
		RuntimeHost:              "app.acme.example:443",
		ServerIP:                 "10.0.0.5",
		MachineFingerprintSHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		ExpectedProductID:        "acme-erp",
		CRL:                      &crl,
	}); err != nil {
		t.Fatalf("Go VerifyRuntimeLicense failed: %v", err)
	}

	// Verify the EXACT Go-signed `.whalelic` and `revocations.sig.json` inside Rust wallphp-encoder!
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	encoderPath := filepath.Clean(filepath.Join(wd, "..", "..", "bin", "native", "wallphp-encoder"))
	if _, statErr := os.Stat(encoderPath); statErr != nil {
		t.Skipf("wallphp-encoder not built at %s; skipping live Rust interop verify", encoderPath)
	}

	tmpDir := t.TempDir()
	licPath := filepath.Join(tmpDir, "go-signed.whalelic")
	crlPath := filepath.Join(tmpDir, "go-signed-crl.sig.json")
	licJSON, err := json.Marshal(lic)
	if err != nil {
		t.Fatal(err)
	}
	crlJSON, err := json.Marshal(crl)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(licPath, licJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(crlPath, crlJSON, 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(ctx, encoderPath,
		"verify-license",
		"--in", licPath,
		"--crl", crlPath,
		"--host", "app.acme.example",
		"--ip", "10.0.0.5",
		"--machine-fp", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"--product", "acme-erp",
		"--php-version-id", "80306",
	)
	cmd.Env = append(os.Environ(), "WHALEPHP_ENCODER_PUBLIC_KEY="+hex.EncodeToString(pub))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Rust wallphp-encoder rejected Go-signed .whalelic/CRL! err=%v out=%s", err, string(out))
	}
	if !strings.Contains(string(out), `"verified":true`) {
		t.Fatalf("expected verified:true from Rust verify-license, got: %s", string(out))
	}
}
