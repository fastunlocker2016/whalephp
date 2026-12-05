package licensing

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
)

func TestEd25519SignVerifyAndTamperRejection(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	signer, pub, err := GenerateEphemeralSigner("wallphp_lic_2026q4")
	if err != nil {
		t.Fatalf("GenerateEphemeralSigner: %v", err)
	}

	ring := NewKeyRing()
	if err := ring.AddPublicKey(signer.KeyID(), pub, KeyStatusActive); err != nil {
		t.Fatalf("AddPublicKey: %v", err)
	}
	verifier, err := NewVerifier(ring)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	ent := Entitlement{
		LicenseID:      "lic_01",
		ProductCode:    "wallphp-desktop",
		PlanCode:       "pro-annual",
		CustomerHash:   HashCustomer("dev@example.com", "salt"),
		Skills:         []string{"php-runtime-validation", "ai-policy-hardening"},
		MaxActivations: 2,
		IssuedAt:       now,
		ExpiresAt:      now.Add(365 * 24 * time.Hour),
		Status:         StatusActive,
	}

	signed, err := signer.Sign(ent)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Verify JSON round-trip preserves signature validity identically.
	encoded, err := json.Marshal(signed)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var roundTripped SignedEntitlement
	if err := json.Unmarshal(encoded, &roundTripped); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if err := verifier.Verify(roundTripped, now.Add(time.Hour)); err != nil {
		t.Fatalf("Verify after JSON round-trip failed: %v", err)
	}

	// Tampered payload fields must fail verification.
	tamperCases := []struct {
		name   string
		mutate func(*SignedEntitlement)
	}{
		{"plan_code", func(s *SignedEntitlement) { s.Payload.PlanCode = "enterprise-unlimited" }},
		{"skills", func(s *SignedEntitlement) { s.Payload.Skills = append(s.Payload.Skills, "extra-skill") }},
		{"max_activations", func(s *SignedEntitlement) { s.Payload.MaxActivations = 999 }},
		{"expires_at", func(s *SignedEntitlement) { s.Payload.ExpiresAt = s.Payload.ExpiresAt.Add(time.Hour) }},
		{"signature_corrupted", func(s *SignedEntitlement) {
			s.SignatureBase64 = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
		}},
		{"signature_empty", func(s *SignedEntitlement) { s.SignatureBase64 = "" }},
	}
	for _, tc := range tamperCases {
		t.Run("tamper_"+tc.name, func(t *testing.T) {
			cp := roundTripped
			cp.Payload.Skills = append([]string(nil), roundTripped.Payload.Skills...)
			tc.mutate(&cp)
			if err := verifier.Verify(cp, now.Add(time.Hour)); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("tamper %s: got err=%v, want ErrInvalidSignature", tc.name, err)
			}
		})
	}

	// Expiry enforcement.
	if err := verifier.Verify(roundTripped, now.Add(366*24*time.Hour)); !errors.Is(err, ErrLicenseExpired) {
		t.Fatalf("expired token: got %v, want ErrLicenseExpired", err)
	}
	// Not yet valid (far before IssuedAt beyond clock skew).
	if err := verifier.Verify(roundTripped, now.Add(-1*time.Hour)); !errors.Is(err, ErrLicenseNotYetValid) {
		t.Fatalf("future token: got %v, want ErrLicenseNotYetValid", err)
	}
}

func TestKeyRotationRetiredAndRevokedKeys(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	signerV1, pubV1, err := GenerateEphemeralSigner("key_2026_v1")
	if err != nil {
		t.Fatal(err)
	}
	signerV2, pubV2, err := GenerateEphemeralSigner("key_2026_v2")
	if err != nil {
		t.Fatal(err)
	}
	signerUnknown, _, err := GenerateEphemeralSigner("key_unknown")
	if err != nil {
		t.Fatal(err)
	}

	ring := NewKeyRing()
	_ = ring.AddPublicKey("key_2026_v1", pubV1, KeyStatusActive)
	verifier, _ := NewVerifier(ring)

	baseEnt := Entitlement{
		LicenseID:      "lic_rot",
		ProductCode:    "wallphp-desktop",
		PlanCode:       "pro-annual",
		CustomerHash:   HashCustomer("rot@example.com", "salt"),
		MaxActivations: 2,
		IssuedAt:       now,
		ExpiresAt:      now.Add(30 * 24 * time.Hour),
		Status:         StatusActive,
	}

	tokV1, err := signerV1.Sign(baseEnt)
	if err != nil {
		t.Fatal(err)
	}

	// Rotate: add v2 as active, retire v1. Both MUST verify during overlap!
	_ = ring.AddPublicKey("key_2026_v2", pubV2, KeyStatusActive)
	if err := ring.RetireKey("key_2026_v1", now.Add(time.Hour)); err != nil {
		t.Fatalf("RetireKey: %v", err)
	}
	tokV2, err := signerV2.Sign(baseEnt)
	if err != nil {
		t.Fatal(err)
	}

	if err := verifier.Verify(tokV1, now.Add(2*time.Hour)); err != nil {
		t.Fatalf("retired key token should verify during overlap: %v", err)
	}
	if err := verifier.Verify(tokV2, now.Add(2*time.Hour)); err != nil {
		t.Fatalf("new active key token should verify: %v", err)
	}

	// Unknown key must fail closed.
	tokUnknown, _ := signerUnknown.Sign(baseEnt)
	if err := verifier.Verify(tokUnknown, now); !errors.Is(err, ErrUnknownSigningKey) {
		t.Fatalf("unknown key: got %v, want ErrUnknownSigningKey", err)
	}

	// Revoking v1 immediately invalidates v1 tokens while v2 remains valid.
	if err := ring.RevokeKey("key_2026_v1", now.Add(3*time.Hour)); err != nil {
		t.Fatalf("RevokeKey: %v", err)
	}
	if err := verifier.Verify(tokV1, now.Add(4*time.Hour)); !errors.Is(err, ErrRevokedSigningKey) {
		t.Fatalf("revoked key: got %v, want ErrRevokedSigningKey", err)
	}
	if err := verifier.Verify(tokV2, now.Add(4*time.Hour)); err != nil {
		t.Fatalf("v2 key should still verify after v1 revocation: %v", err)
	}

	// ParsePrivateKeyBase64 supports both 32-byte seed and 64-byte private key.
	pubTest, privTest, _ := ed25519.GenerateKey(rand.Reader)
	parsedFull, err := ParsePrivateKeyBase64(base64.StdEncoding.EncodeToString(privTest))
	if err != nil || !parsedFull.Public().(ed25519.PublicKey).Equal(pubTest) {
		t.Fatalf("ParsePrivateKeyBase64 full key failed: %v", err)
	}
	parsedSeed, err := ParsePrivateKeyBase64(base64.StdEncoding.EncodeToString(privTest.Seed()))
	if err != nil || !parsedSeed.Public().(ed25519.PublicKey).Equal(pubTest) {
		t.Fatalf("ParsePrivateKeyBase64 seed failed: %v", err)
	}
}

func TestPrivacyPreservingHashes(t *testing.T) {
	keyHash1 := HashLicenseKey("WPHP-AAAA-BBBB-CCCC-DDDD", "pepper-1")
	keyHash2 := HashLicenseKey("WPHP-AAAA-BBBB-CCCC-DDDD", "pepper-2")
	if len(keyHash1) != 64 || keyHash1 == keyHash2 {
		t.Fatalf("expected distinct 64-char hex hashes, got %q vs %q", keyHash1, keyHash2)
	}
	if strings.Contains(keyHash1, "WPHP") {
		t.Fatalf("hash leaked raw license key")
	}

	devHash1 := HashDeviceID("HW-SERIAL-9999", "salt-1")
	devHash2 := HashDeviceID("HW-SERIAL-9999", "salt-2")
	if len(devHash1) != 64 || devHash1 == devHash2 {
		t.Fatalf("expected distinct 64-char hex device hashes")
	}
	if strings.Contains(devHash1, "HW-SERIAL") {
		t.Fatalf("hash leaked raw device ID")
	}
}

func TestServiceLifecycleQuotaAndConcurrency(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	signer, _, err := GenerateEphemeralSigner("wallphp_lic_test_2026")
	if err != nil {
		t.Fatal(err)
	}
	ring := NewKeyRing()
	store := NewMemoryStore()
	svc, err := NewService(ServiceConfig{
		Store:      store,
		Signer:     signer,
		KeyRing:    ring,
		Clock:      clock.FixedClock{Current: now},
		KeyPepper:  "server-pepper",
		DeviceSalt: "server-salt",
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	issued, err := svc.IssueLicense(context.Background(), IssueLicenseRequest{
		ProductCode:        "wallphp-desktop",
		PlanCode:           "pro-annual",
		CustomerIdentifier: "alice@example.com",
		ExternalRefs:       []string{"paddle:ord:txn_900"},
		Skills:             []string{"ai-policy-hardening", "php-runtime-validation"},
		MaxActivations:     2,
		ValidFor:           365 * 24 * time.Hour,
		ActorType:          "webhook",
	})
	if err != nil {
		t.Fatalf("IssueLicense: %v", err)
	}
	if issued.RawLicenseKey == "" || issued.License.LicenseKeyHash == issued.RawLicenseKey {
		t.Fatalf("plaintext key must be hashed before storage")
	}

	verifier, _ := NewVerifier(ring)
	if err := verifier.Verify(issued.SignedEntitlement, now); err != nil {
		t.Fatalf("issued entitlement failed verification: %v", err)
	}

	// Activate device 1 and device 2.
	act1, err := svc.ActivateDevice(context.Background(), ActivateDeviceRequest{
		RawLicenseKey: issued.RawLicenseKey,
		RawDeviceID:   "dev-machine-1",
		DeviceLabel:   "Alice Laptop",
		OSFamily:      "linux",
		AppVersion:    "1.0.0",
	})
	if err != nil {
		t.Fatalf("ActivateDevice 1: %v", err)
	}
	if err := verifier.Verify(act1.SignedEntitlement, now); err != nil {
		t.Fatalf("device 1 signed entitlement failed verification: %v", err)
	}

	_, err = svc.ActivateDevice(context.Background(), ActivateDeviceRequest{
		RawLicenseKey: issued.RawLicenseKey,
		RawDeviceID:   "dev-machine-2",
		DeviceLabel:   "Alice Workstation",
		OSFamily:      "windows",
		AppVersion:    "1.0.0",
	})
	if err != nil {
		t.Fatalf("ActivateDevice 2: %v", err)
	}

	// Re-activating device 1 is idempotent and does not consume a 3rd slot.
	if _, err := svc.ActivateDevice(context.Background(), ActivateDeviceRequest{
		RawLicenseKey: issued.RawLicenseKey,
		RawDeviceID:   "dev-machine-1",
	}); err != nil {
		t.Fatalf("re-activating device 1 failed: %v", err)
	}

	// Device 3 must be rejected because MaxActivations == 2.
	if _, err := svc.ActivateDevice(context.Background(), ActivateDeviceRequest{
		RawLicenseKey: issued.RawLicenseKey,
		RawDeviceID:   "dev-machine-3",
	}); !errors.Is(err, ErrActivationLimitReached) {
		t.Fatalf("device 3: got %v, want ErrActivationLimitReached", err)
	}

	// Deactivating device 2 frees a slot so device 3 succeeds.
	if err := svc.DeactivateDevice(context.Background(), DeactivateDeviceRequest{
		RawLicenseKey: issued.RawLicenseKey,
		RawDeviceID:   "dev-machine-2",
	}); err != nil {
		t.Fatalf("DeactivateDevice 2: %v", err)
	}
	if _, err := svc.ActivateDevice(context.Background(), ActivateDeviceRequest{
		RawLicenseKey: issued.RawLicenseKey,
		RawDeviceID:   "dev-machine-3",
	}); err != nil {
		t.Fatalf("ActivateDevice 3 after deactivation failed: %v", err)
	}

	// VerifyActivation succeeds for active device 3, fails for deactivated device 2.
	verRes, err := svc.VerifyActivation(context.Background(), VerifyActivationRequest{
		RawLicenseKey: issued.RawLicenseKey,
		RawDeviceID:   "dev-machine-3",
	})
	if err != nil || !verRes.Valid {
		t.Fatalf("VerifyActivation device 3: res=%+v err=%v", verRes, err)
	}
	if _, err := svc.VerifyActivation(context.Background(), VerifyActivationRequest{
		RawLicenseKey: issued.RawLicenseKey,
		RawDeviceID:   "dev-machine-2",
	}); !errors.Is(err, ErrActivationNotActive) {
		t.Fatalf("VerifyActivation deactivated device 2: got %v, want ErrActivationNotActive", err)
	}

	// Suspend then Revoke.
	if err := svc.SuspendLicense(context.Background(), issued.License.ID, "webhook", "", "past_due"); err != nil {
		t.Fatalf("SuspendLicense: %v", err)
	}
	if _, err := svc.VerifyActivation(context.Background(), VerifyActivationRequest{
		RawLicenseKey: issued.RawLicenseKey,
		RawDeviceID:   "dev-machine-3",
	}); !errors.Is(err, ErrLicenseSuspended) {
		t.Fatalf("expected ErrLicenseSuspended, got %v", err)
	}

	if err := svc.RevokeLicense(context.Background(), issued.License.ID, "webhook", "", "refund"); err != nil {
		t.Fatalf("RevokeLicense: %v", err)
	}
	if _, err := svc.VerifyActivation(context.Background(), VerifyActivationRequest{
		RawLicenseKey: issued.RawLicenseKey,
		RawDeviceID:   "dev-machine-3",
	}); !errors.Is(err, ErrLicenseRevoked) {
		t.Fatalf("expected ErrLicenseRevoked, got %v", err)
	}

	logs, err := svc.AuditLogs(context.Background(), issued.License.ID)
	if err != nil || len(logs) < 5 {
		t.Fatalf("expected >=5 audit log entries, got %d (err=%v)", len(logs), err)
	}

	// Concurrent activation quota race test (-race): 20 distinct devices racing for 3 slots.
	concIssued, err := svc.IssueLicense(context.Background(), IssueLicenseRequest{
		ProductCode:        "wallphp-desktop",
		PlanCode:           "team-annual",
		CustomerIdentifier: "team@example.com",
		MaxActivations:     3,
		ValidFor:           30 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var succeeded atomic.Int64
	var limitRejected atomic.Int64
	for i := 0; i < 20; i++ {
		wg.Add(1)
		devID := fmt.Sprintf("concurrent-device-%d", i)
		go func(id string) {
			defer wg.Done()
			_, err := svc.ActivateDevice(context.Background(), ActivateDeviceRequest{
				RawLicenseKey: concIssued.RawLicenseKey,
				RawDeviceID:   id,
			})
			if err == nil {
				succeeded.Add(1)
			} else if errors.Is(err, ErrActivationLimitReached) {
				limitRejected.Add(1)
			} else {
				t.Errorf("unexpected concurrent activation error: %v", err)
			}
		}(devID)
	}
	wg.Wait()
	if succeeded.Load() != 3 || limitRejected.Load() != 17 {
		t.Fatalf("concurrent quota violation: succeeded=%d rejected=%d, want 3 and 17", succeeded.Load(), limitRejected.Load())
	}

	// PublicKeys must never contain private key data.
	pubJSON, _ := json.Marshal(svc.PublicKeys())
	if strings.Contains(string(pubJSON), "private") {
		t.Fatalf("PublicKeys JSON unexpectedly contained private field: %s", string(pubJSON))
	}
}
