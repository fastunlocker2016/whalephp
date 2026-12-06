package licensing

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
)

type mutableClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *mutableClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *mutableClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

func TestEd25519KeyRotationUnknownAndRevokedKeys(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 16, 0, 0, 0, time.UTC)
	clk := &mutableClock{now: now}

	signerV1, _, err := GenerateEphemeralSigner("kid-v1")
	if err != nil {
		t.Fatalf("GenerateEphemeralSigner kid-v1: %v", err)
	}
	signerV2, _, err := GenerateEphemeralSigner("kid-v2")
	if err != nil {
		t.Fatalf("GenerateEphemeralSigner kid-v2: %v", err)
	}
	signerStaged, pubStaged, err := GenerateEphemeralSigner("kid-staged")
	if err != nil {
		t.Fatalf("GenerateEphemeralSigner kid-staged: %v", err)
	}
	signerUnknown, _, err := GenerateEphemeralSigner("kid-unknown")
	if err != nil {
		t.Fatalf("GenerateEphemeralSigner kid-unknown: %v", err)
	}

	ring := NewKeyRing()
	if err := ring.AddPublicKey("kid-staged", pubStaged, KeyStatusStaged); err != nil {
		t.Fatalf("AddPublicKey staged: %v", err)
	}
	svc, err := NewService(ServiceConfig{
		Store:      NewMemoryStore(),
		Signer:     signerV1,
		KeyRing:    ring,
		Clock:      clk,
		KeyPepper:  strings.Repeat("p", 16),
		DeviceSalt: strings.Repeat("d", 16),
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	// Issue license under kid-v1.
	issuedV1, err := svc.IssueLicense(context.Background(), IssueLicenseRequest{
		ProductCode:        "wallphp-desktop",
		PlanCode:           "pro-annual",
		CustomerIdentifier: "rotate@example.com",
		MaxActivations:     3,
		ValidFor:           30 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueLicense v1: %v", err)
	}
	if issuedV1.SignedEntitlement.Payload.KeyID != "kid-v1" {
		t.Fatalf("expected kid-v1, got %q", issuedV1.SignedEntitlement.Payload.KeyID)
	}

	verifier, err := NewVerifier(ring)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	if err := verifier.Verify(issuedV1.SignedEntitlement, now); err != nil {
		t.Fatalf("kid-v1 verify failed: %v", err)
	}

	// Rotate Service signer from kid-v1 -> kid-v2.
	if err := svc.RotateSigner(nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("RotateSigner(nil) = %v, want ErrInvalidKey", err)
	}
	clk.Set(now.Add(time.Hour))
	if err := svc.RotateSigner(signerV2); err != nil {
		t.Fatalf("RotateSigner kid-v2: %v", err)
	}

	recV1, ok := ring.Lookup("kid-v1")
	if !ok || recV1.Status != KeyStatusRetiring || recV1.RetiredAt == nil {
		t.Fatalf("expected kid-v1 retiring after rotation, got %+v ok=%v", recV1, ok)
	}
	recV2, ok := ring.Lookup("kid-v2")
	if !ok || recV2.Status != KeyStatusActive {
		t.Fatalf("expected kid-v2 active after rotation, got %+v ok=%v", recV2, ok)
	}

	// Issue license under kid-v2.
	issuedV2, err := svc.IssueLicense(context.Background(), IssueLicenseRequest{
		ProductCode:        "wallphp-desktop",
		PlanCode:           "team-annual",
		CustomerIdentifier: "rotate2@example.com",
		MaxActivations:     5,
		ValidFor:           30 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueLicense v2: %v", err)
	}
	if issuedV2.SignedEntitlement.Payload.KeyID != "kid-v2" {
		t.Fatalf("expected kid-v2, got %q", issuedV2.SignedEntitlement.Payload.KeyID)
	}

	// During overlap window, BOTH kid-v1 (retiring) and kid-v2 (active) verify.
	if err := verifier.Verify(issuedV1.SignedEntitlement, now.Add(2*time.Hour)); err != nil {
		t.Fatalf("retiring kid-v1 failed during overlap: %v", err)
	}
	if err := verifier.Verify(issuedV2.SignedEntitlement, now.Add(2*time.Hour)); err != nil {
		t.Fatalf("active kid-v2 failed: %v", err)
	}

	// Staged key must fail closed with ErrUntrustedSigningKey.
	stagedTok, err := signerStaged.Sign(issuedV1.SignedEntitlement.Payload)
	if err != nil {
		t.Fatalf("sign staged: %v", err)
	}
	if err := verifier.Verify(stagedTok, now.Add(2*time.Hour)); !errors.Is(err, ErrUntrustedSigningKey) {
		t.Fatalf("staged key verify = %v, want ErrUntrustedSigningKey", err)
	}

	// Unknown kid must fail closed with ErrUnknownSigningKey.
	unknownTok, err := signerUnknown.Sign(issuedV1.SignedEntitlement.Payload)
	if err != nil {
		t.Fatalf("sign unknown: %v", err)
	}
	if err := verifier.Verify(unknownTok, now.Add(2*time.Hour)); !errors.Is(err, ErrUnknownSigningKey) {
		t.Fatalf("unknown key verify = %v, want ErrUnknownSigningKey", err)
	}

	// Revoke kid-v1 -> kid-v1 fails closed with ErrRevokedSigningKey; kid-v2 stays valid.
	if err := ring.RevokeKey("kid-v1", now.Add(3*time.Hour)); err != nil {
		t.Fatalf("RevokeKey kid-v1: %v", err)
	}
	if err := ring.RetireKey("kid-v1", now.Add(4*time.Hour)); !errors.Is(err, ErrRevokedSigningKey) {
		t.Fatalf("RetireKey on revoked key = %v, want ErrRevokedSigningKey", err)
	}
	if err := verifier.Verify(issuedV1.SignedEntitlement, now.Add(4*time.Hour)); !errors.Is(err, ErrRevokedSigningKey) {
		t.Fatalf("revoked kid-v1 verify = %v, want ErrRevokedSigningKey", err)
	}
	if err := verifier.Verify(issuedV2.SignedEntitlement, now.Add(4*time.Hour)); err != nil {
		t.Fatalf("active kid-v2 failed after kid-v1 revoke: %v", err)
	}

	// Concurrent key rotation + license issuance/verification stress under -race.
	signerV3, _, err := GenerateEphemeralSigner("kid-v3")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			if i%2 == 0 {
				_ = svc.RotateSigner(signerV3)
			} else {
				_ = svc.RotateSigner(signerV2)
			}
		}
	}()
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			iss, err := svc.IssueLicense(context.Background(), IssueLicenseRequest{
				ProductCode:        "wallphp-desktop",
				PlanCode:           "pro-annual",
				CustomerIdentifier: fmt.Sprintf("conc-%d@example.com", idx),
				ValidFor:           24 * time.Hour,
			})
			if err != nil {
				t.Errorf("concurrent IssueLicense %d: %v", idx, err)
				return
			}
			if err := verifier.Verify(iss.SignedEntitlement, now.Add(2*time.Hour)); err != nil {
				t.Errorf("concurrent verify %d (kid=%s): %v", idx, iss.SignedEntitlement.Payload.KeyID, err)
			}
		}(i)
	}
	wg.Wait()
}

func TestOfflineGraceWindowBoundaries(t *testing.T) {
	t.Parallel()

	issuedAt := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	signer, pub, err := GenerateEphemeralSigner("kid-grace-1")
	if err != nil {
		t.Fatal(err)
	}
	ring := NewKeyRing()
	if err := ring.AddPublicKey("kid-grace-1", pub, KeyStatusActive); err != nil {
		t.Fatal(err)
	}
	verifier, err := NewVerifier(ring)
	if err != nil {
		t.Fatal(err)
	}

	// Test both DefaultOfflineGraceHours (336h = 14d) and a custom 48h offline grace window.
	for _, graceHours := range []int{DefaultOfflineGraceHours, 48} {
		grace := time.Duration(graceHours) * time.Hour
		t.Run(fmt.Sprintf("grace_%dh", graceHours), func(t *testing.T) {
			ent := Entitlement{
				LicenseID:      fmt.Sprintf("lic_grace_%d", graceHours),
				ProductCode:    "wallphp-desktop",
				PlanCode:       "pro-annual",
				CustomerHash:   HashCustomer("offline@example.com", "grace-salt"),
				DeviceIDHash:   HashDeviceID("machine-offline-1", "grace-salt"),
				Skills:         []string{"ai-policy-hardening"},
				MaxActivations: 2,
				IssuedAt:       issuedAt,
				ExpiresAt:      issuedAt.Add(grace),
				Status:         StatusActive,
			}
			signed, err := signer.Sign(ent)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}

			// grace - 1s -> valid.
			if err := verifier.Verify(signed, issuedAt.Add(grace-time.Second)); err != nil {
				t.Fatalf("grace - 1s rejected: %v", err)
			}
			// exact grace boundary -> valid.
			if err := verifier.Verify(signed, issuedAt.Add(grace)); err != nil {
				t.Fatalf("exact grace boundary rejected: %v", err)
			}
			// grace + 1s -> expired fail-closed.
			if err := verifier.Verify(signed, issuedAt.Add(grace+time.Second)); !errors.Is(err, ErrLicenseExpired) {
				t.Fatalf("grace + 1s: got %v, want ErrLicenseExpired", err)
			}

			// Clock-skew grace before IssuedAt (5m): -5m valid, -5m-1s rejected.
			if err := verifier.Verify(signed, issuedAt.Add(-5*time.Minute)); err != nil {
				t.Fatalf("IssuedAt - 5m rejected: %v", err)
			}
			if err := verifier.Verify(signed, issuedAt.Add(-5*time.Minute-time.Second)); !errors.Is(err, ErrLicenseNotYetValid) {
				t.Fatalf("IssuedAt - 5m - 1s: got %v, want ErrLicenseNotYetValid", err)
			}
		})
	}

	// Online Service.VerifyActivation expiry boundary: grace - 1s valid vs grace + 1s expired.
	clk := &mutableClock{now: issuedAt}
	svc, err := NewService(ServiceConfig{
		Store:      NewMemoryStore(),
		Signer:     signer,
		KeyRing:    ring,
		Clock:      clk,
		KeyPepper:  strings.Repeat("k", 16),
		DeviceSalt: strings.Repeat("s", 16),
	})
	if err != nil {
		t.Fatal(err)
	}
	grace := time.Duration(DefaultOfflineGraceHours) * time.Hour
	issued, err := svc.IssueLicense(context.Background(), IssueLicenseRequest{
		ProductCode:        "wallphp-desktop",
		PlanCode:           "pro-annual",
		CustomerIdentifier: "online@example.com",
		ValidFor:           grace,
		OfflineGraceHours:  DefaultOfflineGraceHours,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ActivateDevice(context.Background(), ActivateDeviceRequest{
		RawLicenseKey: issued.RawLicenseKey,
		RawDeviceID:   "workstation-01",
	}); err != nil {
		t.Fatal(err)
	}

	clk.Set(issuedAt.Add(grace - time.Second))
	if res, err := svc.VerifyActivation(context.Background(), VerifyActivationRequest{
		RawLicenseKey: issued.RawLicenseKey,
		RawDeviceID:   "workstation-01",
	}); err != nil || !res.Valid {
		t.Fatalf("VerifyActivation at grace-1s: res=%+v err=%v", res, err)
	}

	clk.Set(issuedAt.Add(grace + time.Second))
	if _, err := svc.VerifyActivation(context.Background(), VerifyActivationRequest{
		RawLicenseKey: issued.RawLicenseKey,
		RawDeviceID:   "workstation-01",
	}); !errors.Is(err, ErrLicenseExpired) {
		t.Fatalf("VerifyActivation at grace+1s: got %v, want ErrLicenseExpired", err)
	}
}

func TestPerFieldEntitlementTamperFailClosed(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	signer1, pub1, err := GenerateEphemeralSigner("kid-tamper-1")
	if err != nil {
		t.Fatal(err)
	}
	_, pub2, err := GenerateEphemeralSigner("kid-tamper-2")
	if err != nil {
		t.Fatal(err)
	}

	ring := NewKeyRing()
	_ = ring.AddPublicKey("kid-tamper-1", pub1, KeyStatusActive)
	_ = ring.AddPublicKey("kid-tamper-2", pub2, KeyStatusActive)
	verifier, err := NewVerifier(ring)
	if err != nil {
		t.Fatal(err)
	}

	base := Entitlement{
		LicenseID:        "lic_tamper_001",
		ProductCode:      "wallphp-desktop",
		PlanCode:         "pro-annual",
		CustomerHash:     HashCustomer("cust@example.com", "salt-t"),
		DeviceIDHash:     HashDeviceID("dev-hw-001", "salt-t"),
		Skills:           []string{"ai-policy-hardening", "php-runtime-validation"},
		MaxActivations:   2,
		IssuedAt:         now,
		ExpiresAt:        now.Add(365 * 24 * time.Hour),
		Status:           StatusActive,
		OfflineGraceNote: DefaultOfflineGraceNote,
	}
	signed, err := signer1.Sign(base)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := verifier.Verify(signed, now.Add(time.Minute)); err != nil {
		t.Fatalf("baseline signed entitlement failed verify: %v", err)
	}

	cases := []struct {
		name    string
		mutate  func(*SignedEntitlement)
		wantErr error
	}{
		{"license_id", func(s *SignedEntitlement) { s.Payload.LicenseID = "lic_tamper_002" }, ErrInvalidSignature},
		{"product_code", func(s *SignedEntitlement) { s.Payload.ProductCode = "wallphp-enterprise" }, ErrInvalidSignature},
		{"plan_code", func(s *SignedEntitlement) { s.Payload.PlanCode = "enterprise-unlimited" }, ErrInvalidSignature},
		{"seats_max_activations", func(s *SignedEntitlement) { s.Payload.MaxActivations = 100 }, ErrInvalidSignature},
		{"expires_at_extended", func(s *SignedEntitlement) { s.Payload.ExpiresAt = s.Payload.ExpiresAt.Add(time.Second) }, ErrInvalidSignature},
		{"issued_at_shifted", func(s *SignedEntitlement) { s.Payload.IssuedAt = s.Payload.IssuedAt.Add(-time.Second) }, ErrInvalidSignature},
		{"device_id_hash", func(s *SignedEntitlement) { s.Payload.DeviceIDHash = HashDeviceID("other-machine", "salt-t") }, ErrInvalidSignature},
		{"customer_hash", func(s *SignedEntitlement) { s.Payload.CustomerHash = HashCustomer("other@example.com", "salt-t") }, ErrInvalidSignature},
		{"skills_added", func(s *SignedEntitlement) { s.Payload.Skills = append(s.Payload.Skills, "laravel-architecture") }, ErrInvalidSignature},
		{"status_changed", func(s *SignedEntitlement) { s.Payload.Status = StatusSuspended }, ErrInvalidSignature},
		{"offline_grace_note", func(s *SignedEntitlement) { s.Payload.OfflineGraceNote = "tampered note" }, ErrInvalidSignature},
		{"key_id_swapped_other_active", func(s *SignedEntitlement) { s.Payload.KeyID = "kid-tamper-2" }, ErrInvalidSignature},
		{"key_id_unknown", func(s *SignedEntitlement) { s.Payload.KeyID = "kid-nonexistent" }, ErrUnknownSigningKey},
		{"key_id_empty", func(s *SignedEntitlement) { s.Payload.KeyID = "" }, ErrUnknownSigningKey},
		{"signature_bit_flip", func(s *SignedEntitlement) {
			raw, _ := base64.StdEncoding.DecodeString(s.SignatureBase64)
			raw[0] ^= 0x80
			s.SignatureBase64 = base64.StdEncoding.EncodeToString(raw)
		}, ErrInvalidSignature},
		{"signature_truncated", func(s *SignedEntitlement) {
			s.SignatureBase64 = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize-1))
		}, ErrInvalidSignature},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cp := signed
			cp.Payload.Skills = append([]string(nil), signed.Payload.Skills...)
			tc.mutate(&cp)
			if err := verifier.Verify(cp, now.Add(time.Minute)); !errors.Is(err, tc.wantErr) {
				t.Fatalf("tamper %s: got %v, want %v", tc.name, err, tc.wantErr)
			}
		})
	}
}

func TestSaltedDeviceFingerprintDeterminismAndSaltIsolation(t *testing.T) {
	t.Parallel()

	rawDevice := "hw-uuid-9876-5432-abcd"
	saltA := "tenant-salt-alpha"
	saltB := "tenant-salt-beta"

	// Determinism across repeated calls.
	h1 := HashDeviceID(rawDevice, saltA)
	h2 := HashDeviceID(rawDevice, saltA)
	if h1 != h2 {
		t.Fatalf("HashDeviceID not deterministic: %q != %q", h1, h2)
	}
	if len(h1) != 64 {
		t.Fatalf("expected 64-char SHA-256 hex digest, got len=%d (%q)", len(h1), h1)
	}
	for i := 0; i < len(h1); i++ {
		c := h1[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			t.Fatalf("non-lowercase-hex char %q in digest %q", c, h1)
		}
	}

	// Leading/trailing whitespace is canonicalized identically.
	if hTrim := HashDeviceID("  \t"+rawDevice+"\n ", saltA); hTrim != h1 {
		t.Fatalf("HashDeviceID whitespace canonicalization failed: %q != %q", hTrim, h1)
	}

	// Salt isolation: different salts yield distinct digests.
	hSaltB := HashDeviceID(rawDevice, saltB)
	hEmptySalt := HashDeviceID(rawDevice, "")
	if h1 == hSaltB || h1 == hEmptySalt || hSaltB == hEmptySalt {
		t.Fatalf("salt isolation failed: a=%q b=%q empty=%q", h1, hSaltB, hEmptySalt)
	}

	// Device isolation: different devices under same salt yield distinct digests.
	hOtherDev := HashDeviceID("hw-uuid-9876-5432-abce", saltA)
	if h1 == hOtherDev {
		t.Fatalf("device isolation failed for adjacent device IDs")
	}

	// Neither raw device ID nor salt appears in digest.
	if strings.Contains(h1, rawDevice) || strings.Contains(h1, saltA) {
		t.Fatalf("device fingerprint leaked plaintext input or salt")
	}

	// Domain separation between device, license key, and customer hashes.
	keyH := HashLicenseKey(rawDevice, saltA)
	custH := HashCustomer(rawDevice, saltA)
	if h1 == keyH || h1 == custH || keyH == custH {
		t.Fatalf("domain separation violated across HashDeviceID/HashLicenseKey/HashCustomer")
	}

	// HashCustomer normalizes case and whitespace.
	if HashCustomer("  Alice@Example.COM ", saltA) != HashCustomer("alice@example.com", saltA) {
		t.Fatalf("HashCustomer failed case/whitespace normalization")
	}
}

func TestLicensingNegativeAndStoreEdgeCases(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 17, 0, 0, 0, time.UTC)
	signer, pub, err := GenerateEphemeralSigner("kid-edge")
	if err != nil {
		t.Fatal(err)
	}

	// KeyRing negative paths.
	ring := NewKeyRing()
	if err := ring.AddKey(PublicKeyRecord{KeyID: "", PublicKey: pub}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("empty key_id: %v", err)
	}
	if err := ring.AddKey(PublicKeyRecord{KeyID: "k1", PublicKey: []byte("short")}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short pubkey: %v", err)
	}
	if err := ring.AddKey(PublicKeyRecord{KeyID: "k1", PublicKey: pub, Status: "bogus"}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("invalid status: %v", err)
	}
	if err := ring.RetireKey("missing", now); !errors.Is(err, ErrUnknownSigningKey) {
		t.Fatalf("RetireKey missing: %v", err)
	}
	if err := ring.RevokeKey("missing", now); !errors.Is(err, ErrUnknownSigningKey) {
		t.Fatalf("RevokeKey missing: %v", err)
	}
	if err := ring.AddPublicKey("kid-edge", pub, KeyStatusActive); err != nil {
		t.Fatal(err)
	}

	// Signer / ParsePrivateKeyBase64 / Verifier negative paths.
	if _, err := NewSigner("", make(ed25519.PrivateKey, ed25519.PrivateKeySize)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("NewSigner empty kid: %v", err)
	}
	if _, err := NewSigner("k", []byte("short")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("NewSigner short key: %v", err)
	}
	if _, err := ParsePrivateKeyBase64("!!!not-b64!!!"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("ParsePrivateKeyBase64 bad b64: %v", err)
	}
	if _, err := ParsePrivateKeyBase64(base64.StdEncoding.EncodeToString([]byte("wrong-len"))); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("ParsePrivateKeyBase64 wrong len: %v", err)
	}
	if _, err := NewVerifier(nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("NewVerifier(nil): %v", err)
	}

	// Signed entitlement with non-active statuses must fail closed in Verifier.
	verifier, _ := NewVerifier(ring)
	for _, tc := range []struct {
		status  string
		wantErr error
	}{
		{StatusRevoked, ErrLicenseRevoked},
		{StatusSuspended, ErrLicenseSuspended},
		{StatusExpired, ErrLicenseExpired},
		{StatusPastDue, ErrLicenseNotActive},
	} {
		tok, err := signer.Sign(Entitlement{
			LicenseID:   "lic_st_" + tc.status,
			ProductCode: "wallphp-desktop",
			PlanCode:    "pro-annual",
			IssuedAt:    now,
			ExpiresAt:   now.Add(time.Hour),
			Status:      tc.status,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := verifier.Verify(tok, now); !errors.Is(err, tc.wantErr) {
			t.Fatalf("status %s: got %v, want %v", tc.status, err, tc.wantErr)
		}
	}

	// Service & MemoryStore negative paths.
	if _, err := NewService(ServiceConfig{Signer: signer}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("NewService nil store: %v", err)
	}
	if _, err := NewService(ServiceConfig{Store: NewMemoryStore()}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("NewService nil signer: %v", err)
	}

	store := NewMemoryStore()
	svc, err := NewService(ServiceConfig{
		Store:  store,
		Signer: signer,
		Clock:  clock.FixedClock{Current: now},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.IssueLicense(context.Background(), IssueLicenseRequest{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("IssueLicense empty: %v", err)
	}
	iss, err := svc.IssueLicense(context.Background(), IssueLicenseRequest{
		ProductCode:        "wallphp-desktop",
		PlanCode:           "pro-annual",
		CustomerIdentifier: "edge@example.com",
		ExpiresAt:          now.Add(10 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Duplicate CreateLicense in store fails with ErrLicenseAlreadyExists.
	if err := store.CreateLicense(context.Background(), iss.License); !errors.Is(err, ErrLicenseAlreadyExists) {
		t.Fatalf("duplicate CreateLicense: %v", err)
	}
	// UpdateLicense on nonexistent ID fails with ErrLicenseNotFound.
	if err := store.UpdateLicense(context.Background(), License{ID: "nonexistent"}); !errors.Is(err, ErrLicenseNotFound) {
		t.Fatalf("UpdateLicense missing: %v", err)
	}
	// Activate by LicenseID + pre-hashed DeviceIDHash + long label truncation + unknown OS -> "other".
	act, err := svc.ActivateDevice(context.Background(), ActivateDeviceRequest{
		LicenseID:    iss.License.ID,
		DeviceIDHash: HashDeviceID("dev-edge", "s"),
		DeviceLabel:  strings.Repeat("L", 200),
		OSFamily:     "freebsd",
	})
	if err != nil {
		t.Fatalf("ActivateDevice by LicenseID: %v", err)
	}
	if len(act.Activation.DeviceLabel) != 128 || act.Activation.OSFamily != "other" {
		t.Fatalf("unexpected label len=%d os=%q", len(act.Activation.DeviceLabel), act.Activation.OSFamily)
	}
	if list, err := store.ListActivations(context.Background(), iss.License.ID); err != nil || len(list) != 1 {
		t.Fatalf("ListActivations: %+v err=%v", list, err)
	}

	// Missing license / missing device inputs fail with ErrInvalidInput.
	if _, err := svc.ActivateDevice(context.Background(), ActivateDeviceRequest{}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ActivateDevice missing license: %v", err)
	}
	if _, err := svc.ActivateDevice(context.Background(), ActivateDeviceRequest{LicenseID: iss.License.ID}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("ActivateDevice missing device: %v", err)
	}
	if err := svc.DeactivateDevice(context.Background(), DeactivateDeviceRequest{LicenseID: iss.License.ID, RawDeviceID: "never-activated"}); !errors.Is(err, ErrActivationNotFound) {
		t.Fatalf("DeactivateDevice missing activation: %v", err)
	}

	// Revoke then attempt SuspendLicense -> must NOT downgrade revoked to suspended!
	if err := svc.RevokeLicense(context.Background(), iss.License.ID, "", "", "abuse"); err != nil {
		t.Fatal(err)
	}
	if err := svc.SuspendLicense(context.Background(), iss.License.ID, "", "", "past_due"); err != nil {
		t.Fatal(err)
	}
	gotLic, err := svc.GetLicense(context.Background(), iss.License.ID)
	if err != nil || gotLic.Status != StatusRevoked {
		t.Fatalf("revoked license downgraded to %q (err=%v)", gotLic.Status, err)
	}
}
