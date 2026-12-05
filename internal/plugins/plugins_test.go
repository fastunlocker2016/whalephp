package plugins

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestBuiltInPluginsAndCapabilityGating(t *testing.T) {
	reg := NewRegistry(nil)

	builtins := reg.BuiltInPlugins()
	if len(builtins) != 6 {
		t.Fatalf("expected 6 built-in plugins, got %d", len(builtins))
	}

	expectedIDs := []string{
		"core.scanner.readonly",
		"core.runtime.php-inspector",
		"core.security.ai-policy-guard",
		"core.billing.mor-adapters",
		"core.vendor.preflight-contracts",
		"core.privacy.compliance-pack",
	}
	for _, id := range expectedIDs {
		status, ok := reg.Get(id)
		if !ok {
			t.Fatalf("built-in plugin %q missing from registry", id)
		}
		if status.Manifest.TrustLevel != TrustBuiltIn || !status.Enabled {
			t.Errorf("unexpected status for built-in %q: %+v", id, status)
		}
	}

	// Authorized built-in actions succeed.
	if err := reg.Authorize("core.scanner.readonly", CapFSRead); err != nil {
		t.Fatalf("expected core.scanner.readonly to have fs:read: %v", err)
	}
	if err := reg.Authorize("core.security.ai-policy-guard", CapPolicyAI); err != nil {
		t.Fatalf("expected ai-policy-guard to have policy:ai: %v", err)
	}

	// Unauthorized capability requests fail closed.
	if err := reg.Authorize("core.scanner.readonly", CapPaymentWebhook); !errors.Is(err, ErrCapabilityDenied) {
		t.Fatalf("expected ErrCapabilityDenied for scanner requesting payment:webhook, got %v", err)
	}
	if err := reg.Authorize("core.runtime.php-inspector", CapFSRead); !errors.Is(err, ErrCapabilityDenied) {
		t.Fatalf("expected ErrCapabilityDenied for php-inspector requesting fs:read, got %v", err)
	}
	if err := reg.Authorize("core.scanner.readonly", Capability("shell:exec")); !errors.Is(err, ErrUnknownCapability) {
		t.Fatalf("expected ErrUnknownCapability for unknown cap, got %v", err)
	}
	if err := reg.Authorize("nonexistent.plugin", CapFSRead); !errors.Is(err, ErrPluginNotFound) {
		t.Fatalf("expected ErrPluginNotFound, got %v", err)
	}

	// Disable / Enable lifecycle.
	if err := reg.Disable("core.scanner.readonly"); err != nil {
		t.Fatalf("Disable failed: %v", err)
	}
	if err := reg.Authorize("core.scanner.readonly", CapFSRead); !errors.Is(err, ErrPluginDisabled) {
		t.Fatalf("expected ErrPluginDisabled after Disable, got %v", err)
	}
	if err := reg.Enable("core.scanner.readonly"); err != nil {
		t.Fatalf("Enable failed: %v", err)
	}
	if err := reg.Authorize("core.scanner.readonly", CapFSRead); err != nil {
		t.Fatalf("expected authorization restored after Enable: %v", err)
	}
}

func TestThirdPartyManifestSigningVerificationAndNegativeCases(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	otherPub, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey other: %v", err)
	}

	reg := NewRegistry(map[string]ed25519.PublicKey{
		"vendor_kid_2026": pub,
	})

	base := PluginManifest{
		ID:           "ext.cpanel.preflight",
		Name:         "cPanel Hosting Preflight Pack",
		Version:      "1.2.0",
		Kind:         "declarative-pack",
		Description:  "Declarative hosting preflight heuristics for cPanel environments.",
		Capabilities: []Capability{CapPHPInspect, CapReportExport},
		SHA256:       sha256Hex("pack-payload-v1.2.0"),
	}

	signed, err := SignManifest(base, "vendor_kid_2026", priv)
	if err != nil {
		t.Fatalf("SignManifest: %v", err)
	}
	if err := VerifyManifest(signed, pub); err != nil {
		t.Fatalf("VerifyManifest valid: %v", err)
	}

	// Negative 1: unsigned third-party manifest rejected.
	if err := reg.Register(base); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for unsigned manifest, got %v", err)
	}

	// Negative 2: tampered capability after signing rejected.
	tampered := cloneManifest(signed)
	tampered.Capabilities = append(tampered.Capabilities, CapFSRead)
	if err := reg.Register(tampered); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered capabilities, got %v", err)
	}

	// Negative 3: tampered SHA256 after signing rejected.
	tamperedHash := cloneManifest(signed)
	tamperedHash.SHA256 = sha256Hex("malicious-payload")
	if err := reg.Register(tamperedHash); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for tampered sha256, got %v", err)
	}

	// Negative 4: signed with untrusted key_id rejected.
	wrongKeyManifest, err := SignManifest(base, "unknown_kid", otherPriv)
	if err != nil {
		t.Fatalf("SignManifest wrong key: %v", err)
	}
	if err := reg.Register(wrongKeyManifest); !errors.Is(err, ErrUntrustedKey) {
		t.Fatalf("expected ErrUntrustedKey, got %v", err)
	}

	// Negative 5: signed with wrong key under known key_id rejected.
	spoofedKeyID, err := SignManifest(base, "vendor_kid_2026", otherPriv)
	if err != nil {
		t.Fatalf("SignManifest spoofed kid: %v", err)
	}
	if err := VerifyManifest(spoofedKeyID, pub); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for wrong private key, got %v", err)
	}
	if err := VerifyManifest(signed, otherPub); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature against wrong public key, got %v", err)
	}

	// Negative 6: unknown capability rejected even before signing.
	badCap := base
	badCap.Capabilities = []Capability{Capability("net:raw")}
	if _, err := SignManifest(badCap, "vendor_kid_2026", priv); !errors.Is(err, ErrUnknownCapability) {
		t.Fatalf("expected ErrUnknownCapability, got %v", err)
	}

	// Negative 7: spoofing built-in core.* ID rejected.
	spoofCore := base
	spoofCore.ID = "core.spoofed.plugin"
	spoofCoreSigned, err := SignManifest(spoofCore, "vendor_kid_2026", priv)
	if err != nil {
		t.Fatalf("SignManifest spoofCore: %v", err)
	}
	if err := reg.Register(spoofCoreSigned); !errors.Is(err, ErrInvalidManifest) {
		t.Fatalf("expected ErrInvalidManifest for spoofed core.* ID, got %v", err)
	}

	// Positive: valid signed third-party plugin registers and enforces capabilities.
	if err := reg.Register(signed); err != nil {
		t.Fatalf("Register valid signed manifest failed: %v", err)
	}
	if err := reg.Register(signed); !errors.Is(err, ErrPluginExists) {
		t.Fatalf("expected ErrPluginExists on duplicate registration, got %v", err)
	}
	if err := reg.Authorize(signed.ID, CapPHPInspect); err != nil {
		t.Fatalf("expected registered plugin to be authorized for php:inspect: %v", err)
	}
	if err := reg.Authorize(signed.ID, CapFSRead); !errors.Is(err, ErrCapabilityDenied) {
		t.Fatalf("expected ErrCapabilityDenied for undeclared fs:read, got %v", err)
	}

	list := reg.List()
	if len(list) != 7 {
		t.Fatalf("expected 7 registered plugins, got %d", len(list))
	}
}

func TestRegistryConcurrentAccess(t *testing.T) {
	reg := NewRegistry(nil)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				_ = reg.Authorize("core.scanner.readonly", CapFSRead)
				_ = reg.List()
				_, _ = reg.Get("core.security.ai-policy-guard")
			}
		}()
	}
	wg.Wait()
}
