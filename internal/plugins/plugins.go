package plugins

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Capability identifies an explicit, deny-by-default permission scope.
type Capability string

const (
	CapFSRead          Capability = "fs:read"
	CapPHPInspect      Capability = "php:inspect"
	CapPolicyAI        Capability = "policy:ai"
	CapCryptoVerify    Capability = "crypto:verify"
	CapPaymentWebhook  Capability = "payment:webhook"
	CapVendorPreflight Capability = "vendor:preflight"
	CapReportExport    Capability = "report:export"
)

// TrustLevel captures how a plugin manifest was authenticated.
type TrustLevel string

const (
	TrustBuiltIn   TrustLevel = "built-in"
	TrustVerified  TrustLevel = "verified"
	TrustUntrusted TrustLevel = "untrusted"
)

const pluginManifestDomainPrefix = "wallphp.plugin.manifest.v1\n"

var (
	// ErrInvalidManifest indicates missing/malformed manifest metadata or invalid capabilities.
	ErrInvalidManifest = errors.New("plugins: invalid manifest")
	// ErrInvalidSignature indicates missing, malformed, or failed Ed25519 signature verification.
	ErrInvalidSignature = errors.New("plugins: invalid manifest signature")
	// ErrUnknownCapability indicates an unrecognized capability string.
	ErrUnknownCapability = errors.New("plugins: unknown capability")
	// ErrPluginNotFound indicates the requested plugin ID is not registered.
	ErrPluginNotFound = errors.New("plugins: plugin not found")
	// ErrPluginExists indicates an attempted duplicate or built-in ID registration.
	ErrPluginExists = errors.New("plugins: plugin already registered")
	// ErrPluginDisabled indicates an authorization check against a disabled plugin.
	ErrPluginDisabled = errors.New("plugins: plugin disabled")
	// ErrCapabilityDenied indicates a plugin is not authorized for the requested capability.
	ErrCapabilityDenied = errors.New("plugins: capability denied")
	// ErrUntrustedKey indicates the manifest key_id is unknown to the registry.
	ErrUntrustedKey = errors.New("plugins: untrusted signing key_id")
)

var validCapabilities = map[Capability]struct{}{
	CapFSRead:          {},
	CapPHPInspect:      {},
	CapPolicyAI:        {},
	CapCryptoVerify:    {},
	CapPaymentWebhook:  {},
	CapVendorPreflight: {},
	CapReportExport:    {},
}

var rePluginID = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*$`)

// AllCapabilities returns all canonical capability scopes in deterministic order.
func AllCapabilities() []Capability {
	return []Capability{
		CapCryptoVerify,
		CapFSRead,
		CapPaymentWebhook,
		CapPHPInspect,
		CapPolicyAI,
		CapReportExport,
		CapVendorPreflight,
	}
}

// IsValidCapability reports whether c is an allowlisted WALLPHP capability.
func IsValidCapability(c Capability) bool {
	_, ok := validCapabilities[c]
	return ok
}

// PluginManifest describes a compiled built-in plugin or signed third-party capability manifest.
type PluginManifest struct {
	ID              string       `json:"id"`
	Name            string       `json:"name"`
	Version         string       `json:"version"`
	Kind            string       `json:"kind"`
	Description     string       `json:"description"`
	Capabilities    []Capability `json:"capabilities"`
	SHA256          string       `json:"sha256"`
	KeyID           string       `json:"key_id,omitempty"`
	SignatureBase64 string       `json:"signature_base64,omitempty"`
	TrustLevel      TrustLevel   `json:"trust_level"`
}

type canonicalPluginPayload struct {
	ID           string       `json:"id"`
	Name         string       `json:"name"`
	Version      string       `json:"version"`
	Kind         string       `json:"kind"`
	Description  string       `json:"description"`
	Capabilities []Capability `json:"capabilities"`
	SHA256       string       `json:"sha256"`
	KeyID        string       `json:"key_id"`
}

// SignManifest computes the canonical JSON payload for manifest and signs it using Ed25519.
func SignManifest(manifest PluginManifest, keyID string, priv ed25519.PrivateKey) (PluginManifest, error) {
	if strings.TrimSpace(keyID) == "" {
		return PluginManifest{}, fmt.Errorf("%w: key_id is required", ErrInvalidManifest)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return PluginManifest{}, fmt.Errorf("%w: invalid Ed25519 private key length", ErrInvalidSignature)
	}

	out := cloneManifest(manifest)
	out.KeyID = strings.TrimSpace(keyID)

	if err := validateManifestMetadata(out); err != nil {
		return PluginManifest{}, err
	}

	payload, err := canonicalPluginBytes(out)
	if err != nil {
		return PluginManifest{}, err
	}
	sig := ed25519.Sign(priv, payload)
	out.SignatureBase64 = base64.StdEncoding.EncodeToString(sig)
	out.TrustLevel = TrustVerified
	return out, nil
}

// VerifyManifest validates manifest metadata, capability allowlists, and the Ed25519 signature
// over its canonical JSON payload. Fails closed on any mismatch or tampering.
func VerifyManifest(manifest PluginManifest, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid Ed25519 public key length", ErrInvalidSignature)
	}
	if err := validateManifestMetadata(manifest); err != nil {
		return err
	}
	if strings.TrimSpace(manifest.KeyID) == "" {
		return fmt.Errorf("%w: key_id is required", ErrInvalidSignature)
	}
	if strings.TrimSpace(manifest.SignatureBase64) == "" {
		return fmt.Errorf("%w: signature_base64 is required", ErrInvalidSignature)
	}

	sig, err := base64.StdEncoding.DecodeString(manifest.SignatureBase64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed Ed25519 signature", ErrInvalidSignature)
	}

	payload, err := canonicalPluginBytes(manifest)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payload, sig) {
		return fmt.Errorf("%w: Ed25519 signature verification failed", ErrInvalidSignature)
	}
	return nil
}

func validateManifestMetadata(m PluginManifest) error {
	if !rePluginID.MatchString(m.ID) {
		return fmt.Errorf("%w: invalid plugin id %q", ErrInvalidManifest, m.ID)
	}
	if strings.TrimSpace(m.Name) == "" {
		return fmt.Errorf("%w: name is required", ErrInvalidManifest)
	}
	if strings.TrimSpace(m.Version) == "" {
		return fmt.Errorf("%w: version is required", ErrInvalidManifest)
	}
	if strings.TrimSpace(m.Kind) == "" {
		return fmt.Errorf("%w: kind is required", ErrInvalidManifest)
	}
	if strings.TrimSpace(m.Description) == "" {
		return fmt.Errorf("%w: description is required", ErrInvalidManifest)
	}
	if !isLowerHexSHA256(m.SHA256) {
		return fmt.Errorf("%w: sha256 must be a 64-character lowercase hex digest", ErrInvalidManifest)
	}
	seen := make(map[Capability]struct{}, len(m.Capabilities))
	for _, capName := range m.Capabilities {
		if !IsValidCapability(capName) {
			return fmt.Errorf("%w: %q", ErrUnknownCapability, capName)
		}
		if _, dup := seen[capName]; dup {
			return fmt.Errorf("%w: duplicate capability %q", ErrInvalidManifest, capName)
		}
		seen[capName] = struct{}{}
	}
	return nil
}

func canonicalPluginBytes(m PluginManifest) ([]byte, error) {
	caps := make([]Capability, len(m.Capabilities))
	copy(caps, m.Capabilities)
	sort.Slice(caps, func(i, j int) bool {
		return caps[i] < caps[j]
	})

	payload := canonicalPluginPayload{
		ID:           m.ID,
		Name:         m.Name,
		Version:      m.Version,
		Kind:         m.Kind,
		Description:  m.Description,
		Capabilities: caps,
		SHA256:       m.SHA256,
		KeyID:        m.KeyID,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical plugin payload: %w", err)
	}
	out := make([]byte, 0, len(pluginManifestDomainPrefix)+len(encoded))
	out = append(out, pluginManifestDomainPrefix...)
	out = append(out, encoded...)
	return out, nil
}

func cloneManifest(m PluginManifest) PluginManifest {
	out := m
	if m.Capabilities != nil {
		out.Capabilities = make([]Capability, len(m.Capabilities))
		copy(out.Capabilities, m.Capabilities)
	}
	return out
}

func isLowerHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func builtInDigest(id, version, kind string) string {
	sum := sha256.Sum256([]byte("wallphp.builtin.v1:" + id + ":" + version + ":" + kind))
	return hex.EncodeToString(sum[:])
}

// BuiltInPlugins returns the six core statically compiled WALLPHP built-in plugins.
func BuiltInPlugins() []PluginManifest {
	defs := []PluginManifest{
		{
			ID:           "core.scanner.readonly",
			Name:         "Read-Only Project Scanner",
			Version:      "1.0.0",
			Kind:         "builtin-go",
			Description:  "Bounded read-only project scanner enforcing root confinement, symlink rejection, exclusion reporting, and SHA-256 inventory without executing project code.",
			Capabilities: []Capability{CapFSRead, CapCryptoVerify, CapReportExport},
			TrustLevel:   TrustBuiltIn,
		},
		{
			ID:           "core.runtime.php-inspector",
			Name:         "PHP Runtime Inspector",
			Version:      "1.0.0",
			Kind:         "builtin-go",
			Description:  "Read-only allowlisted PHP CLI inspector capturing version, ABI, NTS/ZTS, INI paths, and modules while keeping Web/FPM SAPI explicitly Unknown.",
			Capabilities: []Capability{CapPHPInspect, CapReportExport},
			TrustLevel:   TrustBuiltIn,
		},
		{
			ID:           "core.security.ai-policy-guard",
			Name:         "AI Policy & Anti-Nulling Guard",
			Version:      "1.0.0",
			Kind:         "builtin-go",
			Description:  "Generates multi-standard static AI opt-out directives, enforces zero-AI-egress defaults, verifies Ed25519 manifests, and scans statically for anti-nulling indicators.",
			Capabilities: []Capability{CapFSRead, CapPolicyAI, CapCryptoVerify, CapReportExport},
			TrustLevel:   TrustBuiltIn,
		},
		{
			ID:           "core.billing.mor-adapters",
			Name:         "Merchant of Record Billing Adapters",
			Version:      "1.0.0",
			Kind:         "builtin-go",
			Description:  "Server-side Merchant of Record webhook adapters (Paddle Billing, Polar.sh, optional Stripe) enforcing HMAC verification, replay protection, and PCI-DSS SAQ-A separation.",
			Capabilities: []Capability{CapCryptoVerify, CapPaymentWebhook},
			TrustLevel:   TrustBuiltIn,
		},
		{
			ID:           "core.vendor.preflight-contracts",
			Name:         "WhalePHP Engine & Hosting Preflight",
			Version:      "1.0.0",
			Kind:         "builtin-go",
			Description:  "Strictly read-only runtime and hosting environment preflight contracts for WhalePHP Native Engine (whalephp / WPHP03) and Portable Envelope using canonical compatibility vocabulary.",
			Capabilities: []Capability{CapFSRead, CapPHPInspect, CapCryptoVerify, CapVendorPreflight, CapReportExport},
			TrustLevel:   TrustBuiltIn,
		},
		{
			ID:           "core.privacy.compliance-pack",
			Name:         "Privacy & Compliance Pack",
			Version:      "1.0.0",
			Kind:         "builtin-go",
			Description:  "Formal GDPR (Art. 6, 13, 15-22, 32-34) and 2026 CCPA/CPRA privacy policy engine, local-first consent validation, and log secret redaction.",
			Capabilities: []Capability{CapFSRead, CapPolicyAI, CapReportExport},
			TrustLevel:   TrustBuiltIn,
		},
	}

	for i := range defs {
		defs[i].SHA256 = builtInDigest(defs[i].ID, defs[i].Version, defs[i].Kind)
	}
	return defs
}
