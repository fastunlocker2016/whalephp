package licensing

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"time"
)

const runtimeLicenseDomain = "whalephp-runtime-license-v1\n"

// RuntimeLicensePayload is the canonical `.whalelic` customer PHP server license payload
// signed by the Owner API / Workstation License Authority and verified natively inside
// whalephp.so (Rust/C) and Go.
// IMPORTANT: struct fields MUST stay in strict alphabetical JSON key order to match
// native/wallphp-crypto-rs/src/license.rs::RuntimeLicensePayload::canonical_json().
type RuntimeLicensePayload struct {
	AllowedDomains           []string `json:"allowed_domains"`
	AllowedServerIPs         []string `json:"allowed_server_ips"`
	CustomerHash             string   `json:"customer_hash"`
	ExpiresAtUnix            int64    `json:"expires_at_unix"`
	Features                 []string `json:"features"`
	IssuedAtUnix             int64    `json:"issued_at_unix"`
	KeyID                    string   `json:"key_id"`
	LeaseRefreshAfterUnix    int64    `json:"lease_refresh_after_unix"`
	LicenseID                string   `json:"license_id"`
	MachineFingerprintSHA256 string   `json:"machine_fingerprint_sha256"`
	MaxPHPID                 uint32   `json:"max_php_id"`
	MinPHPID                 uint32   `json:"min_php_id"`
	NotBeforeUnix            int64    `json:"not_before_unix"`
	PlanCode                 string   `json:"plan_code"`
	ProductID                string   `json:"product_id"`
	WrappedMasterKeyB64      string   `json:"wrapped_master_key_b64"`
}

// SignedRuntimeLicense is the JSON document written to `.whalelic` files.
type SignedRuntimeLicense struct {
	Payload         RuntimeLicensePayload `json:"payload"`
	SignatureBase64 string                `json:"signature_b64"`
}

// RuntimeLicenseVerifyContext carries live PHP server attributes checked against `.whalelic`.
type RuntimeLicenseVerifyContext struct {
	PHPVersionID             uint32
	Now                      time.Time
	RuntimeHost              string
	ServerIP                 string
	MachineFingerprintSHA256 string
	ExpectedProductID        string
	CRL                      *SignedRevocationList
}

// Normalize canonicalizes all fields and sorts/deduplicates arrays matching Rust license.rs.
func (p RuntimeLicensePayload) Normalize() RuntimeLicensePayload {
	return RuntimeLicensePayload{
		AllowedDomains:           normalizeSortedStrings(p.AllowedDomains, true),
		AllowedServerIPs:         normalizeSortedStrings(p.AllowedServerIPs, true),
		CustomerHash:             strings.TrimSpace(p.CustomerHash),
		ExpiresAtUnix:            p.ExpiresAtUnix,
		Features:                 normalizeSortedStrings(p.Features, false),
		IssuedAtUnix:             p.IssuedAtUnix,
		KeyID:                    strings.TrimSpace(p.KeyID),
		LeaseRefreshAfterUnix:    p.LeaseRefreshAfterUnix,
		LicenseID:                strings.TrimSpace(p.LicenseID),
		MachineFingerprintSHA256: strings.ToLower(strings.TrimSpace(p.MachineFingerprintSHA256)),
		MaxPHPID:                 p.MaxPHPID,
		MinPHPID:                 p.MinPHPID,
		NotBeforeUnix:            p.NotBeforeUnix,
		PlanCode:                 strings.TrimSpace(p.PlanCode),
		ProductID:                strings.TrimSpace(p.ProductID),
		WrappedMasterKeyB64:      strings.TrimSpace(p.WrappedMasterKeyB64),
	}
}

// CanonicalRuntimeLicenseBytes returns the exact domain-separated bytes signed by Ed25519,
// byte-for-byte identical to Rust native/wallphp-crypto-rs/src/license.rs.
func CanonicalRuntimeLicenseBytes(p RuntimeLicensePayload) ([]byte, error) {
	norm := p.Normalize()
	if norm.LicenseID == "" || norm.KeyID == "" || norm.ProductID == "" || norm.PlanCode == "" {
		return nil, fmt.Errorf("%w: license_id, key_id, product_id, and plan_code are required", ErrInvalidInput)
	}
	raw, err := marshalCompactNoHTML(norm)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical runtime license: %w", err)
	}
	out := make([]byte, 0, len(runtimeLicenseDomain)+len(raw))
	out = append(out, runtimeLicenseDomain...)
	out = append(out, raw...)
	return out, nil
}

// SignRuntimeLicense signs a customer PHP runtime `.whalelic` payload with Ed25519.
func SignRuntimeLicense(ctx context.Context, signer CryptoSigner, p RuntimeLicensePayload) (SignedRuntimeLicense, error) {
	if signer == nil {
		return SignedRuntimeLicense{}, fmt.Errorf("%w: signer is required", ErrInvalidKey)
	}
	p.KeyID = signer.KeyID()
	norm := p.Normalize()
	msg, err := CanonicalRuntimeLicenseBytes(norm)
	if err != nil {
		return SignedRuntimeLicense{}, err
	}
	sig, err := signer.SignBytes(ctx, msg)
	if err != nil {
		return SignedRuntimeLicense{}, err
	}
	return SignedRuntimeLicense{
		Payload:         norm,
		SignatureBase64: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// VerifyRuntimeLicense verifies the Ed25519 signature, optional signed CRL, product binding,
// time bounds, PHP version range, domain, server IP, and machine fingerprint fail-closed.
func VerifyRuntimeLicense(ring *KeyRing, lic SignedRuntimeLicense, vctx RuntimeLicenseVerifyContext) error {
	if ring == nil {
		return fmt.Errorf("%w: key ring is required", ErrInvalidKey)
	}
	norm := lic.Payload.Normalize()
	keyRec, ok := ring.Lookup(norm.KeyID)
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownSigningKey, norm.KeyID)
	}
	switch keyRec.Status {
	case KeyStatusRevoked:
		return fmt.Errorf("%w: %q", ErrRevokedSigningKey, keyRec.KeyID)
	case KeyStatusActive, KeyStatusRetiring:
	default:
		return fmt.Errorf("%w: %q has status %q", ErrUntrustedSigningKey, keyRec.KeyID, keyRec.Status)
	}
	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lic.SignatureBase64))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed Ed25519 signature", ErrInvalidSignature)
	}
	msg, err := CanonicalRuntimeLicenseBytes(norm)
	if err != nil {
		return err
	}
	if !ed25519.Verify(keyRec.PublicKey, msg, sigBytes) {
		return fmt.Errorf("%w: Ed25519 runtime license verification failed", ErrInvalidSignature)
	}

	now := vctx.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUnix := now.UTC().Unix()

	if vctx.CRL != nil {
		if err := VerifyCRL(ring, *vctx.CRL, now); err != nil {
			return err
		}
		if vctx.CRL.IsKeyRevoked(norm.KeyID) {
			return fmt.Errorf("%w: %q revoked via CRL", ErrRevokedSigningKey, norm.KeyID)
		}
		if vctx.CRL.IsLicenseRevoked(norm.LicenseID) {
			return fmt.Errorf("%w: %q revoked via CRL", ErrLicenseRevoked, norm.LicenseID)
		}
	}

	if expProd := strings.TrimSpace(vctx.ExpectedProductID); expProd != "" && norm.ProductID != expProd {
		return fmt.Errorf("%w: product_id %q does not match expected %q", ErrInvalidInput, norm.ProductID, expProd)
	}
	if norm.NotBeforeUnix > 0 && nowUnix+300 < norm.NotBeforeUnix {
		return ErrLicenseNotYetValid
	}
	if norm.ExpiresAtUnix > 0 && nowUnix > norm.ExpiresAtUnix {
		return ErrLicenseExpired
	}
	if vctx.PHPVersionID > 0 {
		if norm.MinPHPID > 0 && vctx.PHPVersionID < norm.MinPHPID {
			return fmt.Errorf("%w: PHP version %d below license minimum %d", ErrInvalidInput, vctx.PHPVersionID, norm.MinPHPID)
		}
		if norm.MaxPHPID > 0 && vctx.PHPVersionID > norm.MaxPHPID {
			return fmt.Errorf("%w: PHP version %d above license maximum %d", ErrInvalidInput, vctx.PHPVersionID, norm.MaxPHPID)
		}
	}
	if len(norm.AllowedDomains) > 0 && !runtimeHostMatchesList(vctx.RuntimeHost, norm.AllowedDomains) {
		return fmt.Errorf("%w: host %q not authorized by runtime license", ErrInvalidInput, vctx.RuntimeHost)
	}
	if len(norm.AllowedServerIPs) > 0 {
		gotIP := strings.ToLower(strings.TrimSpace(vctx.ServerIP))
		matched := false
		for _, ip := range norm.AllowedServerIPs {
			if gotIP == ip {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("%w: server IP %q not authorized by runtime license", ErrInvalidInput, vctx.ServerIP)
		}
	}
	if norm.MachineFingerprintSHA256 != "" {
		gotFP := strings.ToLower(strings.TrimSpace(vctx.MachineFingerprintSHA256))
		if len(gotFP) != len(norm.MachineFingerprintSHA256) ||
			subtle.ConstantTimeCompare([]byte(gotFP), []byte(norm.MachineFingerprintSHA256)) != 1 {
			return ErrDeviceMismatch
		}
	}
	return nil
}

func runtimeHostMatchesList(rawHost string, allowed []string) bool {
	host := strings.ToLower(strings.TrimSpace(rawHost))
	if host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	for _, pat := range allowed {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if p == host {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // ".example.com"
			if len(host) > len(suffix) && strings.HasSuffix(host, suffix) {
				return true
			}
		}
	}
	return false
}
