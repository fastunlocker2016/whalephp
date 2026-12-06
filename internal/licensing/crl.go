package licensing

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

const signedCRLDomain = "whalephp-crl-v1\n"

// RevocationListPayload is the canonical signed CRL payload shared byte-for-byte
// between the Go Owner API, Desktop/CLI verifier, and Rust/C native whalephp.so.
// IMPORTANT: struct fields MUST remain in exact alphabetical JSON key order to match
// native/wallphp-crypto-rs/src/license.rs::RevocationListPayload::canonical_json().
type RevocationListPayload struct {
	CRLVersion        uint32   `json:"crl_version"`
	IssuedAtUnix      int64    `json:"issued_at_unix"`
	KeyID             string   `json:"key_id"`
	RevokedKeyIDs     []string `json:"revoked_key_ids"`
	RevokedLicenseIDs []string `json:"revoked_license_ids"`
	ValidUntilUnix    int64    `json:"valid_until_unix"`
}

// SignedRevocationList pairs a canonical RevocationListPayload with its Ed25519 signature.
type SignedRevocationList struct {
	Payload         RevocationListPayload `json:"payload"`
	SignatureBase64 string                `json:"signature_b64"`
}

func normalizeSortedStrings(items []string, lowercase bool) []string {
	if len(items) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if lowercase {
			s = strings.ToLower(s)
		}
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func marshalCompactNoHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// Normalize canonicalizes the CRL payload with sorted, deduplicated IDs.
func (p RevocationListPayload) Normalize() RevocationListPayload {
	ver := p.CRLVersion
	if ver == 0 {
		ver = 1
	}
	return RevocationListPayload{
		CRLVersion:        ver,
		IssuedAtUnix:      p.IssuedAtUnix,
		KeyID:             strings.TrimSpace(p.KeyID),
		RevokedKeyIDs:     normalizeSortedStrings(p.RevokedKeyIDs, false),
		RevokedLicenseIDs: normalizeSortedStrings(p.RevokedLicenseIDs, false),
		ValidUntilUnix:    p.ValidUntilUnix,
	}
}

// CanonicalCRLBytes returns the exact domain-separated byte slice signed by Ed25519,
// matching Rust native/wallphp-crypto-rs/src/license.rs byte-for-byte.
func CanonicalCRLBytes(p RevocationListPayload) ([]byte, error) {
	norm := p.Normalize()
	if norm.CRLVersion != 1 {
		return nil, fmt.Errorf("%w: unsupported crl_version %d", ErrCRLInvalid, norm.CRLVersion)
	}
	if norm.KeyID == "" {
		return nil, fmt.Errorf("%w: key_id is required", ErrCRLInvalid)
	}
	raw, err := marshalCompactNoHTML(norm)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical CRL: %w", err)
	}
	out := make([]byte, 0, len(signedCRLDomain)+len(raw))
	out = append(out, signedCRLDomain...)
	out = append(out, raw...)
	return out, nil
}

// SignCRL signs a revocation list using CryptoSigner.
func SignCRL(ctx context.Context, signer CryptoSigner, p RevocationListPayload) (SignedRevocationList, error) {
	if signer == nil {
		return SignedRevocationList{}, fmt.Errorf("%w: signer is required", ErrInvalidKey)
	}
	p.KeyID = signer.KeyID()
	norm := p.Normalize()
	msg, err := CanonicalCRLBytes(norm)
	if err != nil {
		return SignedRevocationList{}, err
	}
	sig, err := signer.SignBytes(ctx, msg)
	if err != nil {
		return SignedRevocationList{}, err
	}
	return SignedRevocationList{
		Payload:         norm,
		SignatureBase64: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// VerifyCRL verifies the Ed25519 signature and validity window of a SignedRevocationList
// against a desktop-safe KeyRing fail-closed.
func VerifyCRL(ring *KeyRing, crl SignedRevocationList, now time.Time) error {
	if ring == nil {
		return fmt.Errorf("%w: key ring is required", ErrInvalidKey)
	}
	norm := crl.Payload.Normalize()
	if norm.KeyID == "" {
		return fmt.Errorf("%w: missing key_id", ErrCRLInvalid)
	}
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
	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(crl.SignatureBase64))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed Ed25519 signature", ErrCRLInvalid)
	}
	msg, err := CanonicalCRLBytes(norm)
	if err != nil {
		return err
	}
	if !ed25519.Verify(keyRec.PublicKey, msg, sigBytes) {
		return fmt.Errorf("%w: Ed25519 signature mismatch", ErrCRLInvalid)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowUnix := now.UTC().Unix()
	if norm.ValidUntilUnix > 0 && nowUnix > norm.ValidUntilUnix {
		return ErrCRLExpired
	}
	if norm.IssuedAtUnix > 0 && nowUnix+300 < norm.IssuedAtUnix {
		return fmt.Errorf("%w: CRL issued_at is in the future", ErrCRLInvalid)
	}
	return nil
}

// IsKeyRevoked reports whether keyID appears in the CRL.
func (c SignedRevocationList) IsKeyRevoked(keyID string) bool {
	target := strings.TrimSpace(keyID)
	if target == "" {
		return false
	}
	for _, k := range c.Payload.RevokedKeyIDs {
		if k == target {
			return true
		}
	}
	return false
}

// IsLicenseRevoked reports whether licenseID appears in the CRL.
func (c SignedRevocationList) IsLicenseRevoked(licenseID string) bool {
	target := strings.TrimSpace(licenseID)
	if target == "" {
		return false
	}
	for _, id := range c.Payload.RevokedLicenseIDs {
		if id == target {
			return true
		}
	}
	return false
}
