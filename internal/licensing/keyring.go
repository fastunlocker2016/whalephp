package licensing

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// PublicKeyRecord holds ONLY public verification metadata safe for distribution
// to desktop clients and storage in MySQL signing_keys.
type PublicKeyRecord struct {
	KeyID           string            `json:"key_id"`
	Algorithm       string            `json:"algorithm"`
	Purpose         string            `json:"purpose"`
	PublicKey       ed25519.PublicKey `json:"-"`
	PublicKeyBase64 string            `json:"public_key_base64"`
	PublicKeySHA256 string            `json:"public_key_sha256"`
	Status          string            `json:"status"`
	CreatedAt       time.Time         `json:"created_at"`
	RetiredAt       *time.Time        `json:"retired_at,omitempty"`
	RevokedAt       *time.Time        `json:"revoked_at,omitempty"`
}

// KeyRing stores ONLY Ed25519 public keys indexed by KeyID, supporting key
// rotation overlap (active + retiring) and immediate key revocation.
type KeyRing struct {
	mu   sync.RWMutex
	keys map[string]PublicKeyRecord
}

// NewKeyRing creates an empty desktop-safe public key ring.
func NewKeyRing() *KeyRing {
	return &KeyRing{
		keys: make(map[string]PublicKeyRecord),
	}
}

// AddKey registers a public key record into the ring.
func (r *KeyRing) AddKey(rec PublicKeyRecord) error {
	keyID := strings.TrimSpace(rec.KeyID)
	if keyID == "" {
		return fmt.Errorf("%w: key_id is required", ErrInvalidKey)
	}
	if len(rec.PublicKey) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: Ed25519 public key must be %d bytes", ErrInvalidKey, ed25519.PublicKeySize)
	}
	status := strings.TrimSpace(rec.Status)
	if status == "" {
		status = KeyStatusActive
	}
	switch status {
	case KeyStatusStaged, KeyStatusActive, KeyStatusRetiring, KeyStatusRevoked:
	default:
		return fmt.Errorf("%w: unsupported key status %q", ErrInvalidKey, status)
	}

	pubCopy := append(ed25519.PublicKey(nil), rec.PublicKey...)
	sum := sha256.Sum256(pubCopy)
	if rec.Algorithm == "" {
		rec.Algorithm = "Ed25519"
	}
	if rec.Purpose == "" {
		rec.Purpose = "license"
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	} else {
		rec.CreatedAt = rec.CreatedAt.UTC()
	}
	rec.KeyID = keyID
	rec.Status = status
	rec.PublicKey = pubCopy
	rec.PublicKeyBase64 = base64.StdEncoding.EncodeToString(pubCopy)
	rec.PublicKeySHA256 = hex.EncodeToString(sum[:])

	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys[keyID] = rec
	return nil
}

// AddPublicKey is a convenience helper to add a raw Ed25519 public key.
func (r *KeyRing) AddPublicKey(keyID string, pub ed25519.PublicKey, status string) error {
	return r.AddKey(PublicKeyRecord{
		KeyID:     keyID,
		PublicKey: pub,
		Status:    status,
	})
}

// RetireKey marks a key as retiring so existing signatures continue to verify
// during the rotation overlap window.
func (r *KeyRing) RetireKey(keyID string, retiredAt time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.keys[strings.TrimSpace(keyID)]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownSigningKey, keyID)
	}
	if rec.Status == KeyStatusRevoked {
		return fmt.Errorf("%w: cannot retire revoked key %q", ErrRevokedSigningKey, keyID)
	}
	ts := retiredAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	rec.Status = KeyStatusRetiring
	rec.RetiredAt = &ts
	r.keys[rec.KeyID] = rec
	return nil
}

// RevokeKey marks a key as revoked so all signatures produced by it are rejected.
func (r *KeyRing) RevokeKey(keyID string, revokedAt time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.keys[strings.TrimSpace(keyID)]
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownSigningKey, keyID)
	}
	ts := revokedAt.UTC()
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	rec.Status = KeyStatusRevoked
	rec.RevokedAt = &ts
	r.keys[rec.KeyID] = rec
	return nil
}

// Lookup returns a deep copy of the PublicKeyRecord for keyID.
func (r *KeyRing) Lookup(keyID string) (PublicKeyRecord, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.keys[strings.TrimSpace(keyID)]
	if !ok {
		return PublicKeyRecord{}, false
	}
	return clonePublicKeyRecord(rec), true
}

// PublicKeys returns all public key metadata sorted by KeyID.
// NEVER contains private key material.
func (r *KeyRing) PublicKeys() []PublicKeyRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]PublicKeyRecord, 0, len(r.keys))
	for _, rec := range r.keys {
		out = append(out, clonePublicKeyRecord(rec))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].KeyID < out[j].KeyID
	})
	return out
}

func clonePublicKeyRecord(rec PublicKeyRecord) PublicKeyRecord {
	cp := rec
	cp.PublicKey = append(ed25519.PublicKey(nil), rec.PublicKey...)
	if rec.RetiredAt != nil {
		t := *rec.RetiredAt
		cp.RetiredAt = &t
	}
	if rec.RevokedAt != nil {
		t := *rec.RevokedAt
		cp.RevokedAt = &t
	}
	return cp
}

// Signer signs canonical WALLPHP entitlements server-side using Ed25519.
// Private key material must remain server-side or offline — never bundled in desktop builds.
type Signer struct {
	keyID      string
	privateKey ed25519.PrivateKey
}

// NewSigner validates and constructs a server-side Ed25519 Signer.
func NewSigner(keyID string, privateKey ed25519.PrivateKey) (*Signer, error) {
	keyID = strings.TrimSpace(keyID)
	if keyID == "" {
		return nil, fmt.Errorf("%w: key_id is required", ErrInvalidKey)
	}
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: Ed25519 private key must be %d bytes", ErrInvalidKey, ed25519.PrivateKeySize)
	}
	privCopy := append(ed25519.PrivateKey(nil), privateKey...)
	return &Signer{
		keyID:      keyID,
		privateKey: privCopy,
	}, nil
}

// ParsePrivateKeyBase64 decodes either a 64-byte Ed25519 private key or a 32-byte
// Ed25519 seed from base64.
func ParsePrivateKeyBase64(b64 string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(b64))
	}
	if err != nil {
		return nil, fmt.Errorf("%w: invalid base64 private key", ErrInvalidKey)
	}
	switch len(raw) {
	case ed25519.PrivateKeySize:
		return ed25519.PrivateKey(raw), nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(raw), nil
	default:
		return nil, fmt.Errorf("%w: expected %d-byte private key or %d-byte seed, got %d bytes", ErrInvalidKey, ed25519.PrivateKeySize, ed25519.SeedSize, len(raw))
	}
}

// GenerateEphemeralSigner creates a fresh in-memory Ed25519 key pair strictly for
// unit tests or explicitly opted-in ephemeral local development.
func GenerateEphemeralSigner(keyID string) (*Signer, ed25519.PublicKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate Ed25519 key pair: %w", err)
	}
	signer, err := NewSigner(keyID, priv)
	if err != nil {
		return nil, nil, err
	}
	return signer, pub, nil
}

// KeyID returns the signing key identifier embedded into signed entitlements.
func (s *Signer) KeyID() string {
	return s.keyID
}

// PublicKey returns a copy of the public verification key paired with this Signer.
func (s *Signer) PublicKey() ed25519.PublicKey {
	pub := s.privateKey.Public().(ed25519.PublicKey)
	return append(ed25519.PublicKey(nil), pub...)
}

// Sign canonicalizes and signs ent with Ed25519, attaching s.keyID.
func (s *Signer) Sign(ent Entitlement) (SignedEntitlement, error) {
	if s == nil || len(s.privateKey) != ed25519.PrivateKeySize {
		return SignedEntitlement{}, fmt.Errorf("%w: signer not initialized", ErrInvalidKey)
	}
	ent.KeyID = s.keyID
	norm := ent.Normalize()
	msg, err := CanonicalEntitlementBytes(norm)
	if err != nil {
		return SignedEntitlement{}, err
	}
	sig := ed25519.Sign(s.privateKey, msg)
	return SignedEntitlement{
		Payload:         norm,
		SignatureBase64: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// Verifier performs desktop-safe fail-closed Ed25519 verification using ONLY
// public keys from a KeyRing.
type Verifier struct {
	ring           *KeyRing
	clockSkewGrace time.Duration
}

// NewVerifier creates a fail-closed desktop-safe Verifier backed by ring.
func NewVerifier(ring *KeyRing) (*Verifier, error) {
	if ring == nil {
		return nil, fmt.Errorf("%w: public key ring is required", ErrInvalidKey)
	}
	return &Verifier{
		ring:           ring,
		clockSkewGrace: 5 * time.Minute,
	}, nil
}

// Verify checks key trust, Ed25519 cryptographic signature, license status, and
// time validity bounds fail-closed.
func (v *Verifier) Verify(signed SignedEntitlement, now time.Time) error {
	if v == nil || v.ring == nil {
		return fmt.Errorf("%w: verifier not initialized", ErrInvalidKey)
	}
	if strings.TrimSpace(signed.Payload.KeyID) == "" {
		return fmt.Errorf("%w: missing key_id", ErrUnknownSigningKey)
	}
	if strings.TrimSpace(signed.SignatureBase64) == "" {
		return fmt.Errorf("%w: missing signature", ErrInvalidSignature)
	}

	keyRec, ok := v.ring.Lookup(signed.Payload.KeyID)
	if !ok {
		return fmt.Errorf("%w: %q", ErrUnknownSigningKey, signed.Payload.KeyID)
	}
	switch keyRec.Status {
	case KeyStatusRevoked:
		return fmt.Errorf("%w: %q", ErrRevokedSigningKey, keyRec.KeyID)
	case KeyStatusActive, KeyStatusRetiring:
		// Trusted for verification (active or within key rotation overlap).
	default:
		return fmt.Errorf("%w: %q has status %q", ErrUntrustedSigningKey, keyRec.KeyID, keyRec.Status)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signed.SignatureBase64))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed Ed25519 signature encoding", ErrInvalidSignature)
	}

	msg, err := CanonicalEntitlementBytes(signed.Payload)
	if err != nil {
		return err
	}
	if !ed25519.Verify(keyRec.PublicKey, msg, sigBytes) {
		return fmt.Errorf("%w: Ed25519 verification failed", ErrInvalidSignature)
	}

	switch signed.Payload.Status {
	case StatusActive:
	case StatusRevoked:
		return ErrLicenseRevoked
	case StatusSuspended:
		return ErrLicenseSuspended
	case StatusExpired:
		return ErrLicenseExpired
	default:
		return fmt.Errorf("%w: status %q", ErrLicenseNotActive, signed.Payload.Status)
	}

	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if !signed.Payload.IssuedAt.IsZero() && now.Add(v.clockSkewGrace).Before(signed.Payload.IssuedAt.UTC()) {
		return ErrLicenseNotYetValid
	}
	if !signed.Payload.ExpiresAt.IsZero() && now.After(signed.Payload.ExpiresAt.UTC()) {
		return ErrLicenseExpired
	}
	return nil
}

// HashLicenseKey computes a privacy-preserving, domain-separated SHA-256 hex digest
// of a raw license key with a server-side pepper. Plaintext license keys are never stored.
func HashLicenseKey(rawKey, pepper string) string {
	h := sha256.New()
	h.Write([]byte("wallphp:license-key:v1:"))
	h.Write([]byte(pepper))
	h.Write([]byte(":"))
	h.Write([]byte(strings.TrimSpace(rawKey)))
	return hex.EncodeToString(h.Sum(nil))
}

// HashDeviceID computes a privacy-preserving salted SHA-256 hex digest of a
// machine identifier so raw hardware serials/hostnames are never persisted.
func HashDeviceID(rawDeviceID, salt string) string {
	h := sha256.New()
	h.Write([]byte("wallphp:device-id:v1:"))
	h.Write([]byte(salt))
	h.Write([]byte(":"))
	h.Write([]byte(strings.TrimSpace(rawDeviceID)))
	return hex.EncodeToString(h.Sum(nil))
}

// HashCustomer computes a privacy-preserving salted SHA-256 hex digest for
// embedding customer identity inside signed entitlements without exposing raw email.
func HashCustomer(customerIdentifier, salt string) string {
	h := sha256.New()
	h.Write([]byte("wallphp:customer:v1:"))
	h.Write([]byte(salt))
	h.Write([]byte(":"))
	h.Write([]byte(strings.ToLower(strings.TrimSpace(customerIdentifier))))
	return hex.EncodeToString(h.Sum(nil))
}
