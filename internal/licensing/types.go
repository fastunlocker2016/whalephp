package licensing

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// License lifecycle statuses matching MySQL licenses.status.
const (
	StatusActive    = "active"
	StatusPastDue   = "past_due"
	StatusSuspended = "suspended"
	StatusRevoked   = "revoked"
	StatusExpired   = "expired"
)

// Device activation statuses matching MySQL activations.status.
const (
	ActivationActive      = "active"
	ActivationDeactivated = "deactivated"
	ActivationRevoked     = "revoked"
)

// Signing key lifecycle statuses matching MySQL signing_keys.status.
const (
	KeyStatusStaged   = "staged"
	KeyStatusActive   = "active"
	KeyStatusRetiring = "retiring"
	KeyStatusRevoked  = "revoked"
)

// DefaultOfflineGraceNote documents the honest cryptographic boundary per AGENTS.md.
const DefaultOfflineGraceNote = "Offline Ed25519 verification permits bounded disconnected use; offline licenses cannot be revoked immediately while disconnected until the next online check-in or expiry."

// DefaultOfflineGraceHours matches MySQL licenses.offline_grace_hours (14 days).
const DefaultOfflineGraceHours = 336

// Sentinel errors for licensing operations.
var (
	ErrInvalidInput                 = errors.New("licensing: invalid input")
	ErrInvalidKey                   = errors.New("licensing: invalid cryptographic key")
	ErrUnknownSigningKey            = errors.New("licensing: unknown signing key id")
	ErrRevokedSigningKey            = errors.New("licensing: signing key has been revoked")
	ErrUntrustedSigningKey          = errors.New("licensing: signing key is not trusted for verification")
	ErrInvalidSignature             = errors.New("licensing: invalid Ed25519 signature")
	ErrLicenseNotFound              = errors.New("licensing: license not found")
	ErrLicenseAlreadyExists         = errors.New("licensing: license already exists")
	ErrLicenseNotActive             = errors.New("licensing: license is not active")
	ErrLicenseSuspended             = errors.New("licensing: license is suspended")
	ErrLicenseRevoked               = errors.New("licensing: license has been revoked")
	ErrLicenseExpired               = errors.New("licensing: license has expired")
	ErrLicenseNotYetValid           = errors.New("licensing: license is not yet valid")
	ErrActivationLimitReached       = errors.New("licensing: maximum device activations reached")
	ErrActivationNotFound           = errors.New("licensing: device activation not found")
	ErrActivationNotActive          = errors.New("licensing: device activation is not active")
	ErrDeviceMismatch               = errors.New("licensing: license is bound to a different workstation device")
	ErrClockRollback                = errors.New("licensing: system clock rollback detected relative to verified watermark")
	ErrOfflineGraceExceeded         = errors.New("licensing: offline verification grace window exceeded; online refresh required")
	ErrFeatureNotEntitled           = errors.New("licensing: active license plan does not entitle this feature")
	ErrLicenseRequiredForProduction = errors.New("licensing: active Pro or Enterprise .walllic license required (running in Limited Evaluation Mode)")
	ErrCRLInvalid                   = errors.New("licensing: invalid or tampered signed revocation list")
	ErrCRLExpired                   = errors.New("licensing: signed revocation list has expired")
)

const entitlementSignatureDomain = "wallphp-entitlement-v1\n"

// Entitlement is the canonical payload signed by the Owner API using Ed25519
// and verified locally by the desktop client using only public keys.
type Entitlement struct {
	LicenseID        string    `json:"license_id"`
	KeyID            string    `json:"key_id"`
	ProductCode      string    `json:"product_code"`
	PlanCode         string    `json:"plan_code"`
	CustomerHash     string    `json:"customer_hash"`
	DeviceIDHash     string    `json:"device_id_hash,omitempty"`
	Skills           []string  `json:"skills"`
	MaxActivations   int       `json:"max_activations"`
	IssuedAt         time.Time `json:"issued_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	Status           string    `json:"status"`
	OfflineGraceNote string    `json:"offline_grace_note"`
}

// SignedEntitlement pairs a canonical Entitlement with its base64 Ed25519 signature.
type SignedEntitlement struct {
	Payload         Entitlement `json:"payload"`
	SignatureBase64 string      `json:"signature_b64"`
}

// Normalize canonicalizes timestamps to UTC microseconds and copies/sorts skills
// so serialization is deterministic across JSON round-trips.
func (e Entitlement) Normalize() Entitlement {
	cp := e
	cp.LicenseID = strings.TrimSpace(e.LicenseID)
	cp.KeyID = strings.TrimSpace(e.KeyID)
	cp.ProductCode = strings.TrimSpace(e.ProductCode)
	cp.PlanCode = strings.TrimSpace(e.PlanCode)
	cp.CustomerHash = strings.TrimSpace(e.CustomerHash)
	cp.DeviceIDHash = strings.TrimSpace(e.DeviceIDHash)
	cp.Status = strings.TrimSpace(e.Status)
	if cp.OfflineGraceNote == "" {
		cp.OfflineGraceNote = DefaultOfflineGraceNote
	}
	if !e.IssuedAt.IsZero() {
		cp.IssuedAt = e.IssuedAt.UTC().Truncate(time.Microsecond)
	}
	if !e.ExpiresAt.IsZero() {
		cp.ExpiresAt = e.ExpiresAt.UTC().Truncate(time.Microsecond)
	}
	if len(e.Skills) == 0 {
		cp.Skills = []string{}
	} else {
		cp.Skills = append([]string(nil), e.Skills...)
		sort.Strings(cp.Skills)
	}
	return cp
}

// CanonicalEntitlementBytes returns the exact domain-separated byte slice signed
// and verified by Ed25519.
func CanonicalEntitlementBytes(e Entitlement) ([]byte, error) {
	norm := e.Normalize()
	if norm.LicenseID == "" || norm.KeyID == "" || norm.ProductCode == "" || norm.PlanCode == "" {
		return nil, fmt.Errorf("%w: license_id, key_id, product_code, and plan_code are required", ErrInvalidInput)
	}
	raw, err := json.Marshal(norm)
	if err != nil {
		return nil, fmt.Errorf("marshal canonical entitlement: %w", err)
	}
	out := make([]byte, 0, len(entitlementSignatureDomain)+len(raw))
	out = append(out, entitlementSignatureDomain...)
	out = append(out, raw...)
	return out, nil
}

// License is the server-side authoritative license record.
// Security invariant: plaintext license keys are NEVER stored here — only
// LicenseKeyHash (SHA-256 hex) and a non-sensitive KeyPrefix.
type License struct {
	ID                string     `json:"id"`
	ExternalRefs      []string   `json:"external_refs,omitempty"`
	ProductCode       string     `json:"product_code"`
	PlanCode          string     `json:"plan_code"`
	CustomerHash      string     `json:"customer_hash"`
	LicenseKeyHash    string     `json:"license_key_hash"`
	KeyPrefix         string     `json:"key_prefix"`
	Status            string     `json:"status"`
	Skills            []string   `json:"skills"`
	MaxActivations    int        `json:"max_activations"`
	IssuedAt          time.Time  `json:"issued_at"`
	ExpiresAt         time.Time  `json:"expires_at"`
	OfflineGraceHours int        `json:"offline_grace_hours"`
	SigningKeyID      string     `json:"signing_key_id"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	RevocationReason  string     `json:"revocation_reason,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
}

// Activation records a privacy-preserving salted device hash bound to a License.
type Activation struct {
	ID            string     `json:"id"`
	LicenseID     string     `json:"license_id"`
	DeviceIDHash  string     `json:"device_id_hash"`
	DeviceLabel   string     `json:"device_label"`
	OSFamily      string     `json:"os_family"`
	AppVersion    string     `json:"app_version"`
	Status        string     `json:"status"`
	ActivatedAt   time.Time  `json:"activated_at"`
	LastSeenAt    time.Time  `json:"last_seen_at"`
	DeactivatedAt *time.Time `json:"deactivated_at,omitempty"`
}

// AuditEntry is an append-only audit trail item for licensing mutations.
type AuditEntry struct {
	ID         int64             `json:"id"`
	ActorType  string            `json:"actor_type"`
	ActorID    string            `json:"actor_id,omitempty"`
	Action     string            `json:"action"`
	TargetType string            `json:"target_type"`
	TargetID   string            `json:"target_id"`
	Metadata   map[string]string `json:"metadata,omitempty"`
	CreatedAt  time.Time         `json:"created_at"`
}
