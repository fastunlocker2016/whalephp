package licensing

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/google/uuid"
)

// ServiceConfig configures the licensing authority Service.
type ServiceConfig struct {
	Store      Store
	Signer     *Signer
	KeyRing    *KeyRing
	Clock      clock.Clock
	KeyPepper  string
	DeviceSalt string
}

// Service implements owner-controlled license issuance, activation quota
// enforcement, suspension, revocation, verification, and audit logging.
type Service struct {
	store      Store
	signerMu   sync.RWMutex
	signer     *Signer
	keyRing    *KeyRing
	clk        clock.Clock
	keyPepper  string
	deviceSalt string
}

// NewService constructs a validated licensing Service.
func NewService(cfg ServiceConfig) (*Service, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: store is required", ErrInvalidInput)
	}
	if cfg.Signer == nil {
		return nil, fmt.Errorf("%w: signer is required", ErrInvalidInput)
	}
	ring := cfg.KeyRing
	if ring == nil {
		ring = NewKeyRing()
	}
	// Ensure the active signer's public key is registered on the KeyRing.
	if _, ok := ring.Lookup(cfg.Signer.KeyID()); !ok {
		if err := ring.AddPublicKey(cfg.Signer.KeyID(), cfg.Signer.PublicKey(), KeyStatusActive); err != nil {
			return nil, err
		}
	}
	clk := cfg.Clock
	if clk == nil {
		clk = clock.SystemClock{}
	}
	return &Service{
		store:      cfg.Store,
		signer:     cfg.Signer,
		keyRing:    ring,
		clk:        clk,
		keyPepper:  cfg.KeyPepper,
		deviceSalt: cfg.DeviceSalt,
	}, nil
}

// IssueLicenseRequest describes a new license to issue.
type IssueLicenseRequest struct {
	ProductCode        string
	PlanCode           string
	CustomerIdentifier string // email or user ID; stored only as salted CustomerHash
	ExternalRefs       []string
	Skills             []string
	MaxActivations     int
	ValidFor           time.Duration
	ExpiresAt          time.Time
	OfflineGraceHours  int
	ActorType          string
	ActorID            string
}

// IssuedLicense returns the persisted License metadata, the one-time plaintext
// claim key (never stored in plaintext), and the Ed25519 SignedEntitlement.
type IssuedLicense struct {
	License           License           `json:"license"`
	RawLicenseKey     string            `json:"license_key"`
	SignedEntitlement SignedEntitlement `json:"signed_entitlement"`
}

// IssueLicense creates a new authoritative license, hashes the generated key,
// signs the initial entitlement, and appends an audit log entry.
func (s *Service) IssueLicense(ctx context.Context, req IssueLicenseRequest) (IssuedLicense, error) {
	productCode := strings.TrimSpace(req.ProductCode)
	planCode := strings.TrimSpace(req.PlanCode)
	if productCode == "" || planCode == "" {
		return IssuedLicense{}, fmt.Errorf("%w: product_code and plan_code are required", ErrInvalidInput)
	}

	now := s.clk.Now().UTC().Truncate(time.Microsecond)
	maxAct := req.MaxActivations
	if maxAct <= 0 {
		maxAct = 2
	}
	graceHours := req.OfflineGraceHours
	if graceHours <= 0 {
		graceHours = DefaultOfflineGraceHours
	}

	expiresAt := req.ExpiresAt.UTC().Truncate(time.Microsecond)
	if expiresAt.IsZero() {
		validFor := req.ValidFor
		if validFor <= 0 {
			validFor = 365 * 24 * time.Hour
		}
		expiresAt = now.Add(validFor)
	}

	rawKey, err := generateLicenseKey()
	if err != nil {
		return IssuedLicense{}, err
	}
	keyHash := HashLicenseKey(rawKey, s.keyPepper)
	keyPrefix := rawKey
	if len(keyPrefix) > 9 {
		keyPrefix = keyPrefix[:9]
	}

	customerHash := HashCustomer(req.CustomerIdentifier, s.deviceSalt)
	licID := uuid.NewString()

	skills := append([]string(nil), req.Skills...)
	if skills == nil {
		skills = []string{}
	}

	signer := s.currentSigner()
	lic := License{
		ID:                licID,
		ExternalRefs:      append([]string(nil), req.ExternalRefs...),
		ProductCode:       productCode,
		PlanCode:          planCode,
		CustomerHash:      customerHash,
		LicenseKeyHash:    keyHash,
		KeyPrefix:         keyPrefix,
		Status:            StatusActive,
		Skills:            skills,
		MaxActivations:    maxAct,
		IssuedAt:          now,
		ExpiresAt:         expiresAt,
		OfflineGraceHours: graceHours,
		SigningKeyID:      signer.KeyID(),
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	if err := s.store.CreateLicense(ctx, lic); err != nil {
		return IssuedLicense{}, err
	}

	signed, err := signLicenseWith(signer, lic, "")
	if err != nil {
		return IssuedLicense{}, err
	}

	actorType := req.ActorType
	if actorType == "" {
		actorType = "system"
	}
	_ = s.store.AppendAuditLog(ctx, AuditEntry{
		ActorType:  actorType,
		ActorID:    req.ActorID,
		Action:     "license.issued",
		TargetType: "license",
		TargetID:   lic.ID,
		Metadata: map[string]string{
			"product_code": productCode,
			"plan_code":    planCode,
			"key_prefix":   keyPrefix,
		},
		CreatedAt: now,
	})

	return IssuedLicense{
		License:           lic,
		RawLicenseKey:     rawKey,
		SignedEntitlement: signed,
	}, nil
}

// ActivateDeviceRequest identifies a license and machine to activate.
type ActivateDeviceRequest struct {
	RawLicenseKey string
	LicenseID     string
	RawDeviceID   string
	DeviceIDHash  string
	DeviceLabel   string
	OSFamily      string
	AppVersion    string
}

// ActivationResult contains the persisted Activation and device-bound SignedEntitlement.
type ActivationResult struct {
	Activation        Activation        `json:"activation"`
	SignedEntitlement SignedEntitlement `json:"signed_entitlement"`
}

// ActivateDevice enforces license active state, expiry, and MaxActivations quota
// atomically, returning a freshly Ed25519-signed device-bound entitlement.
func (s *Service) ActivateDevice(ctx context.Context, req ActivateDeviceRequest) (ActivationResult, error) {
	lic, err := s.resolveLicense(ctx, req.RawLicenseKey, req.LicenseID)
	if err != nil {
		return ActivationResult{}, err
	}

	deviceHash, err := s.resolveDeviceHash(req.RawDeviceID, req.DeviceIDHash)
	if err != nil {
		return ActivationResult{}, err
	}

	osFamily := normalizeOSFamily(req.OSFamily)
	label := strings.TrimSpace(req.DeviceLabel)
	if label == "" {
		label = "workstation"
	}
	if len(label) > 128 {
		label = label[:128]
	}
	appVersion := strings.TrimSpace(req.AppVersion)
	if appVersion == "" {
		appVersion = "0.1.0"
	}

	now := s.clk.Now().UTC().Truncate(time.Microsecond)
	act := Activation{
		ID:           uuid.NewString(),
		LicenseID:    lic.ID,
		DeviceIDHash: deviceHash,
		DeviceLabel:  label,
		OSFamily:     osFamily,
		AppVersion:   appVersion,
	}

	updatedLic, storedAct, err := s.store.ActivateDeviceAtomic(ctx, lic.ID, act, now)
	if err != nil {
		return ActivationResult{}, err
	}

	signed, err := s.signLicense(updatedLic, deviceHash)
	if err != nil {
		return ActivationResult{}, err
	}

	_ = s.store.AppendAuditLog(ctx, AuditEntry{
		ActorType:  "user",
		Action:     "license.device_activated",
		TargetType: "license",
		TargetID:   updatedLic.ID,
		Metadata: map[string]string{
			"activation_id": storedAct.ID,
			"os_family":     storedAct.OSFamily,
		},
		CreatedAt: now,
	})

	return ActivationResult{
		Activation:        storedAct,
		SignedEntitlement: signed,
	}, nil
}

// DeactivateDeviceRequest identifies a device activation to deactivate.
type DeactivateDeviceRequest struct {
	RawLicenseKey string
	LicenseID     string
	RawDeviceID   string
	DeviceIDHash  string
	ActorType     string
	ActorID       string
}

// DeactivateDevice frees an activation slot on a license.
func (s *Service) DeactivateDevice(ctx context.Context, req DeactivateDeviceRequest) error {
	lic, err := s.resolveLicense(ctx, req.RawLicenseKey, req.LicenseID)
	if err != nil {
		return err
	}
	deviceHash, err := s.resolveDeviceHash(req.RawDeviceID, req.DeviceIDHash)
	if err != nil {
		return err
	}
	now := s.clk.Now().UTC().Truncate(time.Microsecond)
	if err := s.store.DeactivateDevice(ctx, lic.ID, deviceHash, now); err != nil {
		return err
	}
	actorType := req.ActorType
	if actorType == "" {
		actorType = "user"
	}
	_ = s.store.AppendAuditLog(ctx, AuditEntry{
		ActorType:  actorType,
		ActorID:    req.ActorID,
		Action:     "license.device_deactivated",
		TargetType: "license",
		TargetID:   lic.ID,
		CreatedAt:  now,
	})
	return nil
}

// SuspendLicense suspends a license (e.g. past_due or paused subscription).
func (s *Service) SuspendLicense(ctx context.Context, licenseID, actorType, actorID, reason string) error {
	lic, err := s.store.GetLicenseByID(ctx, strings.TrimSpace(licenseID))
	if err != nil {
		return err
	}
	if lic.Status == StatusRevoked {
		// Never downgrade a revoked license back to suspended.
		return nil
	}
	now := s.clk.Now().UTC().Truncate(time.Microsecond)
	lic.Status = StatusSuspended
	lic.UpdatedAt = now
	if err := s.store.UpdateLicense(ctx, lic); err != nil {
		return err
	}
	if actorType == "" {
		actorType = "system"
	}
	_ = s.store.AppendAuditLog(ctx, AuditEntry{
		ActorType:  actorType,
		ActorID:    actorID,
		Action:     "license.suspended",
		TargetType: "license",
		TargetID:   lic.ID,
		Metadata:   map[string]string{"reason": strings.TrimSpace(reason)},
		CreatedAt:  now,
	})
	return nil
}

// RevokeLicense permanently revokes a license and all of its active device activations.
func (s *Service) RevokeLicense(ctx context.Context, licenseID, actorType, actorID, reason string) error {
	lic, err := s.store.GetLicenseByID(ctx, strings.TrimSpace(licenseID))
	if err != nil {
		return err
	}
	now := s.clk.Now().UTC().Truncate(time.Microsecond)
	lic.Status = StatusRevoked
	lic.RevokedAt = &now
	lic.RevocationReason = strings.TrimSpace(reason)
	lic.UpdatedAt = now
	if err := s.store.UpdateLicense(ctx, lic); err != nil {
		return err
	}
	if err := s.store.RevokeAllActivations(ctx, lic.ID, now); err != nil {
		return err
	}
	_ = s.store.RecordRevocation(ctx, RevocationRecord{
		TargetType: "license",
		TargetID:   lic.ID,
		Reason:     lic.RevocationReason,
		RevokedAt:  now,
	})
	if actorType == "" {
		actorType = "system"
	}
	_ = s.store.AppendAuditLog(ctx, AuditEntry{
		ActorType:  actorType,
		ActorID:    actorID,
		Action:     "license.revoked",
		TargetType: "license",
		TargetID:   lic.ID,
		Metadata:   map[string]string{"reason": lic.RevocationReason},
		CreatedAt:  now,
	})
	return nil
}

// RevokeSigningKey permanently revokes a signing key on the KeyRing and records it for CRL distribution.
func (s *Service) RevokeSigningKey(ctx context.Context, keyID, actorType, actorID, reason string) error {
	now := s.clk.Now().UTC().Truncate(time.Microsecond)
	if err := s.keyRing.RevokeKey(keyID, now); err != nil {
		return err
	}
	_ = s.store.RecordRevocation(ctx, RevocationRecord{
		TargetType: "key",
		TargetID:   strings.TrimSpace(keyID),
		Reason:     strings.TrimSpace(reason),
		RevokedAt:  now,
	})
	if actorType == "" {
		actorType = "admin"
	}
	_ = s.store.AppendAuditLog(ctx, AuditEntry{
		ActorType:  actorType,
		ActorID:    actorID,
		Action:     "signing_key.revoked",
		TargetType: "signing_key",
		TargetID:   strings.TrimSpace(keyID),
		Metadata:   map[string]string{"reason": strings.TrimSpace(reason)},
		CreatedAt:  now,
	})
	return nil
}

// BuildSignedCRL gathers all revoked signing keys and license IDs from both KeyRing and Store
// and signs a canonical Ed25519 SignedRevocationList compatible with Go Desktop/CLI and C/Rust whalephp.so.
func (s *Service) BuildSignedCRL(ctx context.Context, validFor time.Duration) (SignedRevocationList, error) {
	now := s.clk.Now().UTC()
	if validFor <= 0 {
		validFor = 7 * 24 * time.Hour
	}
	var revokedKeys []string
	var revokedLicenses []string
	for _, k := range s.keyRing.PublicKeys() {
		if k.Status == KeyStatusRevoked {
			revokedKeys = append(revokedKeys, k.KeyID)
		}
	}
	recs, err := s.store.ListRevocations(ctx)
	if err != nil {
		return SignedRevocationList{}, err
	}
	for _, r := range recs {
		switch r.TargetType {
		case "key":
			revokedKeys = append(revokedKeys, r.TargetID)
		case "license":
			revokedLicenses = append(revokedLicenses, r.TargetID)
		}
	}
	payload := RevocationListPayload{
		CRLVersion:        1,
		IssuedAtUnix:      now.Unix(),
		RevokedKeyIDs:     revokedKeys,
		RevokedLicenseIDs: revokedLicenses,
		ValidUntilUnix:    now.Add(validFor).Unix(),
	}
	return SignCRL(ctx, s.currentSigner(), payload)
}

// IssueRuntimeAppLicenseRequest describes a customer PHP server `.whalelic` to mint.
type IssueRuntimeAppLicenseRequest struct {
	LicenseID                string
	ProductID                string
	PlanCode                 string
	CustomerIdentifier       string
	AllowedDomains           []string
	AllowedServerIPs         []string
	Features                 []string
	MachineFingerprintSHA256 string
	MinPHPID                 uint32
	MaxPHPID                 uint32
	ValidFor                 time.Duration
	ExpiresAt                time.Time
	LeaseRefreshHours        int
	ActorType                string
	ActorID                  string
}

// IssueRuntimeAppLicense signs a customer PHP runtime `.whalelic` license, stores metadata, and logs an audit entry.
func (s *Service) IssueRuntimeAppLicense(ctx context.Context, req IssueRuntimeAppLicenseRequest) (SignedRuntimeLicense, error) {
	productID := strings.TrimSpace(req.ProductID)
	planCode := strings.TrimSpace(req.PlanCode)
	if productID == "" || planCode == "" {
		return SignedRuntimeLicense{}, fmt.Errorf("%w: product_id and plan_code are required", ErrInvalidInput)
	}
	now := s.clk.Now().UTC()
	licID := strings.TrimSpace(req.LicenseID)
	if licID == "" {
		licID = "WLIC-" + strings.ToUpper(strings.ReplaceAll(uuid.NewString()[:13], "-", ""))
	}
	expiresAt := req.ExpiresAt.UTC()
	if expiresAt.IsZero() {
		validFor := req.ValidFor
		if validFor <= 0 {
			validFor = 365 * 24 * time.Hour
		}
		expiresAt = now.Add(validFor)
	}
	var leaseRefresh int64
	if req.LeaseRefreshHours > 0 {
		leaseRefresh = now.Add(time.Duration(req.LeaseRefreshHours) * time.Hour).Unix()
	}
	signer := s.currentSigner()
	payload := RuntimeLicensePayload{
		AllowedDomains:           req.AllowedDomains,
		AllowedServerIPs:         req.AllowedServerIPs,
		CustomerHash:             HashCustomer(req.CustomerIdentifier, s.deviceSalt),
		ExpiresAtUnix:            expiresAt.Unix(),
		Features:                 req.Features,
		IssuedAtUnix:             now.Unix(),
		KeyID:                    signer.KeyID(),
		LeaseRefreshAfterUnix:    leaseRefresh,
		LicenseID:                licID,
		MachineFingerprintSHA256: req.MachineFingerprintSHA256,
		MaxPHPID:                 req.MaxPHPID,
		MinPHPID:                 req.MinPHPID,
		NotBeforeUnix:            now.Unix(),
		PlanCode:                 planCode,
		ProductID:                productID,
	}
	signed, err := SignRuntimeLicense(ctx, signer, payload)
	if err != nil {
		return SignedRuntimeLicense{}, err
	}
	rawJSON, _ := marshalCompactNoHTML(signed)
	_ = s.store.SaveAppLicense(ctx, AppLicenseRecord{
		LicenseID:      signed.Payload.LicenseID,
		ProductID:      signed.Payload.ProductID,
		PlanCode:       signed.Payload.PlanCode,
		CustomerHash:   signed.Payload.CustomerHash,
		KeyID:          signed.Payload.KeyID,
		AllowedDomains: signed.Payload.AllowedDomains,
		Features:       signed.Payload.Features,
		ExpiresAt:      expiresAt,
		Status:         StatusActive,
		SignedJSON:     string(rawJSON),
		CreatedAt:      now,
	})
	actorType := req.ActorType
	if actorType == "" {
		actorType = "admin"
	}
	_ = s.store.AppendAuditLog(ctx, AuditEntry{
		ActorType:  actorType,
		ActorID:    req.ActorID,
		Action:     "app_license.issued",
		TargetType: "app_license",
		TargetID:   signed.Payload.LicenseID,
		Metadata: map[string]string{
			"product_id": signed.Payload.ProductID,
			"plan_code":  signed.Payload.PlanCode,
		},
		CreatedAt: now,
	})
	return signed, nil
}

// ListAppLicenses returns issued customer PHP runtime `.whalelic` records.
func (s *Service) ListAppLicenses(ctx context.Context, productID string) ([]AppLicenseRecord, error) {
	return s.store.ListAppLicenses(ctx, strings.TrimSpace(productID))
}

// VerifyActivationRequest verifies an online device activation status.
type VerifyActivationRequest struct {
	RawLicenseKey string
	LicenseID     string
	RawDeviceID   string
	DeviceIDHash  string
}

// VerifyActivationResult returns verification status, a freshly signed entitlement, and optional signed CRL.
type VerifyActivationResult struct {
	Valid             bool                  `json:"valid"`
	LicenseStatus     string                `json:"license_status"`
	SignedEntitlement SignedEntitlement     `json:"signed_entitlement"`
	SignedCRL         *SignedRevocationList `json:"signed_crl,omitempty"`
}

// VerifyActivation confirms that a license is active/unexpired and the requesting
// device holds an active activation, returning a refreshed Ed25519 entitlement.
func (s *Service) VerifyActivation(ctx context.Context, req VerifyActivationRequest) (VerifyActivationResult, error) {
	lic, err := s.resolveLicense(ctx, req.RawLicenseKey, req.LicenseID)
	if err != nil {
		return VerifyActivationResult{}, err
	}
	deviceHash, err := s.resolveDeviceHash(req.RawDeviceID, req.DeviceIDHash)
	if err != nil {
		return VerifyActivationResult{}, err
	}
	now := s.clk.Now().UTC().Truncate(time.Microsecond)

	switch lic.Status {
	case StatusActive:
	case StatusRevoked:
		return VerifyActivationResult{}, ErrLicenseRevoked
	case StatusSuspended:
		return VerifyActivationResult{}, ErrLicenseSuspended
	case StatusExpired:
		return VerifyActivationResult{}, ErrLicenseExpired
	default:
		return VerifyActivationResult{}, fmt.Errorf("%w: %s", ErrLicenseNotActive, lic.Status)
	}
	if !lic.ExpiresAt.IsZero() && now.After(lic.ExpiresAt.UTC()) {
		return VerifyActivationResult{}, ErrLicenseExpired
	}

	act, err := s.store.GetActivation(ctx, lic.ID, deviceHash)
	if err != nil {
		return VerifyActivationResult{}, err
	}
	if act.Status != ActivationActive {
		return VerifyActivationResult{}, ErrActivationNotActive
	}

	signed, err := s.signLicense(lic, deviceHash)
	if err != nil {
		return VerifyActivationResult{}, err
	}
	var crlPtr *SignedRevocationList
	if crl, crlErr := s.BuildSignedCRL(ctx, 7*24*time.Hour); crlErr == nil {
		crlPtr = &crl
	}
	return VerifyActivationResult{
		Valid:             true,
		LicenseStatus:     lic.Status,
		SignedEntitlement: signed,
		SignedCRL:         crlPtr,
	}, nil
}

// GetLicense fetches a license record by ID.
func (s *Service) GetLicense(ctx context.Context, licenseID string) (License, error) {
	return s.store.GetLicenseByID(ctx, strings.TrimSpace(licenseID))
}

// FindByExternalRefs locates a license linked to any provider order/subscription reference.
func (s *Service) FindByExternalRefs(ctx context.Context, refs []string) (License, error) {
	return s.store.FindLicenseByExternalRefs(ctx, refs)
}

// AuditLogs returns audit trail entries for a target license (or all entries if empty).
func (s *Service) AuditLogs(ctx context.Context, targetID string) ([]AuditEntry, error) {
	return s.store.ListAuditLogs(ctx, targetID)
}

// PublicKeys exposes ONLY public Ed25519 keys from the service's KeyRing.
func (s *Service) PublicKeys() []PublicKeyRecord {
	return s.keyRing.PublicKeys()
}

// RotateSigner installs a new active Ed25519 Signer while retiring the previous key
// on the KeyRing so previously issued tokens remain verifiable during overlap.
func (s *Service) RotateSigner(newSigner *Signer) error {
	if newSigner == nil {
		return fmt.Errorf("%w: new signer is required", ErrInvalidKey)
	}
	now := s.clk.Now().UTC()
	s.signerMu.Lock()
	defer s.signerMu.Unlock()
	oldKeyID := s.signer.KeyID()
	if err := s.keyRing.AddPublicKey(newSigner.KeyID(), newSigner.PublicKey(), KeyStatusActive); err != nil {
		return err
	}
	if oldKeyID != "" && oldKeyID != newSigner.KeyID() {
		_ = s.keyRing.RetireKey(oldKeyID, now)
	}
	s.signer = newSigner
	return nil
}

func (s *Service) currentSigner() *Signer {
	s.signerMu.RLock()
	defer s.signerMu.RUnlock()
	return s.signer
}

func (s *Service) resolveLicense(ctx context.Context, rawKey, licenseID string) (License, error) {
	if strings.TrimSpace(rawKey) != "" {
		keyHash := HashLicenseKey(rawKey, s.keyPepper)
		return s.store.GetLicenseByKeyHash(ctx, keyHash)
	}
	if strings.TrimSpace(licenseID) != "" {
		return s.store.GetLicenseByID(ctx, strings.TrimSpace(licenseID))
	}
	return License{}, fmt.Errorf("%w: license_key or license_id is required", ErrInvalidInput)
}

func (s *Service) resolveDeviceHash(rawDeviceID, deviceIDHash string) (string, error) {
	if strings.TrimSpace(deviceIDHash) != "" {
		return strings.TrimSpace(deviceIDHash), nil
	}
	if strings.TrimSpace(rawDeviceID) != "" {
		return HashDeviceID(rawDeviceID, s.deviceSalt), nil
	}
	return "", fmt.Errorf("%w: device_id or device_id_hash is required", ErrInvalidInput)
}

func (s *Service) signLicense(lic License, deviceIDHash string) (SignedEntitlement, error) {
	return signLicenseWith(s.currentSigner(), lic, deviceIDHash)
}

func signLicenseWith(signer *Signer, lic License, deviceIDHash string) (SignedEntitlement, error) {
	ent := Entitlement{
		LicenseID:        lic.ID,
		KeyID:            signer.KeyID(),
		ProductCode:      lic.ProductCode,
		PlanCode:         lic.PlanCode,
		CustomerHash:     lic.CustomerHash,
		DeviceIDHash:     deviceIDHash,
		Skills:           lic.Skills,
		MaxActivations:   lic.MaxActivations,
		IssuedAt:         lic.IssuedAt,
		ExpiresAt:        lic.ExpiresAt,
		Status:           lic.Status,
		OfflineGraceNote: DefaultOfflineGraceNote,
	}
	return signer.Sign(ent)
}

func generateLicenseKey() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate license key: %w", err)
	}
	encoded := strings.ToUpper(hex.EncodeToString(raw[:]))
	// Format: WPHP-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX (96 bits of cryptographic entropy).
	return fmt.Sprintf("WPHP-%s-%s-%s-%s-%s-%s",
		encoded[0:4], encoded[4:8], encoded[8:12],
		encoded[12:16], encoded[16:20], encoded[20:24],
	), nil
}

func normalizeOSFamily(osFamily string) string {
	switch strings.ToLower(strings.TrimSpace(osFamily)) {
	case "windows", "linux", "macos":
		return strings.ToLower(strings.TrimSpace(osFamily))
	default:
		return "other"
	}
}
