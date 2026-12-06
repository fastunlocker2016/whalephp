package licensing

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"
)

// RevocationRecord tracks an authoritative revoked signing key or license ID.
type RevocationRecord struct {
	TargetType string    `json:"target_type"` // "key" or "license"
	TargetID   string    `json:"target_id"`
	Reason     string    `json:"reason,omitempty"`
	RevokedAt  time.Time `json:"revoked_at"`
}

// AppLicenseRecord tracks a customer PHP server runtime `.whalelic` issued by an operator.
type AppLicenseRecord struct {
	LicenseID      string    `json:"license_id"`
	ProductID      string    `json:"product_id"`
	PlanCode       string    `json:"plan_code"`
	CustomerHash   string    `json:"customer_hash"`
	KeyID          string    `json:"key_id"`
	AllowedDomains []string  `json:"allowed_domains"`
	Features       []string  `json:"features"`
	ExpiresAt      time.Time `json:"expires_at"`
	Status         string    `json:"status"`
	SignedJSON     string    `json:"signed_json"`
	CreatedAt      time.Time `json:"created_at"`
}

// Store defines the persistence contract for authoritative license, activation,
// revocation, app-license, and append-only audit records.
type Store interface {
	CreateLicense(ctx context.Context, lic License) error
	GetLicenseByID(ctx context.Context, id string) (License, error)
	GetLicenseByKeyHash(ctx context.Context, keyHash string) (License, error)
	FindLicenseByExternalRefs(ctx context.Context, refs []string) (License, error)
	UpdateLicense(ctx context.Context, lic License) error

	// ActivateDeviceAtomic atomically verifies active status, expiry, and
	// MaxActivations quota before activating or refreshing a device record.
	ActivateDeviceAtomic(ctx context.Context, licenseID string, act Activation, now time.Time) (License, Activation, error)
	DeactivateDevice(ctx context.Context, licenseID, deviceIDHash string, now time.Time) error
	RevokeAllActivations(ctx context.Context, licenseID string, now time.Time) error
	GetActivation(ctx context.Context, licenseID, deviceIDHash string) (Activation, error)
	ListActivations(ctx context.Context, licenseID string) ([]Activation, error)

	RecordRevocation(ctx context.Context, rec RevocationRecord) error
	ListRevocations(ctx context.Context) ([]RevocationRecord, error)

	SaveAppLicense(ctx context.Context, rec AppLicenseRecord) error
	ListAppLicenses(ctx context.Context, productID string) ([]AppLicenseRecord, error)

	AppendAuditLog(ctx context.Context, entry AuditEntry) error
	ListAuditLogs(ctx context.Context, targetID string) ([]AuditEntry, error)
}

// MemoryStore is a concurrency-safe in-memory implementation of Store.
type MemoryStore struct {
	mu           sync.RWMutex
	licenses     map[string]License
	byKeyHash    map[string]string
	byExtRef     map[string]string
	activations  map[string]map[string]Activation // licenseID -> deviceIDHash -> Activation
	revocations  map[string]RevocationRecord      // targetType + ":" + targetID
	appLicenses  map[string]AppLicenseRecord      // licenseID -> record
	auditLogs    []AuditEntry
	nextAuditSeq int64
}

// NewMemoryStore initializes a new thread-safe MemoryStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		licenses:    make(map[string]License),
		byKeyHash:   make(map[string]string),
		byExtRef:    make(map[string]string),
		activations: make(map[string]map[string]Activation),
		revocations: make(map[string]RevocationRecord),
		appLicenses: make(map[string]AppLicenseRecord),
	}
}

func cloneLicense(l License) License {
	cp := l
	if l.Skills != nil {
		cp.Skills = append([]string(nil), l.Skills...)
	}
	if l.ExternalRefs != nil {
		cp.ExternalRefs = append([]string(nil), l.ExternalRefs...)
	}
	if l.RevokedAt != nil {
		t := *l.RevokedAt
		cp.RevokedAt = &t
	}
	return cp
}

func cloneActivation(a Activation) Activation {
	cp := a
	if a.DeactivatedAt != nil {
		t := *a.DeactivatedAt
		cp.DeactivatedAt = &t
	}
	return cp
}

func cloneAuditEntry(e AuditEntry) AuditEntry {
	cp := e
	if e.Metadata != nil {
		cp.Metadata = make(map[string]string, len(e.Metadata))
		for k, v := range e.Metadata {
			cp.Metadata[k] = v
		}
	}
	return cp
}

// CreateLicense stores a new License enforcing unique ID and LicenseKeyHash.
func (m *MemoryStore) CreateLicense(_ context.Context, lic License) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.licenses[lic.ID]; exists {
		return fmt.Errorf("%w: id %q", ErrLicenseAlreadyExists, lic.ID)
	}
	if _, exists := m.byKeyHash[lic.LicenseKeyHash]; exists {
		return fmt.Errorf("%w: key hash already registered", ErrLicenseAlreadyExists)
	}
	cp := cloneLicense(lic)
	m.licenses[cp.ID] = cp
	m.byKeyHash[cp.LicenseKeyHash] = cp.ID
	for _, ref := range cp.ExternalRefs {
		if ref != "" {
			m.byExtRef[ref] = cp.ID
		}
	}
	return nil
}

// GetLicenseByID fetches a License by ID.
func (m *MemoryStore) GetLicenseByID(_ context.Context, id string) (License, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	lic, ok := m.licenses[id]
	if !ok {
		return License{}, ErrLicenseNotFound
	}
	return cloneLicense(lic), nil
}

// GetLicenseByKeyHash fetches a License by its salted SHA-256 key hash.
func (m *MemoryStore) GetLicenseByKeyHash(_ context.Context, keyHash string) (License, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	id, ok := m.byKeyHash[keyHash]
	if !ok {
		return License{}, ErrLicenseNotFound
	}
	lic, ok := m.licenses[id]
	if !ok {
		return License{}, ErrLicenseNotFound
	}
	return cloneLicense(lic), nil
}

// FindLicenseByExternalRefs finds the first license matching any provider external reference.
func (m *MemoryStore) FindLicenseByExternalRefs(_ context.Context, refs []string) (License, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, ref := range refs {
		if ref == "" {
			continue
		}
		if id, ok := m.byExtRef[ref]; ok {
			if lic, exists := m.licenses[id]; exists {
				return cloneLicense(lic), nil
			}
		}
	}
	return License{}, ErrLicenseNotFound
}

// UpdateLicense persists changes to an existing License.
func (m *MemoryStore) UpdateLicense(_ context.Context, lic License) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.licenses[lic.ID]; !ok {
		return ErrLicenseNotFound
	}
	cp := cloneLicense(lic)
	m.licenses[cp.ID] = cp
	for _, ref := range cp.ExternalRefs {
		if ref != "" {
			m.byExtRef[ref] = cp.ID
		}
	}
	return nil
}

// ActivateDeviceAtomic checks status, expiry, and MaxActivations under write lock.
func (m *MemoryStore) ActivateDeviceAtomic(_ context.Context, licenseID string, act Activation, now time.Time) (License, Activation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	lic, ok := m.licenses[licenseID]
	if !ok {
		return License{}, Activation{}, ErrLicenseNotFound
	}
	switch lic.Status {
	case StatusActive:
	case StatusRevoked:
		return License{}, Activation{}, ErrLicenseRevoked
	case StatusSuspended:
		return License{}, Activation{}, ErrLicenseSuspended
	case StatusExpired:
		return License{}, Activation{}, ErrLicenseExpired
	default:
		return License{}, Activation{}, fmt.Errorf("%w: %s", ErrLicenseNotActive, lic.Status)
	}
	if !lic.ExpiresAt.IsZero() && now.UTC().After(lic.ExpiresAt.UTC()) {
		return License{}, Activation{}, ErrLicenseExpired
	}

	devMap, exists := m.activations[licenseID]
	if !exists {
		devMap = make(map[string]Activation)
		m.activations[licenseID] = devMap
	}

	if existing, found := devMap[act.DeviceIDHash]; found && existing.Status == ActivationActive {
		// Re-activating an already-active device refreshes LastSeenAt idempotently.
		existing.LastSeenAt = now.UTC()
		if act.DeviceLabel != "" {
			existing.DeviceLabel = act.DeviceLabel
		}
		if act.OSFamily != "" {
			existing.OSFamily = act.OSFamily
		}
		if act.AppVersion != "" {
			existing.AppVersion = act.AppVersion
		}
		devMap[act.DeviceIDHash] = existing
		return cloneLicense(lic), cloneActivation(existing), nil
	}

	activeCount := 0
	for _, a := range devMap {
		if a.Status == ActivationActive {
			activeCount++
		}
	}
	if lic.MaxActivations > 0 && activeCount >= lic.MaxActivations {
		return License{}, Activation{}, fmt.Errorf("%w: %d/%d active", ErrActivationLimitReached, activeCount, lic.MaxActivations)
	}

	stored := cloneActivation(act)
	stored.LicenseID = licenseID
	stored.Status = ActivationActive
	stored.ActivatedAt = now.UTC()
	stored.LastSeenAt = now.UTC()
	stored.DeactivatedAt = nil
	devMap[stored.DeviceIDHash] = stored

	return cloneLicense(lic), cloneActivation(stored), nil
}

// DeactivateDevice marks a device activation as deactivated, freeing a seat.
func (m *MemoryStore) DeactivateDevice(_ context.Context, licenseID, deviceIDHash string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	devMap, ok := m.activations[licenseID]
	if !ok {
		return ErrActivationNotFound
	}
	act, ok := devMap[deviceIDHash]
	if !ok {
		return ErrActivationNotFound
	}
	ts := now.UTC()
	act.Status = ActivationDeactivated
	act.DeactivatedAt = &ts
	devMap[deviceIDHash] = act
	return nil
}

// RevokeAllActivations revokes all active activations for a revoked license.
func (m *MemoryStore) RevokeAllActivations(_ context.Context, licenseID string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	devMap, ok := m.activations[licenseID]
	if !ok {
		return nil
	}
	ts := now.UTC()
	for k, act := range devMap {
		if act.Status == ActivationActive {
			act.Status = ActivationRevoked
			act.DeactivatedAt = &ts
			devMap[k] = act
		}
	}
	return nil
}

// GetActivation retrieves a single device activation record.
func (m *MemoryStore) GetActivation(_ context.Context, licenseID, deviceIDHash string) (Activation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	devMap, ok := m.activations[licenseID]
	if !ok {
		return Activation{}, ErrActivationNotFound
	}
	act, ok := devMap[deviceIDHash]
	if !ok {
		return Activation{}, ErrActivationNotFound
	}
	return cloneActivation(act), nil
}

// ListActivations returns all activations for a license ordered by ActivatedAt.
func (m *MemoryStore) ListActivations(_ context.Context, licenseID string) ([]Activation, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	devMap, ok := m.activations[licenseID]
	if !ok {
		return []Activation{}, nil
	}
	out := make([]Activation, 0, len(devMap))
	for _, a := range devMap {
		out = append(out, cloneActivation(a))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ActivatedAt.Before(out[j].ActivatedAt)
	})
	return out, nil
}

// AppendAuditLog records an immutable audit event.
func (m *MemoryStore) AppendAuditLog(_ context.Context, entry AuditEntry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextAuditSeq++
	cp := cloneAuditEntry(entry)
	cp.ID = m.nextAuditSeq
	cp.CreatedAt = cp.CreatedAt.UTC()
	m.auditLogs = append(m.auditLogs, cp)
	return nil
}

// ListAuditLogs returns audit entries filtered by targetID (or all if empty).
func (m *MemoryStore) ListAuditLogs(_ context.Context, targetID string) ([]AuditEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []AuditEntry
	for _, e := range m.auditLogs {
		if targetID == "" || e.TargetID == targetID {
			out = append(out, cloneAuditEntry(e))
		}
	}
	return out, nil
}

// RecordRevocation records a revoked key_id or license_id idempotently.
func (m *MemoryStore) RecordRevocation(_ context.Context, rec RevocationRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec.RevokedAt = rec.RevokedAt.UTC()
	key := rec.TargetType + ":" + rec.TargetID
	m.revocations[key] = rec
	return nil
}

// ListRevocations returns all recorded revocations sorted deterministically.
func (m *MemoryStore) ListRevocations(_ context.Context) ([]RevocationRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]RevocationRecord, 0, len(m.revocations))
	for _, r := range m.revocations {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TargetType != out[j].TargetType {
			return out[i].TargetType < out[j].TargetType
		}
		return out[i].TargetID < out[j].TargetID
	})
	return out, nil
}

// SaveAppLicense persists an operator-issued customer PHP `.whalelic` record.
func (m *MemoryStore) SaveAppLicense(_ context.Context, rec AppLicenseRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := rec
	cp.AllowedDomains = append([]string(nil), rec.AllowedDomains...)
	cp.Features = append([]string(nil), rec.Features...)
	m.appLicenses[cp.LicenseID] = cp
	return nil
}

// ListAppLicenses returns operator-issued `.whalelic` records filtered by productID.
func (m *MemoryStore) ListAppLicenses(_ context.Context, productID string) ([]AppLicenseRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]AppLicenseRecord, 0, len(m.appLicenses))
	for _, rec := range m.appLicenses {
		if productID == "" || rec.ProductID == productID {
			cp := rec
			cp.AllowedDomains = append([]string(nil), rec.AllowedDomains...)
			cp.Features = append([]string(nil), rec.Features...)
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}
