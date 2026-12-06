package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// LicenseState persists the local workstation's verified Ed25519 `.walllic` JSON,
// salted device hash, monotonic anti-rollback clock watermark + MAC, cached signed CRL,
// and trusted public keys across Desktop & CLI restarts.
// Security invariant: never stores plaintext license keys or private signing keys.
type LicenseState struct {
	DeviceIDHash           string     `json:"device_id_hash"`
	EntitlementJSON        string     `json:"entitlement_json"`
	SignedCRLJSON          string     `json:"signed_crl_json"`
	PublicKeysJSON         string     `json:"public_keys_json"`
	OwnerAPIURL            string     `json:"owner_api_url"`
	LastOnlineSyncAt       *time.Time `json:"last_online_sync_at,omitempty"`
	MonotonicWatermarkUnix int64      `json:"monotonic_watermark_unix"`
	WatermarkMAC           string     `json:"watermark_mac"`
	UpdatedAt              time.Time  `json:"updated_at"`
}

// LicenseStateStore manages the singleton license_state row in SQLite.
type LicenseStateStore struct {
	db *DB
}

// LicenseState returns the repository for local workstation license state.
func (db *DB) LicenseState() *LicenseStateStore {
	return &LicenseStateStore{db: db}
}

// Get retrieves the persisted LicenseState row (or ErrNotFound if not initialized yet).
func (s *LicenseStateStore) Get(ctx context.Context) (LicenseState, error) {
	row := s.db.sqlDB.QueryRowContext(ctx, `
		SELECT device_id_hash, entitlement_json, signed_crl_json, public_keys_json,
		       owner_api_url, last_online_sync_at, monotonic_watermark_unix, watermark_mac, updated_at
		FROM license_state
		WHERE singleton_id = 1
	`)
	var st LicenseState
	var lastSync sql.NullString
	var updatedStr string
	err := row.Scan(
		&st.DeviceIDHash,
		&st.EntitlementJSON,
		&st.SignedCRLJSON,
		&st.PublicKeysJSON,
		&st.OwnerAPIURL,
		&lastSync,
		&st.MonotonicWatermarkUnix,
		&st.WatermarkMAC,
		&updatedStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return LicenseState{}, ErrNotFound
		}
		return LicenseState{}, fmt.Errorf("scan license_state: %w", err)
	}
	st.LastOnlineSyncAt, err = parseNullableTimeUTC(lastSync)
	if err != nil {
		return LicenseState{}, err
	}
	st.UpdatedAt, err = parseTimeUTC(updatedStr)
	if err != nil {
		return LicenseState{}, err
	}
	return st, nil
}

// Save upserts the singleton LicenseState row atomically.
func (s *LicenseStateStore) Save(ctx context.Context, st LicenseState) error {
	now := st.UpdatedAt
	if now.IsZero() {
		now = s.db.clk.Now().UTC()
	}
	_, err := s.db.sqlDB.ExecContext(ctx, `
		INSERT INTO license_state (
			singleton_id, device_id_hash, entitlement_json, signed_crl_json, public_keys_json,
			owner_api_url, last_online_sync_at, monotonic_watermark_unix, watermark_mac, updated_at
		) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(singleton_id) DO UPDATE SET
			device_id_hash = excluded.device_id_hash,
			entitlement_json = excluded.entitlement_json,
			signed_crl_json = excluded.signed_crl_json,
			public_keys_json = excluded.public_keys_json,
			owner_api_url = excluded.owner_api_url,
			last_online_sync_at = excluded.last_online_sync_at,
			monotonic_watermark_unix = excluded.monotonic_watermark_unix,
			watermark_mac = excluded.watermark_mac,
			updated_at = excluded.updated_at
	`,
		st.DeviceIDHash,
		st.EntitlementJSON,
		st.SignedCRLJSON,
		st.PublicKeysJSON,
		st.OwnerAPIURL,
		formatNullableTimeUTC(st.LastOnlineSyncAt),
		st.MonotonicWatermarkUnix,
		st.WatermarkMAC,
		formatTimeUTC(now),
	)
	if err != nil {
		return fmt.Errorf("upsert license_state: %w", err)
	}
	return nil
}

// ClearEntitlement clears the active signed entitlement (e.g. on deactivation) while
// preserving the monotonic clock watermark and CRL cache.
func (s *LicenseStateStore) ClearEntitlement(ctx context.Context) error {
	_, err := s.db.sqlDB.ExecContext(ctx, `
		UPDATE license_state
		SET entitlement_json = '', updated_at = ?
		WHERE singleton_id = 1
	`, formatTimeUTC(s.db.clk.Now().UTC()))
	if err != nil {
		return fmt.Errorf("clear license_state entitlement: %w", err)
	}
	return nil
}
