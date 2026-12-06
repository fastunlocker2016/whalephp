package mysql

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/licensing"
)

// LicensingStore implements licensing.Store against MySQL 8.x InnoDB tables
// with transactional SELECT ... FOR UPDATE activation quota enforcement.
type LicensingStore struct {
	db *sql.DB
}

var _ licensing.Store = (*LicensingStore)(nil)

// NewLicensingStore constructs a MySQL-backed licensing.Store.
func NewLicensingStore(db *sql.DB) *LicensingStore {
	return &LicensingStore{db: db}
}

// CreateLicense inserts a new authoritative license record and external provider references atomically.
func (s *LicensingStore) CreateLicense(ctx context.Context, lic licensing.License) error {
	skillsJSON, err := json.Marshal(nonNilStrings(lic.Skills))
	if err != nil {
		return fmt.Errorf("mysql: marshal skills: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("mysql: begin create license tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO license_records (
			id, product_code, plan_code, customer_hash, license_key_hash, key_prefix,
			status, skills_json, max_activations, issued_at, expires_at, offline_grace_hours,
			signing_key_id, revoked_at, revocation_reason, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		lic.ID, lic.ProductCode, lic.PlanCode, lic.CustomerHash, lic.LicenseKeyHash, lic.KeyPrefix,
		lic.Status, string(skillsJSON), lic.MaxActivations, lic.IssuedAt.UTC(), lic.ExpiresAt.UTC(),
		lic.OfflineGraceHours, lic.SigningKeyID, nullTime(lic.RevokedAt), nullStr(lic.RevocationReason),
		lic.CreatedAt.UTC(), lic.UpdatedAt.UTC(),
	)
	if err != nil {
		if isDuplicateKeyError(err) {
			return fmt.Errorf("%w: %v", licensing.ErrLicenseAlreadyExists, err)
		}
		return fmt.Errorf("mysql: insert license_records: %w", err)
	}

	for _, ref := range lic.ExternalRefs {
		r := strings.TrimSpace(ref)
		if r == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO license_external_refs (external_ref, license_id, created_at)
			VALUES (?, ?, ?)
			ON DUPLICATE KEY UPDATE license_id = VALUES(license_id)
		`, r, lic.ID, lic.CreatedAt.UTC()); err != nil {
			return fmt.Errorf("mysql: insert license_external_refs: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("mysql: commit create license: %w", err)
	}
	return nil
}

// GetLicenseByID fetches a License by primary key.
func (s *LicensingStore) GetLicenseByID(ctx context.Context, id string) (licensing.License, error) {
	row := s.db.QueryRowContext(ctx, licenseSelectCols+` WHERE id = ?`, id)
	return scanLicense(row)
}

// GetLicenseByKeyHash fetches a License by its peppered SHA-256 key hash.
func (s *LicensingStore) GetLicenseByKeyHash(ctx context.Context, keyHash string) (licensing.License, error) {
	row := s.db.QueryRowContext(ctx, licenseSelectCols+` WHERE license_key_hash = ?`, keyHash)
	return scanLicense(row)
}

// FindLicenseByExternalRefs finds the first License matching any provider external reference.
func (s *LicensingStore) FindLicenseByExternalRefs(ctx context.Context, refs []string) (licensing.License, error) {
	for _, ref := range refs {
		r := strings.TrimSpace(ref)
		if r == "" {
			continue
		}
		var licID string
		err := s.db.QueryRowContext(ctx, `SELECT license_id FROM license_external_refs WHERE external_ref = ?`, r).Scan(&licID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			return licensing.License{}, fmt.Errorf("mysql: lookup external ref: %w", err)
		}
		return s.GetLicenseByID(ctx, licID)
	}
	return licensing.License{}, licensing.ErrLicenseNotFound
}

// UpdateLicense updates mutable license status, expiry, skills, and revocation fields.
func (s *LicensingStore) UpdateLicense(ctx context.Context, lic licensing.License) error {
	skillsJSON, err := json.Marshal(nonNilStrings(lic.Skills))
	if err != nil {
		return fmt.Errorf("mysql: marshal skills: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("mysql: begin update license tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE license_records
		SET status = ?, skills_json = ?, max_activations = ?, expires_at = ?,
		    offline_grace_hours = ?, signing_key_id = ?, revoked_at = ?, revocation_reason = ?, updated_at = ?
		WHERE id = ?
	`,
		lic.Status, string(skillsJSON), lic.MaxActivations, lic.ExpiresAt.UTC(),
		lic.OfflineGraceHours, lic.SigningKeyID, nullTime(lic.RevokedAt), nullStr(lic.RevocationReason),
		lic.UpdatedAt.UTC(), lic.ID,
	)
	if err != nil {
		return fmt.Errorf("mysql: update license_records: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return licensing.ErrLicenseNotFound
	}
	for _, ref := range lic.ExternalRefs {
		r := strings.TrimSpace(ref)
		if r == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO license_external_refs (external_ref, license_id, created_at)
			VALUES (?, ?, ?)
			ON DUPLICATE KEY UPDATE license_id = VALUES(license_id)
		`, r, lic.ID, lic.UpdatedAt.UTC()); err != nil {
			return fmt.Errorf("mysql: upsert external ref: %w", err)
		}
	}
	return tx.Commit()
}

// ActivateDeviceAtomic locks the license row with SELECT ... FOR UPDATE, verifies active
// status, expiry, and MaxActivations quota, and upserts the device activation atomically.
func (s *LicensingStore) ActivateDeviceAtomic(ctx context.Context, licenseID string, act licensing.Activation, now time.Time) (licensing.License, licensing.Activation, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return licensing.License{}, licensing.Activation{}, fmt.Errorf("mysql: begin activate tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	row := tx.QueryRowContext(ctx, licenseSelectCols+` WHERE id = ? FOR UPDATE`, licenseID)
	lic, err := scanLicense(row)
	if err != nil {
		return licensing.License{}, licensing.Activation{}, err
	}

	switch lic.Status {
	case licensing.StatusActive:
	case licensing.StatusRevoked:
		return licensing.License{}, licensing.Activation{}, licensing.ErrLicenseRevoked
	case licensing.StatusSuspended:
		return licensing.License{}, licensing.Activation{}, licensing.ErrLicenseSuspended
	case licensing.StatusExpired:
		return licensing.License{}, licensing.Activation{}, licensing.ErrLicenseExpired
	default:
		return licensing.License{}, licensing.Activation{}, fmt.Errorf("%w: %s", licensing.ErrLicenseNotActive, lic.Status)
	}
	if !lic.ExpiresAt.IsZero() && now.UTC().After(lic.ExpiresAt.UTC()) {
		return licensing.License{}, licensing.Activation{}, licensing.ErrLicenseExpired
	}

	// Check if this device is already activated on this license (idempotent refresh).
	existing, err := scanActivation(tx.QueryRowContext(ctx, activationSelectCols+` WHERE license_id = ? AND device_id_hash = ?`, licenseID, act.DeviceIDHash))
	if err == nil && existing.Status == licensing.ActivationActive {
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
		if _, err := tx.ExecContext(ctx, `
			UPDATE license_activations
			SET device_label = ?, os_family = ?, app_version = ?, last_seen_at = ?
			WHERE id = ?
		`, existing.DeviceLabel, existing.OSFamily, existing.AppVersion, existing.LastSeenAt, existing.ID); err != nil {
			return licensing.License{}, licensing.Activation{}, fmt.Errorf("mysql: refresh activation: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return licensing.License{}, licensing.Activation{}, err
		}
		return lic, existing, nil
	}
	if err != nil && !errors.Is(err, licensing.ErrActivationNotFound) {
		return licensing.License{}, licensing.Activation{}, err
	}

	var activeCount int
	if err := tx.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM license_activations WHERE license_id = ? AND status = 'active'
	`, licenseID).Scan(&activeCount); err != nil {
		return licensing.License{}, licensing.Activation{}, fmt.Errorf("mysql: count active activations: %w", err)
	}
	if lic.MaxActivations > 0 && activeCount >= lic.MaxActivations {
		return licensing.License{}, licensing.Activation{}, fmt.Errorf("%w: %d/%d active", licensing.ErrActivationLimitReached, activeCount, lic.MaxActivations)
	}

	stored := act
	stored.LicenseID = licenseID
	stored.Status = licensing.ActivationActive
	stored.ActivatedAt = now.UTC()
	stored.LastSeenAt = now.UTC()
	stored.DeactivatedAt = nil

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO license_activations (
			id, license_id, device_id_hash, device_label, os_family, app_version,
			status, activated_at, last_seen_at, deactivated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
		ON DUPLICATE KEY UPDATE
			device_label = VALUES(device_label),
			os_family = VALUES(os_family),
			app_version = VALUES(app_version),
			status = 'active',
			activated_at = VALUES(activated_at),
			last_seen_at = VALUES(last_seen_at),
			deactivated_at = NULL
	`, stored.ID, stored.LicenseID, stored.DeviceIDHash, stored.DeviceLabel, stored.OSFamily,
		stored.AppVersion, stored.Status, stored.ActivatedAt, stored.LastSeenAt); err != nil {
		return licensing.License{}, licensing.Activation{}, fmt.Errorf("mysql: upsert activation: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return licensing.License{}, licensing.Activation{}, fmt.Errorf("mysql: commit activation: %w", err)
	}
	return lic, stored, nil
}

// DeactivateDevice marks a device activation deactivated, freeing a seat.
func (s *LicensingStore) DeactivateDevice(ctx context.Context, licenseID, deviceIDHash string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE license_activations
		SET status = 'deactivated', deactivated_at = ?
		WHERE license_id = ? AND device_id_hash = ?
	`, now.UTC(), licenseID, deviceIDHash)
	if err != nil {
		return fmt.Errorf("mysql: deactivate device: %w", err)
	}
	affected, _ := res.RowsAffected()
	if affected == 0 {
		return licensing.ErrActivationNotFound
	}
	return nil
}

// RevokeAllActivations revokes all active device rows for licenseID.
func (s *LicensingStore) RevokeAllActivations(ctx context.Context, licenseID string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE license_activations
		SET status = 'revoked', deactivated_at = ?
		WHERE license_id = ? AND status = 'active'
	`, now.UTC(), licenseID)
	if err != nil {
		return fmt.Errorf("mysql: revoke all activations: %w", err)
	}
	return nil
}

// GetActivation retrieves a single activation record.
func (s *LicensingStore) GetActivation(ctx context.Context, licenseID, deviceIDHash string) (licensing.Activation, error) {
	row := s.db.QueryRowContext(ctx, activationSelectCols+` WHERE license_id = ? AND device_id_hash = ?`, licenseID, deviceIDHash)
	return scanActivation(row)
}

// ListActivations returns all activations for licenseID ordered by activated_at.
func (s *LicensingStore) ListActivations(ctx context.Context, licenseID string) ([]licensing.Activation, error) {
	rows, err := s.db.QueryContext(ctx, activationSelectCols+` WHERE license_id = ? ORDER BY activated_at ASC`, licenseID)
	if err != nil {
		return nil, fmt.Errorf("mysql: list activations: %w", err)
	}
	defer rows.Close()

	var out []licensing.Activation
	for rows.Next() {
		a, err := scanActivation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// RecordRevocation upserts a key or license revocation for signed CRL distribution.
func (s *LicensingStore) RecordRevocation(ctx context.Context, rec licensing.RevocationRecord) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO revocations (target_type, target_id, reason, revoked_at)
		VALUES (?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE reason = VALUES(reason), revoked_at = VALUES(revoked_at)
	`, rec.TargetType, rec.TargetID, rec.Reason, rec.RevokedAt.UTC())
	if err != nil {
		return fmt.Errorf("mysql: upsert revocation: %w", err)
	}
	return nil
}

// ListRevocations returns all recorded revocations in deterministic order.
func (s *LicensingStore) ListRevocations(ctx context.Context) ([]licensing.RevocationRecord, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT target_type, target_id, reason, revoked_at
		FROM revocations
		ORDER BY target_type ASC, target_id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("mysql: list revocations: %w", err)
	}
	defer rows.Close()

	var out []licensing.RevocationRecord
	for rows.Next() {
		var r licensing.RevocationRecord
		if err := rows.Scan(&r.TargetType, &r.TargetID, &r.Reason, &r.RevokedAt); err != nil {
			return nil, fmt.Errorf("mysql: scan revocation: %w", err)
		}
		r.RevokedAt = r.RevokedAt.UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// SaveAppLicense persists an issued customer PHP `.whalelic` runtime license.
func (s *LicensingStore) SaveAppLicense(ctx context.Context, rec licensing.AppLicenseRecord) error {
	domJSON, _ := json.Marshal(nonNilStrings(rec.AllowedDomains))
	featJSON, _ := json.Marshal(nonNilStrings(rec.Features))
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO app_licenses (
			license_id, product_id, plan_code, customer_hash, key_id,
			allowed_domains_json, features_json, expires_at, status, signed_json, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			status = VALUES(status),
			expires_at = VALUES(expires_at),
			signed_json = VALUES(signed_json)
	`, rec.LicenseID, rec.ProductID, rec.PlanCode, rec.CustomerHash, rec.KeyID,
		string(domJSON), string(featJSON), rec.ExpiresAt.UTC(), rec.Status, rec.SignedJSON, rec.CreatedAt.UTC())
	if err != nil {
		return fmt.Errorf("mysql: save app_license: %w", err)
	}
	return nil
}

// ListAppLicenses returns issued customer `.whalelic` records filtered by productID.
func (s *LicensingStore) ListAppLicenses(ctx context.Context, productID string) ([]licensing.AppLicenseRecord, error) {
	query := `SELECT license_id, product_id, plan_code, customer_hash, key_id,
		allowed_domains_json, features_json, expires_at, status, signed_json, created_at
		FROM app_licenses`
	var args []any
	if productID != "" {
		query += ` WHERE product_id = ?`
		args = append(args, productID)
	}
	query += ` ORDER BY created_at ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("mysql: list app_licenses: %w", err)
	}
	defer rows.Close()

	var out []licensing.AppLicenseRecord
	for rows.Next() {
		var r licensing.AppLicenseRecord
		var domStr, featStr string
		if err := rows.Scan(&r.LicenseID, &r.ProductID, &r.PlanCode, &r.CustomerHash, &r.KeyID,
			&domStr, &featStr, &r.ExpiresAt, &r.Status, &r.SignedJSON, &r.CreatedAt); err != nil {
			return nil, fmt.Errorf("mysql: scan app_license: %w", err)
		}
		_ = json.Unmarshal([]byte(domStr), &r.AllowedDomains)
		_ = json.Unmarshal([]byte(featStr), &r.Features)
		r.ExpiresAt = r.ExpiresAt.UTC()
		r.CreatedAt = r.CreatedAt.UTC()
		out = append(out, r)
	}
	return out, rows.Err()
}

// AppendAuditLog inserts an immutable audit trail row.
func (s *LicensingStore) AppendAuditLog(ctx context.Context, entry licensing.AuditEntry) error {
	meta := entry.Metadata
	if meta == nil {
		meta = map[string]string{}
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return fmt.Errorf("mysql: marshal audit metadata: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO license_audit_logs (actor_type, actor_id, action, target_type, target_id, metadata_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, entry.ActorType, entry.ActorID, entry.Action, entry.TargetType, entry.TargetID, string(metaJSON), entry.CreatedAt.UTC())
	if err != nil {
		return fmt.Errorf("mysql: insert license_audit_logs: %w", err)
	}
	return nil
}

// ListAuditLogs returns audit log entries filtered by targetID.
func (s *LicensingStore) ListAuditLogs(ctx context.Context, targetID string) ([]licensing.AuditEntry, error) {
	query := `SELECT id, actor_type, actor_id, action, target_type, target_id, metadata_json, created_at FROM license_audit_logs`
	var args []any
	if targetID != "" {
		query += ` WHERE target_id = ?`
		args = append(args, targetID)
	}
	query += ` ORDER BY id ASC`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("mysql: list audit logs: %w", err)
	}
	defer rows.Close()

	var out []licensing.AuditEntry
	for rows.Next() {
		var e licensing.AuditEntry
		var metaStr string
		if err := rows.Scan(&e.ID, &e.ActorType, &e.ActorID, &e.Action, &e.TargetType, &e.TargetID, &metaStr, &e.CreatedAt); err != nil {
			return nil, fmt.Errorf("mysql: scan audit log: %w", err)
		}
		_ = json.Unmarshal([]byte(metaStr), &e.Metadata)
		e.CreatedAt = e.CreatedAt.UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

type scanner interface {
	Scan(dest ...any) error
}

const licenseSelectCols = `
	SELECT id, product_code, plan_code, customer_hash, license_key_hash, key_prefix,
	       status, skills_json, max_activations, issued_at, expires_at, offline_grace_hours,
	       signing_key_id, revoked_at, revocation_reason, created_at, updated_at
	FROM license_records`

func scanLicense(r scanner) (licensing.License, error) {
	var lic licensing.License
	var skillsStr string
	var revokedAt sql.NullTime
	var revReason sql.NullString
	err := r.Scan(
		&lic.ID, &lic.ProductCode, &lic.PlanCode, &lic.CustomerHash, &lic.LicenseKeyHash, &lic.KeyPrefix,
		&lic.Status, &skillsStr, &lic.MaxActivations, &lic.IssuedAt, &lic.ExpiresAt, &lic.OfflineGraceHours,
		&lic.SigningKeyID, &revokedAt, &revReason, &lic.CreatedAt, &lic.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return licensing.License{}, licensing.ErrLicenseNotFound
		}
		return licensing.License{}, fmt.Errorf("mysql: scan license: %w", err)
	}
	_ = json.Unmarshal([]byte(skillsStr), &lic.Skills)
	if revokedAt.Valid {
		t := revokedAt.Time.UTC()
		lic.RevokedAt = &t
	}
	if revReason.Valid {
		lic.RevocationReason = revReason.String
	}
	lic.IssuedAt = lic.IssuedAt.UTC()
	lic.ExpiresAt = lic.ExpiresAt.UTC()
	lic.CreatedAt = lic.CreatedAt.UTC()
	lic.UpdatedAt = lic.UpdatedAt.UTC()
	return lic, nil
}

const activationSelectCols = `
	SELECT id, license_id, device_id_hash, device_label, os_family, app_version,
	       status, activated_at, last_seen_at, deactivated_at
	FROM license_activations`

func scanActivation(r scanner) (licensing.Activation, error) {
	var a licensing.Activation
	var deactAt sql.NullTime
	err := r.Scan(
		&a.ID, &a.LicenseID, &a.DeviceIDHash, &a.DeviceLabel, &a.OSFamily, &a.AppVersion,
		&a.Status, &a.ActivatedAt, &a.LastSeenAt, &deactAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return licensing.Activation{}, licensing.ErrActivationNotFound
		}
		return licensing.Activation{}, fmt.Errorf("mysql: scan activation: %w", err)
	}
	a.ActivatedAt = a.ActivatedAt.UTC()
	a.LastSeenAt = a.LastSeenAt.UTC()
	if deactAt.Valid {
		t := deactAt.Time.UTC()
		a.DeactivatedAt = &t
	}
	return a, nil
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nullTime(t *time.Time) sql.NullTime {
	if t == nil {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: t.UTC(), Valid: true}
}

func nullStr(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}
