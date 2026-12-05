package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ScanProfile persists bounded scanner resource limits per project.
type ScanProfile struct {
	ID                  string    `json:"id"`
	ProjectID           string    `json:"project_id"`
	Name                string    `json:"name"`
	MaxFiles            int       `json:"max_files"`
	MaxFileBytes        int64     `json:"max_file_bytes"`
	MaxTotalBytes       int64     `json:"max_total_bytes"`
	MaxDepth            int       `json:"max_depth"`
	TimeoutSeconds      int       `json:"timeout_seconds"`
	ExcludePatternsJSON string    `json:"exclude_patterns_json"`
	OptionsJSON         string    `json:"options_json"`
	CreatedAt           time.Time `json:"created_at"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// ScanProfileStore manages scan_profiles rows.
type ScanProfileStore struct {
	db *DB
}

// Create inserts a validated scan profile.
func (s *ScanProfileStore) Create(ctx context.Context, p ScanProfile) error {
	_, err := s.db.sqlDB.ExecContext(ctx, `
		INSERT INTO scan_profiles (
			id, project_id, name, max_files, max_file_bytes, max_total_bytes, max_depth,
			timeout_seconds, exclude_patterns_json, options_json, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		p.ID, p.ProjectID, p.Name, p.MaxFiles, p.MaxFileBytes, p.MaxTotalBytes, p.MaxDepth,
		p.TimeoutSeconds, p.ExcludePatternsJSON, p.OptionsJSON,
		formatTimeUTC(p.CreatedAt), formatTimeUTC(p.UpdatedAt),
	)
	if err != nil {
		return fmt.Errorf("insert scan_profile: %w", err)
	}
	return nil
}

// Get retrieves a scan profile by ID.
func (s *ScanProfileStore) Get(ctx context.Context, id string) (ScanProfile, error) {
	row := s.db.sqlDB.QueryRowContext(ctx, `
		SELECT id, project_id, name, max_files, max_file_bytes, max_total_bytes, max_depth,
		       timeout_seconds, exclude_patterns_json, options_json, created_at, updated_at
		FROM scan_profiles
		WHERE id = ?
	`, id)
	return scanScanProfile(row)
}

// ListByProject returns all scan profiles configured for a project.
func (s *ScanProfileStore) ListByProject(ctx context.Context, projectID string) ([]ScanProfile, error) {
	rows, err := s.db.sqlDB.QueryContext(ctx, `
		SELECT id, project_id, name, max_files, max_file_bytes, max_total_bytes, max_depth,
		       timeout_seconds, exclude_patterns_json, options_json, created_at, updated_at
		FROM scan_profiles
		WHERE project_id = ?
		ORDER BY name ASC
	`, projectID)
	if err != nil {
		return nil, fmt.Errorf("list scan_profiles: %w", err)
	}
	defer rows.Close()

	var out []ScanProfile
	for rows.Next() {
		p, err := scanScanProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Update updates a scan profile row.
func (s *ScanProfileStore) Update(ctx context.Context, p ScanProfile) error {
	res, err := s.db.sqlDB.ExecContext(ctx, `
		UPDATE scan_profiles
		SET name = ?, max_files = ?, max_file_bytes = ?, max_total_bytes = ?, max_depth = ?,
		    timeout_seconds = ?, exclude_patterns_json = ?, options_json = ?, updated_at = ?
		WHERE id = ?
	`,
		p.Name, p.MaxFiles, p.MaxFileBytes, p.MaxTotalBytes, p.MaxDepth,
		p.TimeoutSeconds, p.ExcludePatternsJSON, p.OptionsJSON,
		formatTimeUTC(p.UpdatedAt), p.ID,
	)
	if err != nil {
		return fmt.Errorf("update scan_profile: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// Delete removes a scan profile row.
func (s *ScanProfileStore) Delete(ctx context.Context, id string) error {
	res, err := s.db.sqlDB.ExecContext(ctx, `DELETE FROM scan_profiles WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete scan_profile: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func scanScanProfile(r rowScanner) (ScanProfile, error) {
	var p ScanProfile
	var createdStr, updatedStr string
	err := r.Scan(
		&p.ID, &p.ProjectID, &p.Name, &p.MaxFiles, &p.MaxFileBytes, &p.MaxTotalBytes,
		&p.MaxDepth, &p.TimeoutSeconds, &p.ExcludePatternsJSON, &p.OptionsJSON,
		&createdStr, &updatedStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ScanProfile{}, ErrNotFound
		}
		return ScanProfile{}, fmt.Errorf("scan scan_profile: %w", err)
	}
	p.CreatedAt, err = parseTimeUTC(createdStr)
	if err != nil {
		return ScanProfile{}, err
	}
	p.UpdatedAt, err = parseTimeUTC(updatedStr)
	if err != nil {
		return ScanProfile{}, err
	}
	return p, nil
}

// ReportRecord stores artifact metadata and SHA-256 digest (never source blobs).
type ReportRecord struct {
	ID                 string    `json:"id"`
	JobID              string    `json:"job_id"`
	ProjectID          string    `json:"project_id"`
	Format             string    `json:"format"`
	OutputPath         string    `json:"output_path"`
	DigestSHA256       string    `json:"digest_sha256"`
	ManifestSigPresent bool      `json:"manifest_sig_present"`
	SizeBytes          int64     `json:"size_bytes"`
	CreatedAt          time.Time `json:"created_at"`
}

// ReportStore manages reports rows.
type ReportStore struct {
	db *DB
}

// Create inserts a report artifact record.
func (s *ReportStore) Create(ctx context.Context, rec ReportRecord) error {
	_, err := s.db.sqlDB.ExecContext(ctx, `
		INSERT INTO reports (
			id, job_id, project_id, format, output_path, digest_sha256,
			manifest_sig_present, size_bytes, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		rec.ID, rec.JobID, rec.ProjectID, rec.Format, rec.OutputPath, rec.DigestSHA256,
		boolToInt(rec.ManifestSigPresent), rec.SizeBytes, formatTimeUTC(rec.CreatedAt),
	)
	if err != nil {
		return fmt.Errorf("insert report: %w", err)
	}
	return nil
}

// Get retrieves a report metadata record by ID.
func (s *ReportStore) Get(ctx context.Context, id string) (ReportRecord, error) {
	row := s.db.sqlDB.QueryRowContext(ctx, `
		SELECT id, job_id, project_id, format, output_path, digest_sha256,
		       manifest_sig_present, size_bytes, created_at
		FROM reports
		WHERE id = ?
	`, id)
	return scanReport(row)
}

// ListByProject lists report artifacts for a project ordered newest-first.
func (s *ReportStore) ListByProject(ctx context.Context, projectID string, limit int) ([]ReportRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.sqlDB.QueryContext(ctx, `
		SELECT id, job_id, project_id, format, output_path, digest_sha256,
		       manifest_sig_present, size_bytes, created_at
		FROM reports
		WHERE project_id = ?
		ORDER BY created_at DESC, id ASC
		LIMIT ?
	`, projectID, limit)
	if err != nil {
		return nil, fmt.Errorf("list reports by project: %w", err)
	}
	defer rows.Close()

	var out []ReportRecord
	for rows.Next() {
		rec, err := scanReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// ListByJob lists report artifacts produced by a specific job.
func (s *ReportStore) ListByJob(ctx context.Context, jobID string) ([]ReportRecord, error) {
	rows, err := s.db.sqlDB.QueryContext(ctx, `
		SELECT id, job_id, project_id, format, output_path, digest_sha256,
		       manifest_sig_present, size_bytes, created_at
		FROM reports
		WHERE job_id = ?
		ORDER BY format ASC
	`, jobID)
	if err != nil {
		return nil, fmt.Errorf("list reports by job: %w", err)
	}
	defer rows.Close()

	var out []ReportRecord
	for rows.Next() {
		rec, err := scanReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// Delete removes a report metadata row.
func (s *ReportStore) Delete(ctx context.Context, id string) error {
	res, err := s.db.sqlDB.ExecContext(ctx, `DELETE FROM reports WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete report: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func scanReport(r rowScanner) (ReportRecord, error) {
	var rec ReportRecord
	var sigInt int
	var createdStr string
	err := r.Scan(
		&rec.ID, &rec.JobID, &rec.ProjectID, &rec.Format, &rec.OutputPath,
		&rec.DigestSHA256, &sigInt, &rec.SizeBytes, &createdStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ReportRecord{}, ErrNotFound
		}
		return ReportRecord{}, fmt.Errorf("scan report: %w", err)
	}
	rec.ManifestSigPresent = sigInt == 1
	rec.CreatedAt, err = parseTimeUTC(createdStr)
	if err != nil {
		return ReportRecord{}, err
	}
	return rec, nil
}

// InstalledSkill tracks a verified local skill pack or built-in Go plugin.
type InstalledSkill struct {
	ID               string    `json:"id"`
	SkillID          string    `json:"skill_id"`
	Version          string    `json:"version"`
	Tier             string    `json:"tier"`
	SourcePath       string    `json:"source_path"`
	ManifestSHA256   string    `json:"manifest_sha256"`
	SigningKeyID     string    `json:"signing_key_id"`
	CapabilitiesJSON string    `json:"capabilities_json"`
	Enabled          bool      `json:"enabled"`
	VerifiedAt       time.Time `json:"verified_at"`
	InstalledAt      time.Time `json:"installed_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// InstalledSkillStore manages installed_skills rows.
type InstalledSkillStore struct {
	db *DB
}

// Create inserts a verified skill entry.
func (s *InstalledSkillStore) Create(ctx context.Context, sk InstalledSkill) error {
	_, err := s.db.sqlDB.ExecContext(ctx, `
		INSERT INTO installed_skills (
			id, skill_id, version, tier, source_path, manifest_sha256, signing_key_id,
			capabilities_json, enabled, verified_at, installed_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		sk.ID, sk.SkillID, sk.Version, sk.Tier, sk.SourcePath, sk.ManifestSHA256,
		sk.SigningKeyID, sk.CapabilitiesJSON, boolToInt(sk.Enabled),
		formatTimeUTC(sk.VerifiedAt), formatTimeUTC(sk.InstalledAt), formatTimeUTC(sk.UpdatedAt),
	)
	if err != nil {
		return fmt.Errorf("insert installed_skill: %w", err)
	}
	return nil
}

// Get retrieves an installed skill row by primary ID.
func (s *InstalledSkillStore) Get(ctx context.Context, id string) (InstalledSkill, error) {
	row := s.db.sqlDB.QueryRowContext(ctx, `
		SELECT id, skill_id, version, tier, source_path, manifest_sha256, signing_key_id,
		       capabilities_json, enabled, verified_at, installed_at, updated_at
		FROM installed_skills
		WHERE id = ?
	`, id)
	return scanInstalledSkill(row)
}

// List returns all installed skills, optionally filtered to enabled-only.
func (s *InstalledSkillStore) List(ctx context.Context, enabledOnly bool) ([]InstalledSkill, error) {
	query := `
		SELECT id, skill_id, version, tier, source_path, manifest_sha256, signing_key_id,
		       capabilities_json, enabled, verified_at, installed_at, updated_at
		FROM installed_skills
	`
	if enabledOnly {
		query += ` WHERE enabled = 1`
	}
	query += ` ORDER BY skill_id ASC, version ASC`

	rows, err := s.db.sqlDB.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("list installed_skills: %w", err)
	}
	defer rows.Close()

	var out []InstalledSkill
	for rows.Next() {
		sk, err := scanInstalledSkill(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, sk)
	}
	return out, rows.Err()
}

// SetEnabled toggles an installed skill's enabled status.
func (s *InstalledSkillStore) SetEnabled(ctx context.Context, id string, enabled bool, updatedAt time.Time) error {
	res, err := s.db.sqlDB.ExecContext(ctx, `
		UPDATE installed_skills
		SET enabled = ?, updated_at = ?
		WHERE id = ?
	`, boolToInt(enabled), formatTimeUTC(updatedAt), id)
	if err != nil {
		return fmt.Errorf("update installed_skill enabled: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// Delete removes an installed skill record.
func (s *InstalledSkillStore) Delete(ctx context.Context, id string) error {
	res, err := s.db.sqlDB.ExecContext(ctx, `DELETE FROM installed_skills WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete installed_skill: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func scanInstalledSkill(r rowScanner) (InstalledSkill, error) {
	var sk InstalledSkill
	var enabledInt int
	var verifiedStr, installedStr, updatedStr string
	err := r.Scan(
		&sk.ID, &sk.SkillID, &sk.Version, &sk.Tier, &sk.SourcePath, &sk.ManifestSHA256,
		&sk.SigningKeyID, &sk.CapabilitiesJSON, &enabledInt,
		&verifiedStr, &installedStr, &updatedStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return InstalledSkill{}, ErrNotFound
		}
		return InstalledSkill{}, fmt.Errorf("scan installed_skill: %w", err)
	}
	sk.Enabled = enabledInt == 1
	sk.VerifiedAt, err = parseTimeUTC(verifiedStr)
	if err != nil {
		return InstalledSkill{}, err
	}
	sk.InstalledAt, err = parseTimeUTC(installedStr)
	if err != nil {
		return InstalledSkill{}, err
	}
	sk.UpdatedAt, err = parseTimeUTC(updatedStr)
	if err != nil {
		return InstalledSkill{}, err
	}
	return sk, nil
}

// AIPolicyProfile stores non-secret static AI directive and anti-nulling rule selections per project.
type AIPolicyProfile struct {
	ID                      string    `json:"id"`
	ProjectID               string    `json:"project_id"`
	Name                    string    `json:"name"`
	RobotsAIPrefEnabled     bool      `json:"robots_aipref_enabled"`
	HTTPContentUsageEnabled bool      `json:"http_content_usage_enabled"`
	WellKnownAIEnabled      bool      `json:"well_known_ai_enabled"`
	TDMRepEnabled           bool      `json:"tdmrep_enabled"`
	IDEIgnoreTargetsJSON    string    `json:"ide_ignore_targets_json"`
	AntiNullingStrict       bool      `json:"anti_nulling_strict"`
	PolicyJSON              string    `json:"policy_json"`
	CreatedAt               time.Time `json:"created_at"`
	UpdatedAt               time.Time `json:"updated_at"`
}

// AIPolicyProfileStore manages ai_policy_profiles rows.
type AIPolicyProfileStore struct {
	db *DB
}

// Create inserts a new AI policy profile.
func (s *AIPolicyProfileStore) Create(ctx context.Context, p AIPolicyProfile) error {
	_, err := s.db.sqlDB.ExecContext(ctx, `
		INSERT INTO ai_policy_profiles (
			id, project_id, name, robots_aipref_enabled, http_content_usage_enabled,
			well_known_ai_enabled, tdmrep_enabled, ide_ignore_targets_json,
			anti_nulling_strict, policy_json, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		p.ID, p.ProjectID, p.Name,
		boolToInt(p.RobotsAIPrefEnabled),
		boolToInt(p.HTTPContentUsageEnabled),
		boolToInt(p.WellKnownAIEnabled),
		boolToInt(p.TDMRepEnabled),
		p.IDEIgnoreTargetsJSON,
		boolToInt(p.AntiNullingStrict),
		p.PolicyJSON,
		formatTimeUTC(p.CreatedAt),
		formatTimeUTC(p.UpdatedAt),
	)
	if err != nil {
		return fmt.Errorf("insert ai_policy_profile: %w", err)
	}
	return nil
}

// Get retrieves an AI policy profile by ID.
func (s *AIPolicyProfileStore) Get(ctx context.Context, id string) (AIPolicyProfile, error) {
	row := s.db.sqlDB.QueryRowContext(ctx, `
		SELECT id, project_id, name, robots_aipref_enabled, http_content_usage_enabled,
		       well_known_ai_enabled, tdmrep_enabled, ide_ignore_targets_json,
		       anti_nulling_strict, policy_json, created_at, updated_at
		FROM ai_policy_profiles
		WHERE id = ?
	`, id)
	return scanAIPolicyProfile(row)
}

// ListByProject returns all AI policy profiles for a project.
func (s *AIPolicyProfileStore) ListByProject(ctx context.Context, projectID string) ([]AIPolicyProfile, error) {
	rows, err := s.db.sqlDB.QueryContext(ctx, `
		SELECT id, project_id, name, robots_aipref_enabled, http_content_usage_enabled,
		       well_known_ai_enabled, tdmrep_enabled, ide_ignore_targets_json,
		       anti_nulling_strict, policy_json, created_at, updated_at
		FROM ai_policy_profiles
		WHERE project_id = ?
		ORDER BY name ASC
	`, projectID)
	if err != nil {
		return nil, fmt.Errorf("list ai_policy_profiles: %w", err)
	}
	defer rows.Close()

	var out []AIPolicyProfile
	for rows.Next() {
		p, err := scanAIPolicyProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// Update modifies an existing AI policy profile.
func (s *AIPolicyProfileStore) Update(ctx context.Context, p AIPolicyProfile) error {
	res, err := s.db.sqlDB.ExecContext(ctx, `
		UPDATE ai_policy_profiles
		SET name = ?, robots_aipref_enabled = ?, http_content_usage_enabled = ?,
		    well_known_ai_enabled = ?, tdmrep_enabled = ?, ide_ignore_targets_json = ?,
		    anti_nulling_strict = ?, policy_json = ?, updated_at = ?
		WHERE id = ?
	`,
		p.Name,
		boolToInt(p.RobotsAIPrefEnabled),
		boolToInt(p.HTTPContentUsageEnabled),
		boolToInt(p.WellKnownAIEnabled),
		boolToInt(p.TDMRepEnabled),
		p.IDEIgnoreTargetsJSON,
		boolToInt(p.AntiNullingStrict),
		p.PolicyJSON,
		formatTimeUTC(p.UpdatedAt),
		p.ID,
	)
	if err != nil {
		return fmt.Errorf("update ai_policy_profile: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

// Delete removes an AI policy profile.
func (s *AIPolicyProfileStore) Delete(ctx context.Context, id string) error {
	res, err := s.db.sqlDB.ExecContext(ctx, `DELETE FROM ai_policy_profiles WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete ai_policy_profile: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func scanAIPolicyProfile(r rowScanner) (AIPolicyProfile, error) {
	var p AIPolicyProfile
	var robots, httpCU, wkAI, tdmrep, strict int
	var createdStr, updatedStr string
	err := r.Scan(
		&p.ID, &p.ProjectID, &p.Name, &robots, &httpCU, &wkAI, &tdmrep,
		&p.IDEIgnoreTargetsJSON, &strict, &p.PolicyJSON, &createdStr, &updatedStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AIPolicyProfile{}, ErrNotFound
		}
		return AIPolicyProfile{}, fmt.Errorf("scan ai_policy_profile: %w", err)
	}
	p.RobotsAIPrefEnabled = robots == 1
	p.HTTPContentUsageEnabled = httpCU == 1
	p.WellKnownAIEnabled = wkAI == 1
	p.TDMRepEnabled = tdmrep == 1
	p.AntiNullingStrict = strict == 1
	p.CreatedAt, err = parseTimeUTC(createdStr)
	if err != nil {
		return AIPolicyProfile{}, err
	}
	p.UpdatedAt, err = parseTimeUTC(updatedStr)
	if err != nil {
		return AIPolicyProfile{}, err
	}
	return p, nil
}

// Preference stores a typed, non-secret local desktop UI/behavior preference.
type Preference struct {
	Key       string    `json:"key"`
	ValueJSON string    `json:"value_json"`
	ValueType string    `json:"value_type"`
	UpdatedAt time.Time `json:"updated_at"`
}

// PreferenceStore manages preferences rows.
type PreferenceStore struct {
	db *DB
}

// Set inserts or updates a typed preference value.
func (s *PreferenceStore) Set(ctx context.Context, pref Preference) error {
	_, err := s.db.sqlDB.ExecContext(ctx, `
		INSERT INTO preferences (key, value_json, value_type, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(key) DO UPDATE SET
			value_json = excluded.value_json,
			value_type = excluded.value_type,
			updated_at = excluded.updated_at
	`, pref.Key, pref.ValueJSON, pref.ValueType, formatTimeUTC(pref.UpdatedAt))
	if err != nil {
		return fmt.Errorf("upsert preference: %w", err)
	}
	return nil
}

// Get retrieves a preference by key.
func (s *PreferenceStore) Get(ctx context.Context, key string) (Preference, error) {
	row := s.db.sqlDB.QueryRowContext(ctx, `
		SELECT key, value_json, value_type, updated_at
		FROM preferences
		WHERE key = ?
	`, key)
	return scanPreference(row)
}

// List returns all stored preferences sorted by key.
func (s *PreferenceStore) List(ctx context.Context) ([]Preference, error) {
	rows, err := s.db.sqlDB.QueryContext(ctx, `
		SELECT key, value_json, value_type, updated_at
		FROM preferences
		ORDER BY key ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list preferences: %w", err)
	}
	defer rows.Close()

	var out []Preference
	for rows.Next() {
		pref, err := scanPreference(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, pref)
	}
	return out, rows.Err()
}

// Delete removes a preference by key.
func (s *PreferenceStore) Delete(ctx context.Context, key string) error {
	res, err := s.db.sqlDB.ExecContext(ctx, `DELETE FROM preferences WHERE key = ?`, key)
	if err != nil {
		return fmt.Errorf("delete preference: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

func scanPreference(r rowScanner) (Preference, error) {
	var p Preference
	var updatedStr string
	err := r.Scan(&p.Key, &p.ValueJSON, &p.ValueType, &updatedStr)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Preference{}, ErrNotFound
		}
		return Preference{}, fmt.Errorf("scan preference: %w", err)
	}
	p.UpdatedAt, err = parseTimeUTC(updatedStr)
	if err != nil {
		return Preference{}, err
	}
	return p, nil
}
