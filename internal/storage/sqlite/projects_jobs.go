package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/fastunlocker2016/whalephp/internal/jobs"
	"github.com/fastunlocker2016/whalephp/internal/project"
)

var (
	_ project.ProjectRepository = (*ProjectStore)(nil)
	_ jobs.Repository           = (*JobStore)(nil)
)

// ProjectStore implements project.ProjectRepository against local SQLite.
type ProjectStore struct {
	db *DB
}

// CreateProject inserts a new project metadata record.
func (s *ProjectStore) CreateProject(ctx context.Context, p project.Project) error {
	_, err := s.db.sqlDB.ExecContext(ctx, `
		INSERT INTO projects (
			id, name, root_path, detected_stack, php_constraint, last_scanned_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`,
		p.ID,
		p.Name,
		p.RootPath,
		p.DetectedStack,
		p.PHPConstraint,
		formatNullableTimeUTC(p.LastScannedAt),
		formatTimeUTC(p.CreatedAt),
		formatTimeUTC(p.UpdatedAt),
	)
	if err != nil {
		return fmt.Errorf("insert project: %w", err)
	}
	return nil
}

// GetProject loads a project metadata record by ID.
func (s *ProjectStore) GetProject(ctx context.Context, id string) (project.Project, error) {
	row := s.db.sqlDB.QueryRowContext(ctx, `
		SELECT id, name, root_path, detected_stack, php_constraint, last_scanned_at, created_at, updated_at
		FROM projects
		WHERE id = ?
	`, id)
	return scanProject(row)
}

// ListProjects returns all registered projects ordered by most recently updated.
func (s *ProjectStore) ListProjects(ctx context.Context) ([]project.Project, error) {
	rows, err := s.db.sqlDB.QueryContext(ctx, `
		SELECT id, name, root_path, detected_stack, php_constraint, last_scanned_at, created_at, updated_at
		FROM projects
		ORDER BY updated_at DESC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	defer rows.Close()

	var out []project.Project
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpdateProject persists changes to an existing project metadata record.
func (s *ProjectStore) UpdateProject(ctx context.Context, p project.Project) error {
	res, err := s.db.sqlDB.ExecContext(ctx, `
		UPDATE projects
		SET name = ?, root_path = ?, detected_stack = ?, php_constraint = ?, last_scanned_at = ?, updated_at = ?
		WHERE id = ?
	`,
		p.Name,
		p.RootPath,
		p.DetectedStack,
		p.PHPConstraint,
		formatNullableTimeUTC(p.LastScannedAt),
		formatTimeUTC(p.UpdatedAt),
		p.ID,
	)
	if err != nil {
		return fmt.Errorf("update project: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("check updated project rows: %w", err)
	}
	if affected == 0 {
		return project.ErrNotFound
	}
	return nil
}

// DeleteProject removes ONLY the metadata row (never touches filesystem source files).
func (s *ProjectStore) DeleteProject(ctx context.Context, id string) error {
	res, err := s.db.sqlDB.ExecContext(ctx, `DELETE FROM projects WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete project: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("check deleted project rows: %w", err)
	}
	if affected == 0 {
		return project.ErrNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanProject(r rowScanner) (project.Project, error) {
	var p project.Project
	var lastScanned sql.NullString
	var createdStr, updatedStr string

	err := r.Scan(
		&p.ID,
		&p.Name,
		&p.RootPath,
		&p.DetectedStack,
		&p.PHPConstraint,
		&lastScanned,
		&createdStr,
		&updatedStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return project.Project{}, project.ErrNotFound
		}
		return project.Project{}, fmt.Errorf("scan project: %w", err)
	}
	p.LastScannedAt, err = parseNullableTimeUTC(lastScanned)
	if err != nil {
		return project.Project{}, fmt.Errorf("parse project last_scanned_at: %w", err)
	}
	p.CreatedAt, err = parseTimeUTC(createdStr)
	if err != nil {
		return project.Project{}, fmt.Errorf("parse project created_at: %w", err)
	}
	p.UpdatedAt, err = parseTimeUTC(updatedStr)
	if err != nil {
		return project.Project{}, fmt.Errorf("parse project updated_at: %w", err)
	}
	return p, nil
}

// JobStore implements jobs.Repository against local SQLite using BEGIN IMMEDIATE transactions.
type JobStore struct {
	db *DB
}

// CreateJob inserts a job row and its initial event atomically in one transaction.
func (s *JobStore) CreateJob(ctx context.Context, j jobs.Job, initialEvent jobs.JobEvent) error {
	return s.db.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if _, err := conn.ExecContext(ctx, `
			INSERT INTO jobs (
				id, project_id, profile_id, job_type, status, started_at, finished_at,
				source_digest_sha256, output_digest_sha256, error_code, error_summary,
				created_at, updated_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		`,
			j.ID,
			j.ProjectID,
			nullString(j.ProfileID),
			j.JobType,
			string(j.Status),
			formatNullableTimeUTC(j.StartedAt),
			formatNullableTimeUTC(j.FinishedAt),
			nullString(j.SourceDigestSHA256),
			nullString(j.OutputDigestSHA256),
			nullString(j.ErrorCode),
			nullString(j.ErrorSummary),
			formatTimeUTC(j.CreatedAt),
			formatTimeUTC(j.UpdatedAt),
		); err != nil {
			return fmt.Errorf("insert job: %w", err)
		}

		if _, err := conn.ExecContext(ctx, `
			INSERT INTO job_events (
				job_id, seq, stage, level, message, metadata_json, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?)
		`,
			initialEvent.JobID,
			initialEvent.Seq,
			initialEvent.Stage,
			string(initialEvent.Level),
			initialEvent.Message,
			nullString(initialEvent.MetadataJSON),
			formatTimeUTC(initialEvent.CreatedAt),
		); err != nil {
			return fmt.Errorf("insert initial job event: %w", err)
		}
		return nil
	})
}

// GetJob loads a single job by ID.
func (s *JobStore) GetJob(ctx context.Context, id string) (jobs.Job, error) {
	row := s.db.sqlDB.QueryRowContext(ctx, `
		SELECT id, project_id, profile_id, job_type, status, started_at, finished_at,
		       source_digest_sha256, output_digest_sha256, error_code, error_summary,
		       created_at, updated_at
		FROM jobs
		WHERE id = ?
	`, id)
	return scanJob(row)
}

// ListJobs lists jobs ordered newest-first, optionally filtered by projectID and bounded by limit.
func (s *JobStore) ListJobs(ctx context.Context, projectID string, limit int) ([]jobs.Job, error) {
	if limit <= 0 {
		limit = 100
	}
	var rows *sql.Rows
	var err error
	if projectID != "" {
		rows, err = s.db.sqlDB.QueryContext(ctx, `
			SELECT id, project_id, profile_id, job_type, status, started_at, finished_at,
			       source_digest_sha256, output_digest_sha256, error_code, error_summary,
			       created_at, updated_at
			FROM jobs
			WHERE project_id = ?
			ORDER BY created_at DESC, id ASC
			LIMIT ?
		`, projectID, limit)
	} else {
		rows, err = s.db.sqlDB.QueryContext(ctx, `
			SELECT id, project_id, profile_id, job_type, status, started_at, finished_at,
			       source_digest_sha256, output_digest_sha256, error_code, error_summary,
			       created_at, updated_at
			FROM jobs
			ORDER BY created_at DESC, id ASC
			LIMIT ?
		`, limit)
	}
	if err != nil {
		return nil, fmt.Errorf("list jobs: %w", err)
	}
	defer rows.Close()

	var out []jobs.Job
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// TransitionJob atomically updates a job's state and appends its transition event inside BEGIN IMMEDIATE.
func (s *JobStore) TransitionJob(ctx context.Context, j jobs.Job, event jobs.JobEvent) error {
	return s.db.withImmediateTx(ctx, func(conn *sql.Conn) error {
		res, err := conn.ExecContext(ctx, `
			UPDATE jobs
			SET status = ?, started_at = ?, finished_at = ?, source_digest_sha256 = ?,
			    output_digest_sha256 = ?, error_code = ?, error_summary = ?, updated_at = ?
			WHERE id = ?
		`,
			string(j.Status),
			formatNullableTimeUTC(j.StartedAt),
			formatNullableTimeUTC(j.FinishedAt),
			nullString(j.SourceDigestSHA256),
			nullString(j.OutputDigestSHA256),
			nullString(j.ErrorCode),
			nullString(j.ErrorSummary),
			formatTimeUTC(j.UpdatedAt),
			j.ID,
		)
		if err != nil {
			return fmt.Errorf("update job transition: %w", err)
		}
		affected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("check updated job rows: %w", err)
		}
		if affected == 0 {
			return jobs.ErrNotFound
		}

		if _, err := conn.ExecContext(ctx, `
			INSERT INTO job_events (
				job_id, seq, stage, level, message, metadata_json, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?)
		`,
			event.JobID,
			event.Seq,
			event.Stage,
			string(event.Level),
			event.Message,
			nullString(event.MetadataJSON),
			formatTimeUTC(event.CreatedAt),
		); err != nil {
			return fmt.Errorf("insert job transition event: %w", err)
		}
		return nil
	})
}

// AppendEvent inserts a single ordered event row for an existing job.
func (s *JobStore) AppendEvent(ctx context.Context, event jobs.JobEvent) error {
	_, err := s.db.sqlDB.ExecContext(ctx, `
		INSERT INTO job_events (
			job_id, seq, stage, level, message, metadata_json, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?)
	`,
		event.JobID,
		event.Seq,
		event.Stage,
		string(event.Level),
		event.Message,
		nullString(event.MetadataJSON),
		formatTimeUTC(event.CreatedAt),
	)
	if err != nil {
		return fmt.Errorf("insert job event: %w", err)
	}
	return nil
}

// ListEvents returns all events for a job in ascending sequence order.
func (s *JobStore) ListEvents(ctx context.Context, jobID string) ([]jobs.JobEvent, error) {
	rows, err := s.db.sqlDB.QueryContext(ctx, `
		SELECT id, job_id, seq, stage, level, message, metadata_json, created_at
		FROM job_events
		WHERE job_id = ?
		ORDER BY seq ASC
	`, jobID)
	if err != nil {
		return nil, fmt.Errorf("list job events: %w", err)
	}
	defer rows.Close()

	var out []jobs.JobEvent
	for rows.Next() {
		var ev jobs.JobEvent
		var levelStr, createdStr string
		var meta sql.NullString
		if err := rows.Scan(&ev.ID, &ev.JobID, &ev.Seq, &ev.Stage, &levelStr, &ev.Message, &meta, &createdStr); err != nil {
			return nil, fmt.Errorf("scan job event: %w", err)
		}
		ev.Level = jobs.EventLevel(levelStr)
		ev.MetadataJSON = meta.String
		ev.CreatedAt, err = parseTimeUTC(createdStr)
		if err != nil {
			return nil, fmt.Errorf("parse job_event created_at: %w", err)
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

func scanJob(r rowScanner) (jobs.Job, error) {
	var j jobs.Job
	var profileID, startedAt, finishedAt, srcDigest, outDigest, errCode, errSummary sql.NullString
	var statusStr, createdStr, updatedStr string

	err := r.Scan(
		&j.ID,
		&j.ProjectID,
		&profileID,
		&j.JobType,
		&statusStr,
		&startedAt,
		&finishedAt,
		&srcDigest,
		&outDigest,
		&errCode,
		&errSummary,
		&createdStr,
		&updatedStr,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return jobs.Job{}, jobs.ErrNotFound
		}
		return jobs.Job{}, fmt.Errorf("scan job: %w", err)
	}
	j.ProfileID = profileID.String
	j.Status = jobs.Status(statusStr)
	j.SourceDigestSHA256 = srcDigest.String
	j.OutputDigestSHA256 = outDigest.String
	j.ErrorCode = errCode.String
	j.ErrorSummary = errSummary.String

	j.StartedAt, err = parseNullableTimeUTC(startedAt)
	if err != nil {
		return jobs.Job{}, fmt.Errorf("parse job started_at: %w", err)
	}
	j.FinishedAt, err = parseNullableTimeUTC(finishedAt)
	if err != nil {
		return jobs.Job{}, fmt.Errorf("parse job finished_at: %w", err)
	}
	j.CreatedAt, err = parseTimeUTC(createdStr)
	if err != nil {
		return jobs.Job{}, fmt.Errorf("parse job created_at: %w", err)
	}
	j.UpdatedAt, err = parseTimeUTC(updatedStr)
	if err != nil {
		return jobs.Job{}, fmt.Errorf("parse job updated_at: %w", err)
	}
	return j, nil
}
