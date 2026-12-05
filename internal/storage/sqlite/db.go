package sqlite

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

var (
	// ErrNotFound indicates a requested record does not exist in SQLite.
	ErrNotFound = errors.New("sqlite record not found")
	// ErrMigrationChecksumMismatch indicates an applied migration file was modified after release.
	ErrMigrationChecksumMismatch = errors.New("sqlite migration checksum mismatch")
	// ErrInvalidDBPath indicates an empty or unsafe database path.
	ErrInvalidDBPath = errors.New("invalid sqlite database path")
)

// MigrationRecord represents one applied row from schema_migrations.
type MigrationRecord struct {
	Version        string    `json:"version"`
	Name           string    `json:"name"`
	ChecksumSHA256 string    `json:"checksum_sha256"`
	AppliedAt      time.Time `json:"applied_at"`
}

// DB wraps a local WALLPHP SQLite database handle with versioned migrations and repositories.
type DB struct {
	sqlDB *sql.DB
	clk   clock.Clock
	path  string
}

// Open opens (or creates) a local SQLite database using pure-Go modernc.org/sqlite,
// enforces foreign keys, WAL mode, busy_timeout, and applies embedded versioned migrations.
func Open(dbPath string) (*DB, error) {
	return OpenWithClock(dbPath, clock.SystemClock{})
}

// OpenWithClock opens the SQLite database using an injected clock for deterministic tests.
func OpenWithClock(dbPath string, clk clock.Clock) (*DB, error) {
	if strings.TrimSpace(dbPath) == "" || strings.ContainsRune(dbPath, '\x00') {
		return nil, ErrInvalidDBPath
	}
	if clk == nil {
		clk = clock.SystemClock{}
	}

	isMemory := dbPath == ":memory:" || strings.HasPrefix(dbPath, "file::memory:")
	if !isMemory && !strings.HasPrefix(dbPath, "file:") {
		dir := filepath.Dir(dbPath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("create sqlite directory: %w", err)
			}
		}
	}

	sqlDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	// Single open connection guarantees per-connection PRAGMAs stay active
	// (critical for :memory: databases and deterministic desktop WAL serialization).
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	if err := configurePragmas(ctx, sqlDB, isMemory); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}

	wrapper := &DB{
		sqlDB: sqlDB,
		clk:   clk,
		path:  dbPath,
	}

	if err := wrapper.applyMigrations(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, err
	}

	return wrapper, nil
}

func configurePragmas(ctx context.Context, sqlDB *sql.DB, isMemory bool) error {
	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
	}
	for _, stmt := range pragmas {
		if _, err := sqlDB.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("apply %q: %w", stmt, err)
		}
	}

	var fkEnabled int
	if err := sqlDB.QueryRowContext(ctx, "PRAGMA foreign_keys;").Scan(&fkEnabled); err != nil {
		return fmt.Errorf("verify foreign_keys pragma: %w", err)
	}
	if fkEnabled != 1 {
		return errors.New("sqlite foreign_keys pragma did not activate")
	}

	if !isMemory {
		var mode string
		if err := sqlDB.QueryRowContext(ctx, "PRAGMA journal_mode;").Scan(&mode); err != nil {
			return fmt.Errorf("verify journal_mode pragma: %w", err)
		}
		if !strings.EqualFold(mode, "wal") {
			return fmt.Errorf("sqlite journal_mode expected wal, got %q", mode)
		}
	}
	return nil
}

func (db *DB) applyMigrations(ctx context.Context) error {
	if _, err := db.sqlDB.ExecContext(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version TEXT PRIMARY KEY,
			name TEXT NOT NULL,
			checksum_sha256 TEXT NOT NULL,
			applied_at TEXT NOT NULL
		);
	`); err != nil {
		return fmt.Errorf("ensure schema_migrations table: %w", err)
	}

	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("read embedded sqlite migrations: %w", err)
	}

	var sqlFiles []string
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		sqlFiles = append(sqlFiles, entry.Name())
	}
	sort.Strings(sqlFiles)

	applied := make(map[string]string)
	rows, err := db.sqlDB.QueryContext(ctx, `SELECT version, checksum_sha256 FROM schema_migrations`)
	if err != nil {
		return fmt.Errorf("query applied migrations: %w", err)
	}
	for rows.Next() {
		var version, checksum string
		if err := rows.Scan(&version, &checksum); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan applied migration: %w", err)
		}
		applied[version] = checksum
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate applied migrations: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close applied migrations rows: %w", err)
	}

	for _, filename := range sqlFiles {
		version, name := parseMigrationFilename(filename)
		content, err := fs.ReadFile(migrationsFS, "migrations/"+filename)
		if err != nil {
			return fmt.Errorf("read migration %s: %w", filename, err)
		}
		sum := sha256.Sum256(content)
		checksum := hex.EncodeToString(sum[:])

		if existingSum, ok := applied[version]; ok {
			if existingSum != checksum {
				return fmt.Errorf("%w: version %s expected %s, stored %s", ErrMigrationChecksumMismatch, version, checksum, existingSum)
			}
			continue
		}

		if _, err := db.sqlDB.ExecContext(ctx, "PRAGMA synchronous = FULL;"); err != nil {
			return fmt.Errorf("set synchronous FULL for migration %s: %w", version, err)
		}

		tx, err := db.sqlDB.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("begin migration tx %s: %w", version, err)
		}
		if _, err := tx.ExecContext(ctx, string(content)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("execute migration %s: %w", filename, err)
		}
		if _, err := tx.ExecContext(
			ctx,
			`INSERT INTO schema_migrations (version, name, checksum_sha256, applied_at) VALUES (?, ?, ?, ?)`,
			version,
			name,
			checksum,
			formatTimeUTC(db.clk.Now()),
		); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("record migration %s: %w", filename, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("commit migration %s: %w", filename, err)
		}

		if _, err := db.sqlDB.ExecContext(ctx, "PRAGMA synchronous = NORMAL;"); err != nil {
			return fmt.Errorf("restore synchronous NORMAL after migration %s: %w", version, err)
		}
	}

	return nil
}

func parseMigrationFilename(filename string) (version, name string) {
	trimmed := strings.TrimSuffix(filename, ".sql")
	idx := strings.IndexByte(trimmed, '_')
	if idx <= 0 {
		return trimmed, trimmed
	}
	return trimmed[:idx], trimmed[idx+1:]
}

// Close closes the underlying SQLite connection.
func (db *DB) Close() error {
	if db == nil || db.sqlDB == nil {
		return nil
	}
	return db.sqlDB.Close()
}

// SQL exposes the underlying *sql.DB handle for diagnostic or low-level inspection.
func (db *DB) SQL() *sql.DB {
	return db.sqlDB
}

// IntegrityCheck runs PRAGMA integrity_check and fails if SQLite reports any corruption.
func (db *DB) IntegrityCheck(ctx context.Context) error {
	var result string
	if err := db.sqlDB.QueryRowContext(ctx, "PRAGMA integrity_check;").Scan(&result); err != nil {
		return fmt.Errorf("run integrity_check: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(result), "ok") {
		return fmt.Errorf("sqlite integrity check failed: %s", result)
	}
	return nil
}

// AppliedMigrations lists all migrations recorded in schema_migrations in version order.
func (db *DB) AppliedMigrations(ctx context.Context) ([]MigrationRecord, error) {
	rows, err := db.sqlDB.QueryContext(ctx, `
		SELECT version, name, checksum_sha256, applied_at
		FROM schema_migrations
		ORDER BY version ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list schema_migrations: %w", err)
	}
	defer rows.Close()

	var out []MigrationRecord
	for rows.Next() {
		var rec MigrationRecord
		var appliedStr string
		if err := rows.Scan(&rec.Version, &rec.Name, &rec.ChecksumSHA256, &appliedStr); err != nil {
			return nil, fmt.Errorf("scan schema_migration: %w", err)
		}
		t, err := parseTimeUTC(appliedStr)
		if err != nil {
			return nil, fmt.Errorf("parse applied_at for migration %s: %w", rec.Version, err)
		}
		rec.AppliedAt = t
		out = append(out, rec)
	}
	return out, rows.Err()
}

// Projects returns the SQLite-backed project.ProjectRepository implementation.
func (db *DB) Projects() *ProjectStore {
	return &ProjectStore{db: db}
}

// ScanProfiles returns the SQLite-backed scan_profiles repository.
func (db *DB) ScanProfiles() *ScanProfileStore {
	return &ScanProfileStore{db: db}
}

// Jobs returns the SQLite-backed jobs.Repository implementation.
func (db *DB) Jobs() *JobStore {
	return &JobStore{db: db}
}

// Reports returns the SQLite-backed reports repository.
func (db *DB) Reports() *ReportStore {
	return &ReportStore{db: db}
}

// InstalledSkills returns the SQLite-backed installed_skills repository.
func (db *DB) InstalledSkills() *InstalledSkillStore {
	return &InstalledSkillStore{db: db}
}

// AIPolicyProfiles returns the SQLite-backed ai_policy_profiles repository.
func (db *DB) AIPolicyProfiles() *AIPolicyProfileStore {
	return &AIPolicyProfileStore{db: db}
}

// Preferences returns the SQLite-backed preferences repository.
func (db *DB) Preferences() *PreferenceStore {
	return &PreferenceStore{db: db}
}

func formatTimeUTC(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

func formatNullableTimeUTC(t *time.Time) sql.NullString {
	if t == nil {
		return sql.NullString{}
	}
	return sql.NullString{String: formatTimeUTC(*t), Valid: true}
}

func parseTimeUTC(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func parseNullableTimeUTC(ns sql.NullString) (*time.Time, error) {
	if !ns.Valid || ns.String == "" {
		return nil, nil
	}
	t, err := parseTimeUTC(ns.String)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

func nullString(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (db *DB) withImmediateTx(ctx context.Context, fn func(conn *sql.Conn) error) error {
	conn, err := db.sqlDB.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire sqlite conn: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE;"); err != nil {
		return fmt.Errorf("begin immediate tx: %w", err)
	}

	if err := fn(conn); err != nil {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK;")
		return err
	}

	if _, err := conn.ExecContext(ctx, "COMMIT;"); err != nil {
		_, _ = conn.ExecContext(context.WithoutCancel(ctx), "ROLLBACK;")
		return fmt.Errorf("commit immediate tx: %w", err)
	}
	return nil
}
