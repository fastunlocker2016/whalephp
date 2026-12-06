package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	mysqldrv "github.com/go-sql-driver/mysql"
)

const mysqlErrDuplicateEntry = 1062

// DB wraps a MySQL 8.x *sql.DB connection pool for the WALLPHP Owner API.
type DB struct {
	sqlDB *sql.DB
}

// Open validates dsn, configures connection pooling and UTC parseTime enforcement,
// and pings MySQL 8.x fail-closed.
func Open(ctx context.Context, dsn string) (*DB, error) {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return nil, errors.New("mysql: WALLPHP_MYSQL_DSN is empty")
	}
	cfg, err := mysqldrv.ParseDSN(trimmed)
	if err != nil {
		return nil, fmt.Errorf("mysql: invalid DSN: %w", err)
	}
	cfg.ParseTime = true
	cfg.Loc = time.UTC
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.ReadTimeout == 0 {
		cfg.ReadTimeout = 10 * time.Second
	}
	if cfg.WriteTimeout == 0 {
		cfg.WriteTimeout = 10 * time.Second
	}

	sqlDB, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		return nil, fmt.Errorf("mysql: open pool: %w", err)
	}
	sqlDB.SetMaxOpenConns(25)
	sqlDB.SetMaxIdleConns(10)
	sqlDB.SetConnMaxLifetime(15 * time.Minute)
	sqlDB.SetConnMaxIdleTime(5 * time.Minute)

	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := sqlDB.PingContext(pingCtx); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("mysql: ping failed: %w", err)
	}
	return &DB{sqlDB: sqlDB}, nil
}

// NewFromSQLDB wraps an existing *sql.DB (used by unit tests with custom sql/driver stubs).
func NewFromSQLDB(sqlDB *sql.DB) (*DB, error) {
	if sqlDB == nil {
		return nil, errors.New("mysql: sqlDB is nil")
	}
	return &DB{sqlDB: sqlDB}, nil
}

// Close closes the underlying connection pool.
func (db *DB) Close() error {
	if db == nil || db.sqlDB == nil {
		return nil
	}
	return db.sqlDB.Close()
}

// SQL returns the raw *sql.DB handle.
func (db *DB) SQL() *sql.DB {
	return db.sqlDB
}

// Licensing returns a MySQL 8.x backed licensing.Store implementation.
func (db *DB) Licensing() *LicensingStore {
	return NewLicensingStore(db.sqlDB)
}

// Webhooks returns a MySQL 8.x backed billing.EventStore implementation.
func (db *DB) Webhooks() *WebhookEventStore {
	return NewWebhookEventStore(db.sqlDB)
}

func isDuplicateKeyError(err error) bool {
	if err == nil {
		return false
	}
	var mysqlErr *mysqldrv.MySQLError
	if errors.As(err, &mysqlErr) && mysqlErr.Number == mysqlErrDuplicateEntry {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "duplicate entry") || strings.Contains(lower, "error 1062")
}
