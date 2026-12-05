package config

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

// ScanLimits bounds filesystem inspection to protect against deep trees,
// oversized files, and resource exhaustion.
type ScanLimits struct {
	MaxFiles       int           `json:"max_files"`
	MaxFileBytes   int64         `json:"max_file_bytes"`
	MaxTotalBytes  int64         `json:"max_total_bytes"`
	MaxDepth       int           `json:"max_depth"`
	MaxPathLength  int           `json:"max_path_length"`
	Timeout        time.Duration `json:"timeout"`
	ExcludeDirs    []string      `json:"exclude_dirs"`
	FollowSymlinks bool          `json:"follow_symlinks"`
}

// DesktopConfig stores typed, non-secret local desktop configuration.
type DesktopConfig struct {
	DataDir           string     `json:"data_dir"`
	SQLitePath        string     `json:"sqlite_path"`
	ReportsDir        string     `json:"reports_dir"`
	SkillsDir         string     `json:"skills_dir"`
	DefaultPHPPath    string     `json:"default_php_path"`
	LocalFirstOnly    bool       `json:"local_first_only"`
	BlockAIEgress     bool       `json:"block_ai_egress"`
	OwnerAPIBaseURL   string     `json:"owner_api_base_url"`
	DefaultScanLimits ScanLimits `json:"default_scan_limits"`
}

// DefaultScanLimits returns conservative bounded scanner defaults.
func DefaultScanLimits() ScanLimits {
	return ScanLimits{
		MaxFiles:       25000,
		MaxFileBytes:   10 * 1024 * 1024,  // 10 MiB per file
		MaxTotalBytes:  512 * 1024 * 1024, // 512 MiB aggregate
		MaxDepth:       32,
		MaxPathLength:  512,
		Timeout:        60 * time.Second,
		ExcludeDirs:    []string{".git", "vendor", "node_modules", "storage/framework/cache", "storage/logs"},
		FollowSymlinks: false,
	}
}

// DefaultDesktopConfig builds safe, local-first desktop defaults under dataDir.
func DefaultDesktopConfig(dataDir string) DesktopConfig {
	if dataDir == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			dataDir = ".wallphp"
		} else {
			dataDir = filepath.Join(home, ".wallphp")
		}
	}
	return DesktopConfig{
		DataDir:           dataDir,
		SQLitePath:        filepath.Join(dataDir, "wallphp.db"),
		ReportsDir:        filepath.Join(dataDir, "reports"),
		SkillsDir:         filepath.Join(dataDir, "skills"),
		DefaultPHPPath:    "php",
		LocalFirstOnly:    true,
		BlockAIEgress:     true,
		OwnerAPIBaseURL:   "",
		DefaultScanLimits: DefaultScanLimits(),
	}
}

// Validate enforces positive scan bounds and rejects unsafe symlink defaults.
func (l ScanLimits) Validate() error {
	if l.MaxFiles <= 0 {
		return errors.New("scan limits: max_files must be > 0")
	}
	if l.MaxFileBytes <= 0 {
		return errors.New("scan limits: max_file_bytes must be > 0")
	}
	if l.MaxTotalBytes <= 0 {
		return errors.New("scan limits: max_total_bytes must be > 0")
	}
	if l.MaxDepth <= 0 {
		return errors.New("scan limits: max_depth must be > 0")
	}
	if l.MaxPathLength <= 0 {
		return errors.New("scan limits: max_path_length must be > 0")
	}
	if l.Timeout <= 0 {
		return errors.New("scan limits: timeout must be > 0")
	}
	if l.FollowSymlinks {
		return errors.New("scan limits: following symlinks is prohibited by security invariant")
	}
	return nil
}

// OwnerAPIConfig holds non-secret runtime settings for cmd/wallphp-api.
// Secrets (webhook secrets, signing keys, DSN credentials) are read from env or
// KMS/secret-store providers at runtime and never serialized to disk or logs.
type OwnerAPIConfig struct {
	ListenAddr         string
	ReadTimeout        time.Duration
	WriteTimeout       time.Duration
	IdleTimeout        time.Duration
	MaxBodyBytes       int64
	RateLimitPerMinute int
	WebhookTolerance   time.Duration
}

// DefaultOwnerAPIConfig returns hardened defaults for the Go Owner API.
func DefaultOwnerAPIConfig() OwnerAPIConfig {
	return OwnerAPIConfig{
		ListenAddr:         "127.0.0.1:8090",
		ReadTimeout:        10 * time.Second,
		WriteTimeout:       15 * time.Second,
		IdleTimeout:        60 * time.Second,
		MaxBodyBytes:       1 * 1024 * 1024, // 1 MiB
		RateLimitPerMinute: 120,
		WebhookTolerance:   5 * time.Minute,
	}
}
