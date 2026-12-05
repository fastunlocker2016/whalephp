package project

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/fastunlocker2016/whalephp/internal/clock"
)

const maxProjectNameRunes = 200

var (
	// ErrNotFound indicates the requested project metadata record does not exist.
	ErrNotFound = errors.New("project not found")
	// ErrInvalidName indicates the supplied project display name failed validation.
	ErrInvalidName = errors.New("invalid project name")
	// ErrInvalidRootPath indicates the supplied source root path is missing or invalid.
	ErrInvalidRootPath = errors.New("invalid project root path")
	// ErrNotDirectory indicates the target source root exists but is not a directory.
	ErrNotDirectory = errors.New("project root path is not a directory")
)

// StackSummary captures read-only framework and Composer markers detected under a project root.
type StackSummary struct {
	Framework        string   `json:"framework"`
	FrameworkVersion string   `json:"framework_version,omitempty"`
	HasComposerJSON  bool     `json:"has_composer_json"`
	HasComposerLock  bool     `json:"has_composer_lock"`
	HasArtisan       bool     `json:"has_artisan"`
	HasPHPFiles      bool     `json:"has_php_files"`
	ComposerName     string   `json:"composer_name,omitempty"`
	PHPConstraint    string   `json:"php_constraint,omitempty"`
	DetectedMarkers  []string `json:"detected_markers,omitempty"`
	Warnings         []string `json:"warnings,omitempty"`
}

// Project represents a WALLPHP project metadata reference.
// WALLPHP never owns or deletes the user's source directory when managing Project records.
type Project struct {
	ID            string       `json:"id"`
	Name          string       `json:"name"`
	RootPath      string       `json:"root_path"`
	DetectedStack string       `json:"detected_stack"`
	PHPConstraint string       `json:"php_constraint"`
	Stack         StackSummary `json:"stack,omitempty"`
	LastScannedAt *time.Time   `json:"last_scanned_at,omitempty"`
	CreatedAt     time.Time    `json:"created_at"`
	UpdatedAt     time.Time    `json:"updated_at"`
}

// ProjectRepository persists project metadata without touching files on disk.
type ProjectRepository interface {
	CreateProject(ctx context.Context, p Project) error
	GetProject(ctx context.Context, id string) (Project, error)
	ListProjects(ctx context.Context) ([]Project, error)
	UpdateProject(ctx context.Context, p Project) error
	DeleteProject(ctx context.Context, id string) error
}

// Service orchestrates project registration, read-only stack detection, and metadata management.
type Service struct {
	repo ProjectRepository
	clk  clock.Clock
	ids  clock.IDGenerator
}

// NewService constructs a Project Service backed by repo.
func NewService(repo ProjectRepository, clk clock.Clock, ids clock.IDGenerator) *Service {
	if clk == nil {
		clk = clock.SystemClock{}
	}
	if ids == nil {
		ids = clock.CryptoIDGenerator{}
	}
	return &Service{
		repo: repo,
		clk:  clk,
		ids:  ids,
	}
}

// AddProject validates an existing directory, canonicalizes its root path,
// detects PHP/Composer/framework markers read-only, and persists project metadata.
func (s *Service) AddProject(ctx context.Context, name, rootPath string) (Project, error) {
	canonicalRoot, err := validateAndCanonicalizeRoot(rootPath)
	if err != nil {
		return Project{}, err
	}

	resolvedName := strings.TrimSpace(name)
	if resolvedName == "" {
		resolvedName = sanitizeDerivedName(filepath.Base(canonicalRoot))
	}
	resolvedName, err = validateProjectName(resolvedName)
	if err != nil {
		return Project{}, err
	}

	summary, err := DetectStack(canonicalRoot)
	if err != nil {
		return Project{}, fmt.Errorf("detect project stack: %w", err)
	}

	id, err := s.ids.NewID("proj")
	if err != nil {
		return Project{}, fmt.Errorf("generate project id: %w", err)
	}

	now := s.clk.Now().UTC()
	p := Project{
		ID:            id,
		Name:          resolvedName,
		RootPath:      canonicalRoot,
		DetectedStack: summary.Framework,
		PHPConstraint: summary.PHPConstraint,
		Stack:         summary,
		CreatedAt:     now,
		UpdatedAt:     now,
	}

	if err := s.repo.CreateProject(ctx, p); err != nil {
		return Project{}, fmt.Errorf("persist project: %w", err)
	}
	return p, nil
}

// ListProjects returns all registered project references.
func (s *Service) ListProjects(ctx context.Context) ([]Project, error) {
	projects, err := s.repo.ListProjects(ctx)
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	return projects, nil
}

// GetProject returns a single project reference by ID.
func (s *Service) GetProject(ctx context.Context, id string) (Project, error) {
	if strings.TrimSpace(id) == "" {
		return Project{}, ErrNotFound
	}
	p, err := s.repo.GetProject(ctx, id)
	if err != nil {
		return Project{}, err
	}
	return p, nil
}

// RenameProject updates the display name of an existing project metadata record.
func (s *Service) RenameProject(ctx context.Context, id, newName string) (Project, error) {
	if strings.TrimSpace(id) == "" {
		return Project{}, ErrNotFound
	}
	validatedName, err := validateProjectName(newName)
	if err != nil {
		return Project{}, err
	}

	p, err := s.repo.GetProject(ctx, id)
	if err != nil {
		return Project{}, err
	}
	p.Name = validatedName
	p.UpdatedAt = s.clk.Now().UTC()

	if err := s.repo.UpdateProject(ctx, p); err != nil {
		return Project{}, fmt.Errorf("update project name: %w", err)
	}
	return p, nil
}

// MarkScanned records the timestamp of the most recent completed inspection scan.
func (s *Service) MarkScanned(ctx context.Context, id string, scannedAt time.Time) (Project, error) {
	if strings.TrimSpace(id) == "" {
		return Project{}, ErrNotFound
	}
	p, err := s.repo.GetProject(ctx, id)
	if err != nil {
		return Project{}, err
	}
	ts := scannedAt.UTC()
	p.LastScannedAt = &ts
	p.UpdatedAt = s.clk.Now().UTC()

	if err := s.repo.UpdateProject(ctx, p); err != nil {
		return Project{}, fmt.Errorf("update project last scanned timestamp: %w", err)
	}
	return p, nil
}

// RemoveProject deletes ONLY the project metadata row from the repository.
// It NEVER modifies or deletes any files or directories in the project's source root.
func (s *Service) RemoveProject(ctx context.Context, id string) error {
	if strings.TrimSpace(id) == "" {
		return ErrNotFound
	}
	return s.repo.DeleteProject(ctx, id)
}

func validateAndCanonicalizeRoot(rootPath string) (string, error) {
	if strings.TrimSpace(rootPath) == "" || strings.ContainsRune(rootPath, '\x00') {
		return "", ErrInvalidRootPath
	}

	absPath, err := filepath.Abs(rootPath)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRootPath, err)
	}

	resolvedPath, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRootPath, err)
	}

	info, err := os.Stat(resolvedPath)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRootPath, err)
	}
	if !info.IsDir() {
		return "", ErrNotDirectory
	}
	return resolvedPath, nil
}

func validateProjectName(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: name must not be empty", ErrInvalidName)
	}
	count := 0
	for _, r := range trimmed {
		if r == '\x00' || unicode.IsControl(r) {
			return "", fmt.Errorf("%w: control characters are not permitted", ErrInvalidName)
		}
		count++
		if count > maxProjectNameRunes {
			return "", fmt.Errorf("%w: exceeds %d characters", ErrInvalidName, maxProjectNameRunes)
		}
	}
	return trimmed, nil
}

func sanitizeDerivedName(base string) string {
	var b strings.Builder
	count := 0
	for _, r := range strings.TrimSpace(base) {
		if r == '\x00' || unicode.IsControl(r) {
			continue
		}
		if count >= maxProjectNameRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	if b.Len() == 0 {
		return "project"
	}
	return b.String()
}
