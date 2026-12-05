package project_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/project"
)

type memRepo struct {
	items map[string]project.Project
	order []string
}

func newMemRepo() *memRepo {
	return &memRepo{items: make(map[string]project.Project)}
}

func (m *memRepo) CreateProject(_ context.Context, p project.Project) error {
	m.items[p.ID] = p
	m.order = append(m.order, p.ID)
	return nil
}

func (m *memRepo) GetProject(_ context.Context, id string) (project.Project, error) {
	p, ok := m.items[id]
	if !ok {
		return project.Project{}, project.ErrNotFound
	}
	return p, nil
}

func (m *memRepo) ListProjects(_ context.Context) ([]project.Project, error) {
	out := make([]project.Project, 0, len(m.order))
	for _, id := range m.order {
		if p, ok := m.items[id]; ok {
			out = append(out, p)
		}
	}
	return out, nil
}

func (m *memRepo) UpdateProject(_ context.Context, p project.Project) error {
	if _, ok := m.items[p.ID]; !ok {
		return project.ErrNotFound
	}
	m.items[p.ID] = p
	return nil
}

func (m *memRepo) DeleteProject(_ context.Context, id string) error {
	if _, ok := m.items[id]; !ok {
		return project.ErrNotFound
	}
	delete(m.items, id)
	return nil
}

type seqIDGen struct {
	n int
}

func (g *seqIDGen) NewID(prefix string) (string, error) {
	g.n++
	return prefix + "_0000000000000000000000000000000" + string(rune('0'+g.n)), nil
}

func TestServiceLifecycleAndLaravelDetection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	root := t.TempDir()
	composerJSON := `{"name":"acme/shop","require":{"php":"^8.3","laravel/framework":"^11.0"}}`
	if err := os.WriteFile(filepath.Join(root, "composer.json"), []byte(composerJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "composer.lock"), []byte(`{}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "artisan"), []byte("#!/usr/bin/env php\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "public"), 0o700); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(root, "public", "index.php")
	indexContent := "<?php echo 'ok';\n"
	if err := os.WriteFile(indexPath, []byte(indexContent), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	repo := newMemRepo()
	svc := project.NewService(repo, clock.FixedClock{Current: now}, &seqIDGen{})

	p, err := svc.AddProject(ctx, "Acme Shop", root)
	if err != nil {
		t.Fatalf("AddProject failed: %v", err)
	}
	if p.Name != "Acme Shop" {
		t.Fatalf("unexpected name: %q", p.Name)
	}
	if p.DetectedStack != "laravel" {
		t.Fatalf("expected laravel, got %q", p.DetectedStack)
	}
	if p.PHPConstraint != "^8.3" {
		t.Fatalf("expected php constraint ^8.3, got %q", p.PHPConstraint)
	}
	if !p.Stack.HasComposerJSON || !p.Stack.HasComposerLock || !p.Stack.HasArtisan || !p.Stack.HasPHPFiles {
		t.Fatalf("expected stack markers to be populated: %+v", p.Stack)
	}

	list, err := svc.ListProjects(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListProjects got len=%d err=%v", len(list), err)
	}

	got, err := svc.GetProject(ctx, p.ID)
	if err != nil || got.ID != p.ID {
		t.Fatalf("GetProject got %+v err=%v", got, err)
	}

	renamed, err := svc.RenameProject(ctx, p.ID, "Acme Storefront")
	if err != nil {
		t.Fatalf("RenameProject failed: %v", err)
	}
	if renamed.Name != "Acme Storefront" {
		t.Fatalf("expected renamed name, got %q", renamed.Name)
	}

	scannedAt := now.Add(5 * time.Minute)
	marked, err := svc.MarkScanned(ctx, p.ID, scannedAt)
	if err != nil || marked.LastScannedAt == nil || !marked.LastScannedAt.Equal(scannedAt) {
		t.Fatalf("MarkScanned got %+v err=%v", marked, err)
	}

	// RemoveProject must ONLY delete metadata and NEVER touch the source directory on disk.
	if err := svc.RemoveProject(ctx, p.ID); err != nil {
		t.Fatalf("RemoveProject failed: %v", err)
	}
	if _, err := svc.GetProject(ctx, p.ID); !errors.Is(err, project.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after removal, got %v", err)
	}

	// Verify source directory and its files remain completely intact.
	afterBytes, err := os.ReadFile(indexPath)
	if err != nil {
		t.Fatalf("source file was affected by RemoveProject: %v", err)
	}
	if string(afterBytes) != indexContent {
		t.Fatalf("source file content changed after RemoveProject")
	}
	if _, err := os.Stat(filepath.Join(root, "composer.json")); err != nil {
		t.Fatalf("composer.json missing after RemoveProject: %v", err)
	}
}

func TestAddProjectMalformedComposerJSONHandledSafely(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	root := t.TempDir()
	// Malformed JSON and malicious-looking payload should never panic or execute anything.
	badJSON := `{"name": "bad", "scripts": {"post-install-cmd": "rm -rf /"}, broken`
	if err := os.WriteFile(filepath.Join(root, "composer.json"), []byte(badJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "index.php"), []byte("<?php\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	svc := project.NewService(newMemRepo(), clock.SystemClock{}, clock.CryptoIDGenerator{})
	p, err := svc.AddProject(ctx, "", root)
	if err != nil {
		t.Fatalf("AddProject should handle malformed composer.json safely, got err: %v", err)
	}
	if p.DetectedStack != "php-composer" {
		t.Fatalf("expected php-composer fallback, got %q", p.DetectedStack)
	}
	if len(p.Stack.Warnings) == 0 {
		t.Fatalf("expected warning for malformed composer.json")
	}
	if !strings.Contains(p.Stack.Warnings[0], "malformed") {
		t.Fatalf("unexpected warning: %q", p.Stack.Warnings[0])
	}
}

func TestAddProjectSymlinkedComposerJSONNotFollowed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.json")
	if err := os.WriteFile(outsideFile, []byte(`{"name":"outside/secret","require":{"php":"^8.4"}}`), 0o600); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	if err := os.Symlink(outsideFile, filepath.Join(root, "composer.json")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	svc := project.NewService(newMemRepo(), clock.SystemClock{}, clock.CryptoIDGenerator{})
	p, err := svc.AddProject(ctx, "SymlinkTest", root)
	if err != nil {
		t.Fatalf("AddProject failed: %v", err)
	}
	if p.PHPConstraint != "" || p.Stack.ComposerName != "" {
		t.Fatalf("symlinked composer.json must not be read: %+v", p.Stack)
	}
	if len(p.Stack.Warnings) == 0 {
		t.Fatalf("expected warning for symlinked composer.json")
	}
}

func TestAddProjectNegativeCases(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	svc := project.NewService(newMemRepo(), clock.SystemClock{}, clock.CryptoIDGenerator{})

	t.Run("missing directory", func(t *testing.T) {
		_, err := svc.AddProject(ctx, "Missing", filepath.Join(t.TempDir(), "does-not-exist"))
		if !errors.Is(err, project.ErrInvalidRootPath) {
			t.Fatalf("expected ErrInvalidRootPath, got %v", err)
		}
	})

	t.Run("file instead of directory", func(t *testing.T) {
		f := filepath.Join(t.TempDir(), "file.php")
		if err := os.WriteFile(f, []byte("<?php\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := svc.AddProject(ctx, "FileRoot", f)
		if !errors.Is(err, project.ErrNotDirectory) {
			t.Fatalf("expected ErrNotDirectory, got %v", err)
		}
	})

	t.Run("nul byte in path", func(t *testing.T) {
		_, err := svc.AddProject(ctx, "BadPath", "/tmp/\x00evil")
		if !errors.Is(err, project.ErrInvalidRootPath) {
			t.Fatalf("expected ErrInvalidRootPath, got %v", err)
		}
	})

	t.Run("control characters in name", func(t *testing.T) {
		_, err := svc.AddProject(ctx, "Bad\nName", t.TempDir())
		if !errors.Is(err, project.ErrInvalidName) {
			t.Fatalf("expected ErrInvalidName, got %v", err)
		}
	})

	t.Run("rename with invalid name or missing id", func(t *testing.T) {
		if _, err := svc.RenameProject(ctx, "proj_missing", "Valid"); !errors.Is(err, project.ErrNotFound) {
			t.Fatalf("expected ErrNotFound, got %v", err)
		}
		if _, err := svc.RenameProject(ctx, "proj_any", "   "); !errors.Is(err, project.ErrInvalidName) {
			t.Fatalf("expected ErrInvalidName, got %v", err)
		}
	})

	t.Run("remove missing project", func(t *testing.T) {
		if err := svc.RemoveProject(ctx, "proj_missing"); !errors.Is(err, project.ErrNotFound) {
			t.Fatalf("expected ErrNotFound, got %v", err)
		}
	})
}

func TestDetectStackOversizedComposerJSON(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	// > 1 MiB file
	big := make([]byte, 1024*1024+16)
	for i := range big {
		big[i] = ' '
	}
	if err := os.WriteFile(filepath.Join(root, "composer.json"), big, 0o600); err != nil {
		t.Fatal(err)
	}

	summary, err := project.DetectStack(root)
	if err != nil {
		t.Fatalf("DetectStack failed: %v", err)
	}
	if len(summary.Warnings) == 0 || !strings.Contains(summary.Warnings[0], "safety limit") {
		t.Fatalf("expected safety limit warning, got %+v", summary.Warnings)
	}
}
