package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveWorkspaceRootFrom(t *testing.T) {
	t.Run("prefers cwd when cwd contains skills directory", func(t *testing.T) {
		root := t.TempDir()
		if err := os.Mkdir(filepath.Join(root, "skills"), 0o755); err != nil {
			t.Fatal(err)
		}
		otherExe := filepath.Join(t.TempDir(), "bin", "wallphp.exe")
		got := resolveWorkspaceRootFrom(root, otherExe)
		if got != root {
			t.Fatalf("expected %q, got %q", root, got)
		}
	})

	t.Run("discovers parent repo root when launched from bin directory", func(t *testing.T) {
		root := t.TempDir()
		binDir := filepath.Join(root, "bin")
		if err := os.Mkdir(filepath.Join(root, "skills"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		exePath := filepath.Join(binDir, "wallphp.exe")
		got := resolveWorkspaceRootFrom(binDir, exePath)
		if got != root {
			t.Fatalf("expected parent repo root %q, got %q", root, got)
		}
	})

	t.Run("falls back gracefully to cwd when launched standalone outside repo", func(t *testing.T) {
		downloads := t.TempDir()
		exePath := filepath.Join(downloads, "wallphp.exe")
		got := resolveWorkspaceRootFrom(downloads, exePath)
		if got != downloads {
			t.Fatalf("expected standalone fallback %q, got %q", downloads, got)
		}
	})

	t.Run("negative case with empty cwd and empty exePath returns dot", func(t *testing.T) {
		got := resolveWorkspaceRootFrom("", "")
		if got != "." {
			t.Fatalf("expected '.', got %q", got)
		}
	})
}
