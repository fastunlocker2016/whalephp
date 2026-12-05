package scanner_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/config"
	"github.com/fastunlocker2016/whalephp/internal/scanner"
)

func TestScanNormalAndSourceImmutability(t *testing.T) {
	t.Parallel()
	root := t.TempDir()

	filesToCreate := map[string]string{
		"composer.json":            `{"name":"acme/app"}`,
		"public/index.php":         "<?php echo 'hello';\n",
		"config/app.yaml":          "name: acme\n",
		"resources/app.css":        "body { color: #000; }\n",
		"README.md":                "# Acme\n",
		".git/HEAD":                "ref: refs/heads/main\n",
		"vendor/autoload.php":      "<?php // vendor\n",
		"node_modules/pkg/a.js":    "console.log(1);\n",
		"storage/logs/laravel.log": "log line\n",
	}
	for rel, body := range filesToCreate {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	beforeSnapshot := snapshotTree(t, root)

	fixed := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)
	sc := scanner.New(clock.FixedClock{Current: fixed})
	limits := config.DefaultScanLimits()

	res, err := sc.Scan(context.Background(), root, limits)
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if res.FileCount != 5 {
		t.Fatalf("expected 5 non-excluded files, got %d (%+v)", res.FileCount, res.Files)
	}
	if res.ClassCounts[scanner.ClassPHP] != 1 ||
		res.ClassCounts[scanner.ClassComposer] != 1 ||
		res.ClassCounts[scanner.ClassConfig] != 1 ||
		res.ClassCounts[scanner.ClassAsset] != 1 ||
		res.ClassCounts[scanner.ClassOther] != 1 {
		t.Fatalf("unexpected class counts: %+v", res.ClassCounts)
	}
	if res.ExcludedCount < 4 {
		t.Fatalf("expected >=4 excluded directories recorded, got %d (%+v)", res.ExcludedCount, res.ExcludedEntries)
	}

	// Verify exact SHA-256 of public/index.php.
	expectedSum := sha256.Sum256([]byte("<?php echo 'hello';\n"))
	expectedHex := hex.EncodeToString(expectedSum[:])
	foundIndex := false
	for _, f := range res.Files {
		if f.RelPath == "public/index.php" {
			foundIndex = true
			if f.SHA256 != expectedHex {
				t.Fatalf("digest mismatch for public/index.php: got %s want %s", f.SHA256, expectedHex)
			}
		}
	}
	if !foundIndex {
		t.Fatalf("public/index.php not found in scan result")
	}

	// Verify deterministic tree digest across repeat scan.
	res2, err := sc.Scan(context.Background(), root, limits)
	if err != nil {
		t.Fatalf("second scan failed: %v", err)
	}
	if res.TreeDigestSHA256 != res2.TreeDigestSHA256 {
		t.Fatalf("tree digest not deterministic: %s vs %s", res.TreeDigestSHA256, res2.TreeDigestSHA256)
	}

	// Verify source tree is completely untouched (no files modified or created).
	afterSnapshot := snapshotTree(t, root)
	if len(beforeSnapshot) != len(afterSnapshot) {
		t.Fatalf("source tree entry count changed: before=%d after=%d", len(beforeSnapshot), len(afterSnapshot))
	}
	for k, before := range beforeSnapshot {
		if after, ok := afterSnapshot[k]; !ok || after != before {
			t.Fatalf("source file %s mutated during scan: before=%s after=%s", k, before, after)
		}
	}
}

func TestScanRejectsSymlinkEscapesAndCycles(t *testing.T) {
	t.Parallel()
	outside := t.TempDir()
	secretPath := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("TOP_SECRET_DATA"), 0o600); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "app.php"), []byte("<?php\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secretPath, filepath.Join(root, "escape_file.php")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape_dir")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Symlink(root, filepath.Join(root, "loop_dir")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}

	sc := scanner.New(clock.SystemClock{})
	res, err := sc.Scan(context.Background(), root, config.DefaultScanLimits())
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if res.FileCount != 1 || res.Files[0].RelPath != "app.php" {
		t.Fatalf("symlinks must never be followed or hashed; got %+v", res.Files)
	}

	sawEscapeWarn := false
	for _, w := range res.Warnings {
		if w.Code == "symlink_escape_rejected" {
			sawEscapeWarn = true
		}
	}
	if !sawEscapeWarn {
		t.Fatalf("expected symlink_escape_rejected warning, got %+v", res.Warnings)
	}
}

func TestScanEnforcesResourceLimits(t *testing.T) {
	t.Parallel()
	sc := scanner.New(clock.SystemClock{})

	t.Run("FollowSymlinks prohibited", func(t *testing.T) {
		limits := config.DefaultScanLimits()
		limits.FollowSymlinks = true
		if _, err := sc.Scan(context.Background(), t.TempDir(), limits); !errors.Is(err, scanner.ErrInvalidLimits) {
			t.Fatalf("expected ErrInvalidLimits when FollowSymlinks=true, got %v", err)
		}
	})

	t.Run("MaxFiles", func(t *testing.T) {
		root := t.TempDir()
		for _, name := range []string{"a.php", "b.php", "c.php", "d.php"} {
			if err := os.WriteFile(filepath.Join(root, name), []byte("<?php\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		limits := config.DefaultScanLimits()
		limits.MaxFiles = 2
		res, err := sc.Scan(context.Background(), root, limits)
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		if res.FileCount != 2 || !res.LimitReached {
			t.Fatalf("expected FileCount=2 and LimitReached=true, got count=%d limit=%v", res.FileCount, res.LimitReached)
		}
	})

	t.Run("MaxFileBytes", func(t *testing.T) {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "small.php"), []byte("<?php"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "big.php"), make([]byte, 2048), 0o600); err != nil {
			t.Fatal(err)
		}
		limits := config.DefaultScanLimits()
		limits.MaxFileBytes = 512
		res, err := sc.Scan(context.Background(), root, limits)
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		if res.FileCount != 1 || res.Files[0].RelPath != "small.php" || !res.LimitReached {
			t.Fatalf("expected big.php skipped by MaxFileBytes; got %+v", res)
		}
	})

	t.Run("MaxTotalBytes", func(t *testing.T) {
		root := t.TempDir()
		for _, name := range []string{"1.php", "2.php", "3.php"} {
			if err := os.WriteFile(filepath.Join(root, name), make([]byte, 100), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		limits := config.DefaultScanLimits()
		limits.MaxTotalBytes = 250
		res, err := sc.Scan(context.Background(), root, limits)
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		if res.FileCount != 2 || res.TotalBytes != 200 || !res.LimitReached {
			t.Fatalf("expected 2 files / 200 bytes / LimitReached; got %+v", res)
		}
	})

	t.Run("MaxDepth", func(t *testing.T) {
		root := t.TempDir()
		deep := filepath.Join(root, "a", "b", "c")
		if err := os.MkdirAll(deep, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "top.php"), []byte("<?php"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(deep, "deep.php"), []byte("<?php"), 0o600); err != nil {
			t.Fatal(err)
		}
		limits := config.DefaultScanLimits()
		limits.MaxDepth = 2
		res, err := sc.Scan(context.Background(), root, limits)
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		if res.FileCount != 1 || !res.LimitReached {
			t.Fatalf("expected deep file skipped by MaxDepth; got %+v", res)
		}
	})

	t.Run("MaxPathLength", func(t *testing.T) {
		root := t.TempDir()
		longDir := filepath.Join(root, strings.Repeat("a", 30))
		if err := os.MkdirAll(longDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(longDir, "file.php"), []byte("<?php"), 0o600); err != nil {
			t.Fatal(err)
		}
		limits := config.DefaultScanLimits()
		limits.MaxPathLength = 20
		res, err := sc.Scan(context.Background(), root, limits)
		if err != nil {
			t.Fatalf("Scan failed: %v", err)
		}
		if res.FileCount != 0 || !res.LimitReached {
			t.Fatalf("expected long path rejected; got %+v", res)
		}
	})

	t.Run("Timeout", func(t *testing.T) {
		root := t.TempDir()
		for i := 0; i < 10; i++ {
			name := filepath.Join(root, "file_"+string(rune('a'+i))+".php")
			if err := os.WriteFile(name, []byte("<?php echo 1;\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		limits := config.DefaultScanLimits()
		limits.Timeout = time.Nanosecond
		res, err := sc.Scan(context.Background(), root, limits)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if !res.LimitReached {
			t.Fatalf("expected LimitReached=true on timeout")
		}
	})

	t.Run("Invalid root rejected", func(t *testing.T) {
		if _, err := sc.Scan(context.Background(), filepath.Join(t.TempDir(), "missing"), config.DefaultScanLimits()); !errors.Is(err, scanner.ErrInvalidRoot) {
			t.Fatalf("expected ErrInvalidRoot for missing dir, got %v", err)
		}
		f := filepath.Join(t.TempDir(), "not_a_dir.php")
		if err := os.WriteFile(f, []byte("<?php"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := sc.Scan(context.Background(), f, config.DefaultScanLimits()); !errors.Is(err, scanner.ErrInvalidRoot) {
			t.Fatalf("expected ErrInvalidRoot for file root, got %v", err)
		}
	})

	t.Run("Context cancellation", func(t *testing.T) {
		root := t.TempDir()
		if err := os.WriteFile(filepath.Join(root, "a.php"), []byte("<?php"), 0o600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := sc.Scan(ctx, root, config.DefaultScanLimits())
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled, got %v", err)
		}
	})

	t.Run("Permission error recorded as warning", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX chmod 000 does not revoke owner read access on Windows")
		}
		if os.Geteuid() == 0 {
			t.Skip("chmod 000 does not restrict root")
		}
		root := t.TempDir()
		unreadable := filepath.Join(root, "secret.php")
		if err := os.WriteFile(unreadable, []byte("<?php"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(unreadable, 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(unreadable, 0o600) })

		res, err := sc.Scan(context.Background(), root, config.DefaultScanLimits())
		if err != nil {
			t.Fatalf("permission error must produce warning, not fail scan: %v", err)
		}
		if res.FileCount != 0 || len(res.Warnings) == 0 {
			t.Fatalf("expected 0 files and >=1 warning, got files=%d warnings=%+v", res.FileCount, res.Warnings)
		}
	})
}

func TestValidateRelativePathNegativeCases(t *testing.T) {
	t.Parallel()
	badPaths := []string{
		"",
		".",
		"..",
		"../etc/passwd",
		"a/../b",
		"a/./b",
		"/etc/passwd",
		`\Windows\System32`,
		`\\server\share\file.php`,
		"//server/share/file.php",
		"C:/Windows/win.ini",
		`C:\Windows\win.ini`,
		"a/C:/evil.php",
		"foo\x00bar.php",
		"foo\nbar.php",
		"a//b.php",
		"a/b/",
	}
	for _, p := range badPaths {
		if got, err := scanner.ValidateRelativePath(p, 512); err == nil {
			t.Errorf("ValidateRelativePath(%q) unexpectedly succeeded with %q", p, got)
		}
	}

	goodPaths := []string{
		"index.php",
		"app/Http/Controllers/HomeController.php",
		"resources/views/home.blade.php",
		".env.example",
		"sub\\win-sep\\file.php",
	}
	for _, p := range goodPaths {
		if _, err := scanner.ValidateRelativePath(p, 512); err != nil {
			t.Errorf("ValidateRelativePath(%q) failed unexpectedly: %v", p, err)
		}
	}
}

func FuzzValidateRelativePath(f *testing.F) {
	seeds := []string{
		"",
		".",
		"..",
		"../secret",
		"a/../b",
		"/etc/passwd",
		`C:\Windows\System32`,
		`\\unc\share\a`,
		"dir/file.php",
		"dir\\file.php",
		"null\x00byte.php",
		"a//b",
		"trailing/",
		strings.Repeat("a/", 200) + "x.php",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	baseRoot := "/safe/project/root"
	f.Fuzz(func(t *testing.T, input string) {
		norm, err := scanner.ValidateRelativePath(input, 256)
		if err != nil {
			return
		}
		if len(norm) == 0 || len(norm) > 256 {
			t.Fatalf("invalid length %d for %q", len(norm), norm)
		}
		if strings.ContainsRune(norm, '\x00') {
			t.Fatalf("NUL byte survived normalization: %q", norm)
		}
		if strings.HasPrefix(norm, "/") || strings.HasPrefix(norm, "\\") || filepath.IsAbs(norm) {
			t.Fatalf("absolute path survived validation: %q", norm)
		}
		for _, seg := range strings.Split(norm, "/") {
			if seg == "" || seg == "." || seg == ".." {
				t.Fatalf("unsafe segment %q survived in %q", seg, norm)
			}
		}
		joined := filepath.Join(baseRoot, filepath.FromSlash(norm))
		rel, rErr := filepath.Rel(baseRoot, joined)
		if rErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || strings.HasPrefix(rel, "../") {
			t.Fatalf("validated path %q escaped base root -> %q (rel=%q, err=%v)", norm, joined, rel, rErr)
		}
	})
}

func snapshotTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		out[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatalf("snapshotTree failed: %v", err)
	}
	return out
}
