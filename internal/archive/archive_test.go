package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type testZipSpec struct {
	name    string
	content []byte
	mode    os.FileMode
	method  uint16
}

func buildZipBytes(t testing.TB, specs []testZipSpec) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, s := range specs {
		method := s.method
		if method == 0 {
			method = zip.Deflate
		}
		hdr := &zip.FileHeader{
			Name:     s.name,
			Method:   method,
			Modified: deterministicZipModTime,
		}
		if s.mode != 0 {
			hdr.SetMode(s.mode)
		} else if !strings.HasSuffix(s.name, "/") {
			hdr.SetMode(0o644)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("CreateHeader(%q): %v", s.name, err)
		}
		if len(s.content) > 0 {
			if _, err := w.Write(s.content); err != nil {
				t.Fatalf("Write(%q): %v", s.name, err)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zw.Close(): %v", err)
	}
	return buf.Bytes()
}

func writeZipFile(t testing.TB, dir, filename string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, filename)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatalf("WriteFile(%q): %v", p, err)
	}
	return p
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// patchZipCentralDirEntry patches the general purpose flags and/or uncompressed size
// in the central directory header (and flags in local header) for a matching entry name.
func patchZipEntry(t testing.TB, zipData []byte, entryName string, flagOrMask uint16, overrideUncompressedSize *uint32) []byte {
	t.Helper()
	out := append([]byte(nil), zipData...)
	nameBytes := []byte(entryName)

	// Patch local file header flags if requested.
	if flagOrMask != 0 {
		for i := 0; i+30+len(nameBytes) <= len(out); i++ {
			if binary.LittleEndian.Uint32(out[i:i+4]) == 0x04034b50 {
				nameLen := int(binary.LittleEndian.Uint16(out[i+26 : i+28]))
				if nameLen == len(nameBytes) && bytes.Equal(out[i+30:i+30+nameLen], nameBytes) {
					flags := binary.LittleEndian.Uint16(out[i+6 : i+8])
					binary.LittleEndian.PutUint16(out[i+6:i+8], flags|flagOrMask)
				}
			}
		}
	}

	// Patch central directory header.
	patched := false
	for i := 0; i+46+len(nameBytes) <= len(out); i++ {
		if binary.LittleEndian.Uint32(out[i:i+4]) == 0x02014b50 {
			nameLen := int(binary.LittleEndian.Uint16(out[i+28 : i+30]))
			if nameLen == len(nameBytes) && bytes.Equal(out[i+46:i+46+nameLen], nameBytes) {
				if flagOrMask != 0 {
					flags := binary.LittleEndian.Uint16(out[i+8 : i+10])
					binary.LittleEndian.PutUint16(out[i+8:i+10], flags|flagOrMask)
				}
				if overrideUncompressedSize != nil {
					binary.LittleEndian.PutUint32(out[i+24:i+28], *overrideUncompressedSize)
				}
				patched = true
			}
		}
	}
	if !patched {
		t.Fatalf("central directory entry %q not found for patching", entryName)
	}
	return out
}

func TestLimitsValidate(t *testing.T) {
	if err := DefaultLimits().Validate(); err != nil {
		t.Fatalf("DefaultLimits().Validate() unexpected error: %v", err)
	}
	if DefaultLimits().AllowEncrypted {
		t.Fatalf("DefaultLimits().AllowEncrypted must fail closed (false)")
	}

	cases := []struct {
		name   string
		mutate func(*Limits)
	}{
		{"zero_max_files", func(l *Limits) { l.MaxFiles = 0 }},
		{"neg_max_files", func(l *Limits) { l.MaxFiles = -1 }},
		{"zero_max_file_bytes", func(l *Limits) { l.MaxFileBytes = 0 }},
		{"zero_max_total_bytes", func(l *Limits) { l.MaxTotalBytes = 0 }},
		{"ratio_below_one", func(l *Limits) { l.MaxCompressionRatio = 0.5 }},
		{"ratio_zero", func(l *Limits) { l.MaxCompressionRatio = 0 }},
		{"zero_max_depth", func(l *Limits) { l.MaxDepth = 0 }},
		{"zero_max_path_length", func(l *Limits) { l.MaxPathLength = 0 }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lim := DefaultLimits()
			tc.mutate(&lim)
			err := lim.Validate()
			if !errors.Is(err, ErrResourceLimit) {
				t.Fatalf("expected ErrResourceLimit, got: %v", err)
			}
		})
	}
}

func TestRoundTripCreateVerifyAndExtract(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")

	files := map[string][]byte{
		"composer.json":                  []byte(`{"name":"wallphp/demo","require":{"php":"^8.3"}}`),
		"public/index.php":               []byte("<?php\ndeclare(strict_types=1);\necho 'ok';\n"),
		"app/Services/PricingEngine.php": []byte("<?php\nnamespace App\\Services;\nfinal class PricingEngine { public function price(): int { return 19800; } }\n"),
		".env.example":                   []byte("APP_ENV=production\n"),
		".well-known/ai.json":            []byte(`{"ai_training":"disallow"}`),
		"storage/.gitkeep":               []byte{},
	}

	for rel, data := range files {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatalf("WriteFile(%q): %v", rel, err)
		}
	}

	lim := DefaultLimits()
	zipPath1 := filepath.Join(root, "out", "bundle1.zip")
	zipPath2 := filepath.Join(root, "out", "bundle2.zip")

	pkg1, err := CreateAndVerifyZIP(context.Background(), srcDir, zipPath1, lim)
	if err != nil {
		t.Fatalf("CreateAndVerifyZIP(1): %v", err)
	}
	if !pkg1.Verified {
		t.Fatalf("expected Verified=true after reopen verification")
	}
	if pkg1.FileCount != len(files) {
		t.Fatalf("FileCount = %d, want %d", pkg1.FileCount, len(files))
	}

	// Second build must be byte-for-byte deterministic.
	pkg2, err := CreateAndVerifyZIP(context.Background(), srcDir, zipPath2, lim)
	if err != nil {
		t.Fatalf("CreateAndVerifyZIP(2): %v", err)
	}
	if pkg1.ArchiveSHA256 != pkg2.ArchiveSHA256 {
		t.Fatalf("non-deterministic ZIP hash: %s != %s", pkg1.ArchiveSHA256, pkg2.ArchiveSHA256)
	}

	// Extract into both a newly created directory and a pre-existing empty directory.
	for _, tc := range []struct {
		name      string
		preCreate bool
	}{
		{"new_dest_dir", false},
		{"existing_empty_dest_dir", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			destDir := filepath.Join(root, "extract-"+tc.name)
			if tc.preCreate {
				if err := os.MkdirAll(destDir, 0o755); err != nil {
					t.Fatalf("MkdirAll: %v", err)
				}
			}

			ext, err := SafeExtract(context.Background(), pkg1.ArchivePath, destDir, lim)
			if err != nil {
				t.Fatalf("SafeExtract: %v", err)
			}
			if ext.ArchiveSHA256 != pkg1.ArchiveSHA256 {
				t.Fatalf("ArchiveSHA256 mismatch: %s != %s", ext.ArchiveSHA256, pkg1.ArchiveSHA256)
			}
			if ext.FileCount != pkg1.FileCount || ext.TotalBytes != pkg1.TotalBytes {
				t.Fatalf("counts mismatch: got (%d, %d), want (%d, %d)", ext.FileCount, ext.TotalBytes, pkg1.FileCount, pkg1.TotalBytes)
			}

			canonicalExpectedDest, err := filepath.EvalSymlinks(destDir)
			if err != nil {
				t.Fatalf("EvalSymlinks: %v", err)
			}
			if ext.DestDir != canonicalExpectedDest {
				t.Fatalf("DestDir = %q, want %q", ext.DestDir, canonicalExpectedDest)
			}

			for i := range pkg1.Files {
				if ext.Files[i] != pkg1.Files[i] {
					t.Fatalf("entry %d mismatch: got %+v, want %+v", i, ext.Files[i], pkg1.Files[i])
				}
				diskPath := filepath.Join(ext.DestDir, filepath.FromSlash(ext.Files[i].RelPath))
				diskBytes, err := os.ReadFile(diskPath)
				if err != nil {
					t.Fatalf("ReadFile(%q): %v", diskPath, err)
				}
				if gotSHA := sha256Hex(diskBytes); gotSHA != ext.Files[i].SHA256 {
					t.Fatalf("disk sha256 for %q = %s, want %s", ext.Files[i].RelPath, gotSHA, ext.Files[i].SHA256)
				}
				if !bytes.Equal(diskBytes, files[ext.Files[i].RelPath]) {
					t.Fatalf("disk content mismatch for %q", ext.Files[i].RelPath)
				}
			}
		})
	}
}

func TestRoundTripEmptyDirectory(t *testing.T) {
	root := t.TempDir()
	emptySrc := filepath.Join(root, "empty-src")
	if err := os.MkdirAll(emptySrc, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	outZip := filepath.Join(root, "empty.zip")
	pkg, err := CreateAndVerifyZIP(context.Background(), emptySrc, outZip, DefaultLimits())
	if err != nil {
		t.Fatalf("CreateAndVerifyZIP(empty): %v", err)
	}
	if !pkg.Verified || pkg.FileCount != 0 || pkg.TotalBytes != 0 || len(pkg.Files) != 0 {
		t.Fatalf("unexpected empty PackageResult: %+v", pkg)
	}

	destDir := filepath.Join(root, "empty-extract")
	ext, err := SafeExtract(context.Background(), pkg.ArchivePath, destDir, DefaultLimits())
	if err != nil {
		t.Fatalf("SafeExtract(empty): %v", err)
	}
	if ext.FileCount != 0 || ext.TotalBytes != 0 || ext.ArchiveSHA256 != pkg.ArchiveSHA256 {
		t.Fatalf("unexpected empty ExtractResult: %+v", ext)
	}
}

func TestSafeExtractWithExplicitDirectoryEntries(t *testing.T) {
	root := t.TempDir()
	zipBytes := buildZipBytes(t, []testZipSpec{
		{name: "app/", mode: os.ModeDir | 0o755},
		{name: "app/Services/", mode: os.ModeDir | 0o755},
		{name: "app/Services/Calc.php", content: []byte("<?php return 42;\n")},
	})
	zp := writeZipFile(t, root, "dirs.zip", zipBytes)
	dest := filepath.Join(root, "out")

	res, err := SafeExtract(context.Background(), zp, dest, DefaultLimits())
	if err != nil {
		t.Fatalf("SafeExtract with explicit dirs failed: %v", err)
	}
	if res.FileCount != 1 || res.Files[0].RelPath != "app/Services/Calc.php" {
		t.Fatalf("unexpected extract result: %+v", res)
	}
}

func TestSafeExtractPathTraversalAndUnsafePaths(t *testing.T) {
	cases := []struct {
		name      string
		entryName string
		mode      os.FileMode
	}{
		{"parent_traversal", "../evil.php", 0o644},
		{"nested_traversal", "app/../../evil.php", 0o644},
		{"embedded_dotdot", "app/../secret.php", 0o644},
		{"dotdot_only", "..", 0o644},
		{"dotdot_dir", "../", os.ModeDir | 0o755},
		{"dot_only", ".", 0o644},
		{"dot_dir", "./", os.ModeDir | 0o755},
		{"dot_prefix", "./app/index.php", 0o644},
		{"unix_absolute", "/etc/passwd", 0o644},
		{"backslash_absolute", `\etc\passwd`, 0o644},
		{"unc_path_backslash", `\\server\share\evil.php`, 0o644},
		{"unc_path_slash", "//server/share/evil.php", 0o644},
		{"windows_drive_backslash", `C:\evil.php`, 0o644},
		{"windows_drive_slash", "C:/evil.php", 0o644},
		{"windows_drive_relative", "c:evil.php", 0o644},
		{"windows_drive_in_segment", "app/D:evil.php", 0o644},
		{"nul_byte", "app/evil\x00.php", 0o644},
		{"control_char", "app/evil\n.php", 0o644},
		{"windows_reserved_con", "app/CON.php", 0o644},
		{"windows_reserved_nul", "NUL", 0o644},
		{"ntfs_ads_colon", "app/index.php:hidden", 0o644},
		{"trailing_dot", "app/index.php.", 0o644},
		{"trailing_space", "app/index.php ", 0o644},
		{"double_slash", "app//index.php", 0o644},
		{"invalid_utf8", "app/\xffbad.php", 0o644},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			var content []byte
			if !tc.mode.IsDir() {
				content = []byte("evil")
			}
			data := buildZipBytes(t, []testZipSpec{
				{name: tc.entryName, content: content, mode: tc.mode},
			})
			zp := writeZipFile(t, root, "bad.zip", data)
			dest := filepath.Join(root, "out")

			_, err := SafeExtract(context.Background(), zp, dest, DefaultLimits())
			if !errors.Is(err, ErrPathTraversal) {
				t.Fatalf("entry %q: expected ErrPathTraversal, got: %v", tc.entryName, err)
			}
			if _, statErr := os.Stat(dest); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("destination %q should not be created on pre-inspection rejection", dest)
			}
		})
	}
}

func TestSafeExtractSymlinkAndSpecialFiles(t *testing.T) {
	cases := []struct {
		name string
		mode os.FileMode
	}{
		{"symlink", os.ModeSymlink | 0o777},
		{"fifo_named_pipe", os.ModeNamedPipe | 0o644},
		{"block_device", os.ModeDevice | 0o600},
		{"char_device", os.ModeDevice | os.ModeCharDevice | 0o600},
		{"socket", os.ModeSocket | 0o755},
		{"setuid", os.ModeSetuid | 0o755},
		{"setgid", os.ModeSetgid | 0o755},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			data := buildZipBytes(t, []testZipSpec{
				{name: "app/special", content: []byte("/etc/passwd"), mode: tc.mode},
			})
			zp := writeZipFile(t, root, "special.zip", data)
			dest := filepath.Join(root, "out")

			_, err := SafeExtract(context.Background(), zp, dest, DefaultLimits())
			if !errors.Is(err, ErrSymlinkOrSpecial) {
				t.Fatalf("mode %v: expected ErrSymlinkOrSpecial, got: %v", tc.mode, err)
			}
			if _, statErr := os.Stat(dest); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("destination %q should not exist after special file rejection", dest)
			}
		})
	}
}

func TestSafeExtractDuplicateAndCaseCollisions(t *testing.T) {
	cases := []struct {
		name  string
		specs []testZipSpec
	}{
		{
			name: "exact_duplicate",
			specs: []testZipSpec{
				{name: "app/user.php", content: []byte("v1")},
				{name: "app/user.php", content: []byte("v2")},
			},
		},
		{
			name: "case_fold_duplicate",
			specs: []testZipSpec{
				{name: "App/A.php", content: []byte("v1")},
				{name: "app/a.php", content: []byte("v2")},
			},
		},
		{
			name: "case_fold_parent_dir_collision",
			specs: []testZipSpec{
				{name: "App/A.php", content: []byte("v1")},
				{name: "app/B.php", content: []byte("v2")},
			},
		},
		{
			name: "file_then_dir_collision",
			specs: []testZipSpec{
				{name: "app", content: []byte("file")},
				{name: "app/index.php", content: []byte("nested")},
			},
		},
		{
			name: "dir_then_file_case_collision",
			specs: []testZipSpec{
				{name: "app/index.php", content: []byte("nested")},
				{name: "App", content: []byte("file")},
			},
		},
		{
			name: "duplicate_dir_entry",
			specs: []testZipSpec{
				{name: "app/", mode: os.ModeDir | 0o755},
				{name: "app/", mode: os.ModeDir | 0o755},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			data := buildZipBytes(t, tc.specs)
			zp := writeZipFile(t, root, "dup.zip", data)
			dest := filepath.Join(root, "out")

			_, err := SafeExtract(context.Background(), zp, dest, DefaultLimits())
			if !errors.Is(err, ErrDuplicatePath) {
				t.Fatalf("%s: expected ErrDuplicatePath, got: %v", tc.name, err)
			}
			if _, statErr := os.Stat(dest); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("destination %q should not exist after duplicate rejection", dest)
			}
		})
	}
}

func TestSafeExtractEncryptedEntry(t *testing.T) {
	cases := []struct {
		name     string
		flagMask uint16
	}{
		{"standard_encrypted_bit0", 0x1},
		{"strong_encrypted_bit6", 0x41},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			raw := buildZipBytes(t, []testZipSpec{
				{name: "secret.php", content: []byte("<?php echo 'secret';")},
			})
			patched := patchZipEntry(t, raw, "secret.php", tc.flagMask, nil)
			zp := writeZipFile(t, root, "enc.zip", patched)
			dest := filepath.Join(root, "out")

			_, err := SafeExtract(context.Background(), zp, dest, DefaultLimits())
			if !errors.Is(err, ErrEncryptedEntry) {
				t.Fatalf("expected ErrEncryptedEntry, got: %v", err)
			}
			if _, statErr := os.Stat(dest); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("destination %q should not exist after encrypted rejection", dest)
			}
		})
	}
}

func TestSafeExtractZipBombsAndResourceLimits(t *testing.T) {
	t.Run("high_compression_ratio_bomb", func(t *testing.T) {
		root := t.TempDir()
		// 256 KiB of repeated zeros compresses to < 500 bytes (ratio > 500:1 > 100.0).
		bombPayload := bytes.Repeat([]byte("A"), 256*1024)
		zp := writeZipFile(t, root, "bomb.zip", buildZipBytes(t, []testZipSpec{
			{name: "bomb.txt", content: bombPayload},
		}))
		dest := filepath.Join(root, "out")

		_, err := SafeExtract(context.Background(), zp, dest, DefaultLimits())
		if !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("expected ErrResourceLimit for high-ratio ZIP bomb, got: %v", err)
		}
		if _, statErr := os.Stat(dest); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("destination %q should not exist after ZIP bomb rejection", dest)
		}
	})

	t.Run("tiny_compressible_file_allowed", func(t *testing.T) {
		root := t.TempDir()
		// 800 bytes (<= 1024 threshold) of repeated bytes must not false-positive even under tight ratio limit.
		tiny := bytes.Repeat([]byte("A"), 800)
		zp := writeZipFile(t, root, "tiny.zip", buildZipBytes(t, []testZipSpec{
			{name: "tiny.txt", content: tiny},
		}))
		lim := DefaultLimits()
		lim.MaxCompressionRatio = 5.0
		dest := filepath.Join(root, "out")

		res, err := SafeExtract(context.Background(), zp, dest, lim)
		if err != nil {
			t.Fatalf("expected tiny compressible file to succeed, got: %v", err)
		}
		if res.TotalBytes != 800 {
			t.Fatalf("TotalBytes = %d, want 800", res.TotalBytes)
		}
	})

	t.Run("spoofed_header_larger_than_limit", func(t *testing.T) {
		root := t.TempDir()
		raw := buildZipBytes(t, []testZipSpec{
			{name: "tiny.php", content: []byte("<?php echo 1;")},
		})
		spoofHuge := uint32(50 * 1024 * 1024) // 50 MiB > DefaultMaxFileBytes (10 MiB)
		patched := patchZipEntry(t, raw, "tiny.php", 0, &spoofHuge)
		zp := writeZipFile(t, root, "spoofed-huge.zip", patched)
		dest := filepath.Join(root, "out")

		_, err := SafeExtract(context.Background(), zp, dest, DefaultLimits())
		if !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("expected ErrResourceLimit for spoofed header > MaxFileBytes, got: %v", err)
		}
		if _, statErr := os.Stat(dest); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("destination %q should not be created on pre-inspection rejection", dest)
		}
	})

	t.Run("spoofed_header_smaller_than_stream_cleans_up", func(t *testing.T) {
		root := t.TempDir()
		// Real payload is 12 KiB (> MaxFileBytes 4096), while central directory UncompressedSize is spoofed to 16 bytes.
		payload := make([]byte, 12*1024)
		for i := range payload {
			payload[i] = byte((i*31 + (i>>3)*17 + i*i) & 0xff)
		}
		raw := buildZipBytes(t, []testZipSpec{
			{name: "good.php", content: []byte("<?php echo 'first';")},
			{name: "spoofed.bin", content: payload},
		})
		spoofSize := uint32(16)
		patched := patchZipEntry(t, raw, "spoofed.bin", 0, &spoofSize)
		zp := writeZipFile(t, root, "spoofed-size.zip", patched)

		lim := DefaultLimits()
		lim.MaxFileBytes = 4096

		// Case 1: newly created destination directory must be completely removed on failure.
		destNew := filepath.Join(root, "out-new")
		_, err := SafeExtract(context.Background(), zp, destNew, lim)
		if !errors.Is(err, ErrInvalidArchive) && !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("expected ErrInvalidArchive or ErrResourceLimit for spoofed smaller header, got: %v", err)
		}
		if _, statErr := os.Stat(destNew); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("partial extraction directory %q was not cleaned up", destNew)
		}

		// Case 2: pre-existing empty destination directory must be left completely empty (good.php removed).
		destExisting := filepath.Join(root, "out-existing")
		if err := os.MkdirAll(destExisting, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		_, err = SafeExtract(context.Background(), zp, destExisting, lim)
		if !errors.Is(err, ErrInvalidArchive) && !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("expected ErrInvalidArchive or ErrResourceLimit (existing empty dest), got: %v", err)
		}
		entries, readErr := os.ReadDir(destExisting)
		if readErr != nil {
			t.Fatalf("ReadDir: %v", readErr)
		}
		if len(entries) != 0 {
			t.Fatalf("expected partial files cleaned from %q, found %d entries", destExisting, len(entries))
		}
	})

	t.Run("spoofed_header_ratio_bomb_cleans_up", func(t *testing.T) {
		root := t.TempDir()
		// 128 KiB of zeros compresses to ~160 bytes; spoof header UncompressedSize=16 so pre-inspection passes.
		bomb := bytes.Repeat([]byte("Z"), 128*1024)
		raw := buildZipBytes(t, []testZipSpec{
			{name: "good.php", content: []byte("<?php echo 1;")},
			{name: "spoofed-bomb.bin", content: bomb},
		})
		spoofSize := uint32(16)
		patched := patchZipEntry(t, raw, "spoofed-bomb.bin", 0, &spoofSize)
		zp := writeZipFile(t, root, "spoofed-ratio.zip", patched)

		dest := filepath.Join(root, "out")
		_, err := SafeExtract(context.Background(), zp, dest, DefaultLimits())
		if !errors.Is(err, ErrInvalidArchive) && !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("expected ErrInvalidArchive or ErrResourceLimit for spoofed-header ratio bomb, got: %v", err)
		}
		if _, statErr := os.Stat(dest); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("partial extraction directory %q was not cleaned up", dest)
		}
	})

	t.Run("stream_limit_reader_defense_in_depth", func(t *testing.T) {
		// Directly exercise extractSingleEntry's io.LimitReader enforcement independent of pre-inspection.
		root := t.TempDir()
		payload := make([]byte, 12*1024)
		for i := range payload {
			payload[i] = byte((i*31 + i*i) & 0xff)
		}
		zp := writeZipFile(t, root, "valid12k.zip", buildZipBytes(t, []testZipSpec{
			{name: "data.bin", content: payload},
			{name: "bomb.bin", content: bytes.Repeat([]byte("A"), 64*1024)},
		}))
		zr, err := zip.OpenReader(zp)
		if err != nil {
			t.Fatalf("OpenReader: %v", err)
		}
		defer func() { _ = zr.Close() }()

		lim := DefaultLimits()
		lim.MaxFileBytes = 4096
		_, _, err = extractSingleEntry(context.Background(), plannedEntry{file: zr.File[0], relPath: "data.bin"}, filepath.Join(root, "d1.bin"), 0, lim)
		if !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("expected ErrResourceLimit from streaming MaxFileBytes cap, got: %v", err)
		}

		limRatio := DefaultLimits()
		limRatio.MaxCompressionRatio = 20.0
		_, _, err = extractSingleEntry(context.Background(), plannedEntry{file: zr.File[1], relPath: "bomb.bin"}, filepath.Join(root, "d2.bin"), 0, limRatio)
		if !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("expected ErrResourceLimit from streaming ratio cap, got: %v", err)
		}
	})

	t.Run("max_files_limit", func(t *testing.T) {
		root := t.TempDir()
		zp := writeZipFile(t, root, "many.zip", buildZipBytes(t, []testZipSpec{
			{name: "a.php", content: []byte("a")},
			{name: "b.php", content: []byte("b")},
			{name: "c.php", content: []byte("c")},
		}))
		lim := DefaultLimits()
		lim.MaxFiles = 2
		_, err := SafeExtract(context.Background(), zp, filepath.Join(root, "out"), lim)
		if !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("expected ErrResourceLimit for MaxFiles, got: %v", err)
		}
	})

	t.Run("max_total_bytes_limit", func(t *testing.T) {
		root := t.TempDir()
		zp := writeZipFile(t, root, "total.zip", buildZipBytes(t, []testZipSpec{
			{name: "a.txt", content: []byte("1234567890")},
			{name: "b.txt", content: []byte("1234567890")},
		}))
		lim := DefaultLimits()
		lim.MaxTotalBytes = 15
		_, err := SafeExtract(context.Background(), zp, filepath.Join(root, "out"), lim)
		if !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("expected ErrResourceLimit for MaxTotalBytes, got: %v", err)
		}
	})

	t.Run("max_depth_limit", func(t *testing.T) {
		root := t.TempDir()
		zp := writeZipFile(t, root, "deep.zip", buildZipBytes(t, []testZipSpec{
			{name: "a/b/c/d.php", content: []byte("<?php")},
		}))
		lim := DefaultLimits()
		lim.MaxDepth = 3
		_, err := SafeExtract(context.Background(), zp, filepath.Join(root, "out"), lim)
		if !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("expected ErrResourceLimit for MaxDepth, got: %v", err)
		}
	})

	t.Run("max_path_length_limit", func(t *testing.T) {
		root := t.TempDir()
		longPath := "app/" + strings.Repeat("x", 80) + ".php"
		zp := writeZipFile(t, root, "long.zip", buildZipBytes(t, []testZipSpec{
			{name: longPath, content: []byte("<?php")},
		}))
		lim := DefaultLimits()
		lim.MaxPathLength = 40
		_, err := SafeExtract(context.Background(), zp, filepath.Join(root, "out"), lim)
		if !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("expected ErrResourceLimit for MaxPathLength, got: %v", err)
		}
	})
}

func TestSafeExtractUnsafeDestination(t *testing.T) {
	root := t.TempDir()
	zp := writeZipFile(t, root, "valid.zip", buildZipBytes(t, []testZipSpec{
		{name: "index.php", content: []byte("<?php echo 'new';")},
	}))

	t.Run("non_empty_directory_rejected_and_preserved", func(t *testing.T) {
		dest := filepath.Join(root, "existing-project")
		if err := os.MkdirAll(dest, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		sentinelFile := filepath.Join(dest, "important.php")
		if err := os.WriteFile(sentinelFile, []byte("DO NOT OVERWRITE"), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		_, err := SafeExtract(context.Background(), zp, dest, DefaultLimits())
		if !errors.Is(err, ErrUnsafeDestination) {
			t.Fatalf("expected ErrUnsafeDestination, got: %v", err)
		}

		got, err := os.ReadFile(sentinelFile)
		if err != nil || string(got) != "DO NOT OVERWRITE" {
			t.Fatalf("existing file was modified or lost: %q, err=%v", string(got), err)
		}
		if _, statErr := os.Stat(filepath.Join(dest, "index.php")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("index.php should never have been extracted into non-empty dir")
		}
	})

	t.Run("destination_is_regular_file", func(t *testing.T) {
		fileDest := filepath.Join(root, "not-a-dir")
		if err := os.WriteFile(fileDest, []byte("x"), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		_, err := SafeExtract(context.Background(), zp, fileDest, DefaultLimits())
		if !errors.Is(err, ErrUnsafeDestination) {
			t.Fatalf("expected ErrUnsafeDestination, got: %v", err)
		}
	})

	t.Run("destination_is_symlink", func(t *testing.T) {
		realTarget := filepath.Join(root, "real-empty")
		if err := os.MkdirAll(realTarget, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		linkDest := filepath.Join(root, "link-dest")
		if err := os.Symlink(realTarget, linkDest); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation unavailable on this Windows environment: %v", err)
			}
			t.Fatalf("Symlink: %v", err)
		}
		_, err := SafeExtract(context.Background(), zp, linkDest, DefaultLimits())
		if !errors.Is(err, ErrUnsafeDestination) {
			t.Fatalf("expected ErrUnsafeDestination for symlink dest, got: %v", err)
		}
	})

	t.Run("empty_destination_path", func(t *testing.T) {
		_, err := SafeExtract(context.Background(), zp, "   ", DefaultLimits())
		if !errors.Is(err, ErrUnsafeDestination) {
			t.Fatalf("expected ErrUnsafeDestination, got: %v", err)
		}
	})
}

func TestSafeExtractInvalidArchive(t *testing.T) {
	root := t.TempDir()

	t.Run("missing_archive", func(t *testing.T) {
		_, err := SafeExtract(context.Background(), filepath.Join(root, "nope.zip"), filepath.Join(root, "out1"), DefaultLimits())
		if !errors.Is(err, ErrInvalidArchive) {
			t.Fatalf("expected ErrInvalidArchive, got: %v", err)
		}
	})

	t.Run("corrupt_archive", func(t *testing.T) {
		bad := writeZipFile(t, root, "corrupt.zip", []byte("not a zip archive at all"))
		_, err := SafeExtract(context.Background(), bad, filepath.Join(root, "out2"), DefaultLimits())
		if !errors.Is(err, ErrInvalidArchive) {
			t.Fatalf("expected ErrInvalidArchive, got: %v", err)
		}
	})

	t.Run("directory_as_archive", func(t *testing.T) {
		dirPath := filepath.Join(root, "dir.zip")
		if err := os.MkdirAll(dirPath, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		_, err := SafeExtract(context.Background(), dirPath, filepath.Join(root, "out3"), DefaultLimits())
		if !errors.Is(err, ErrInvalidArchive) {
			t.Fatalf("expected ErrInvalidArchive, got: %v", err)
		}
	})
}

func TestCreateAndVerifyZIPNegativeCases(t *testing.T) {
	t.Run("output_zip_inside_source_dir", func(t *testing.T) {
		root := t.TempDir()
		srcDir := filepath.Join(root, "project")
		if err := os.MkdirAll(srcDir, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "index.php"), []byte("<?php"), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		insideTargets := []string{
			filepath.Join(srcDir, "out.zip"),
			filepath.Join(srcDir, "nested", "newdir", "out.zip"),
			srcDir,
		}
		for _, target := range insideTargets {
			res, err := CreateAndVerifyZIP(context.Background(), srcDir, target, DefaultLimits())
			if !errors.Is(err, ErrUnsafeDestination) {
				t.Fatalf("target %q: expected ErrUnsafeDestination, got: %v", target, err)
			}
			if res.Verified {
				t.Fatalf("expected Verified=false on error")
			}
		}
	})

	t.Run("output_zip_via_symlink_into_source_dir", func(t *testing.T) {
		root := t.TempDir()
		srcDir := filepath.Join(root, "project")
		if err := os.MkdirAll(srcDir, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		linkToSrc := filepath.Join(root, "alias")
		if err := os.Symlink(srcDir, linkToSrc); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation unavailable: %v", err)
			}
			t.Fatalf("Symlink: %v", err)
		}
		_, err := CreateAndVerifyZIP(context.Background(), srcDir, filepath.Join(linkToSrc, "out.zip"), DefaultLimits())
		if !errors.Is(err, ErrUnsafeDestination) {
			t.Fatalf("expected ErrUnsafeDestination via symlink alias, got: %v", err)
		}
	})

	t.Run("sibling_prefix_allowed", func(t *testing.T) {
		root := t.TempDir()
		srcDir := filepath.Join(root, "proj")
		if err := os.MkdirAll(srcDir, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "index.php"), []byte("<?php"), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		outZip := filepath.Join(root, "proj-archive.zip")
		res, err := CreateAndVerifyZIP(context.Background(), srcDir, outZip, DefaultLimits())
		if err != nil {
			t.Fatalf("expected sibling prefix output path to succeed, got: %v", err)
		}
		if !res.Verified {
			t.Fatalf("expected Verified=true")
		}
	})

	t.Run("symlink_inside_source_dir_rejected", func(t *testing.T) {
		root := t.TempDir()
		srcDir := filepath.Join(root, "src")
		if err := os.MkdirAll(srcDir, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		outside := filepath.Join(root, "secret.txt")
		if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := os.Symlink(outside, filepath.Join(srcDir, "leak.txt")); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation unavailable: %v", err)
			}
			t.Fatalf("Symlink: %v", err)
		}

		_, err := CreateAndVerifyZIP(context.Background(), srcDir, filepath.Join(root, "out.zip"), DefaultLimits())
		if !errors.Is(err, ErrSymlinkOrSpecial) {
			t.Fatalf("expected ErrSymlinkOrSpecial, got: %v", err)
		}
	})

	t.Run("source_dir_case_collision_rejected_on_case_sensitive_fs", func(t *testing.T) {
		root := t.TempDir()
		srcDir := filepath.Join(root, "src")
		if err := os.MkdirAll(srcDir, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		p1 := filepath.Join(srcDir, "User.php")
		p2 := filepath.Join(srcDir, "user.php")
		if err := os.WriteFile(p1, []byte("A"), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := os.WriteFile(p2, []byte("B"), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		// Check if filesystem actually stored two distinct files (Linux) vs overwrote one (Windows/macOS).
		entries, err := os.ReadDir(srcDir)
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		if len(entries) < 2 {
			t.Skip("case-insensitive host filesystem cannot create simultaneous case-colliding source files")
		}

		_, err = CreateAndVerifyZIP(context.Background(), srcDir, filepath.Join(root, "out.zip"), DefaultLimits())
		if !errors.Is(err, ErrDuplicatePath) {
			t.Fatalf("expected ErrDuplicatePath, got: %v", err)
		}
	})

	t.Run("source_limits_enforced", func(t *testing.T) {
		root := t.TempDir()
		srcDir := filepath.Join(root, "src")
		if err := os.MkdirAll(srcDir, 0o755); err != nil {
			t.Fatalf("MkdirAll: %v", err)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "a.php"), []byte("1234567890"), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		if err := os.WriteFile(filepath.Join(srcDir, "b.php"), []byte("1234567890"), 0o644); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}

		lim := DefaultLimits()
		lim.MaxFiles = 1
		if _, err := CreateAndVerifyZIP(context.Background(), srcDir, filepath.Join(root, "out1.zip"), lim); !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("expected ErrResourceLimit for MaxFiles, got: %v", err)
		}

		lim = DefaultLimits()
		lim.MaxFileBytes = 5
		if _, err := CreateAndVerifyZIP(context.Background(), srcDir, filepath.Join(root, "out2.zip"), lim); !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("expected ErrResourceLimit for MaxFileBytes, got: %v", err)
		}

		lim = DefaultLimits()
		lim.MaxTotalBytes = 15
		if _, err := CreateAndVerifyZIP(context.Background(), srcDir, filepath.Join(root, "out3.zip"), lim); !errors.Is(err, ErrResourceLimit) {
			t.Fatalf("expected ErrResourceLimit for MaxTotalBytes, got: %v", err)
		}
	})
}

func TestVerifyArchiveInventoryTamperDetection(t *testing.T) {
	root := t.TempDir()
	content := []byte("<?php return 'authentic';\n")
	zp := writeZipFile(t, root, "ok.zip", buildZipBytes(t, []testZipSpec{
		{name: "app/index.php", content: content},
	}))

	goodInv := []ExtractedFile{
		{RelPath: "app/index.php", SizeBytes: int64(len(content)), SHA256: sha256Hex(content)},
	}
	if err := verifyArchiveInventory(context.Background(), zp, goodInv, DefaultLimits()); err != nil {
		t.Fatalf("expected good inventory verification to succeed, got: %v", err)
	}

	// Wrong SHA-256 must return ErrIntegrityMismatch.
	wrongSHA := []ExtractedFile{
		{RelPath: "app/index.php", SizeBytes: int64(len(content)), SHA256: strings.Repeat("0", 64)},
	}
	if err := verifyArchiveInventory(context.Background(), zp, wrongSHA, DefaultLimits()); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected ErrIntegrityMismatch on hash mismatch, got: %v", err)
	}

	// Wrong size must return ErrIntegrityMismatch.
	wrongSize := []ExtractedFile{
		{RelPath: "app/index.php", SizeBytes: int64(len(content)) + 1, SHA256: sha256Hex(content)},
	}
	if err := verifyArchiveInventory(context.Background(), zp, wrongSize, DefaultLimits()); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected ErrIntegrityMismatch on size mismatch, got: %v", err)
	}

	// Wrong path must return ErrIntegrityMismatch.
	wrongPath := []ExtractedFile{
		{RelPath: "app/other.php", SizeBytes: int64(len(content)), SHA256: sha256Hex(content)},
	}
	if err := verifyArchiveInventory(context.Background(), zp, wrongPath, DefaultLimits()); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected ErrIntegrityMismatch on path mismatch, got: %v", err)
	}

	// Missing entry must return ErrIntegrityMismatch.
	if err := verifyArchiveInventory(context.Background(), zp, nil, DefaultLimits()); !errors.Is(err, ErrIntegrityMismatch) {
		t.Fatalf("expected ErrIntegrityMismatch on count mismatch, got: %v", err)
	}
}

func TestContextCancellation(t *testing.T) {
	root := t.TempDir()
	srcDir := filepath.Join(root, "src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "index.php"), []byte("<?php echo 'ok';"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	zp := writeZipFile(t, root, "ok.zip", buildZipBytes(t, []testZipSpec{
		{name: "index.php", content: []byte("<?php echo 'ok';")},
	}))

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := SafeExtract(canceledCtx, zp, filepath.Join(root, "out"), DefaultLimits()); !errors.Is(err, context.Canceled) {
		t.Fatalf("SafeExtract canceled ctx: expected context.Canceled, got: %v", err)
	}
	if _, err := CreateAndVerifyZIP(canceledCtx, srcDir, filepath.Join(root, "pkg.zip"), DefaultLimits()); !errors.Is(err, context.Canceled) {
		t.Fatalf("CreateAndVerifyZIP canceled ctx: expected context.Canceled, got: %v", err)
	}

	expiredCtx, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	if _, err := SafeExtract(expiredCtx, zp, filepath.Join(root, "out2"), DefaultLimits()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("SafeExtract expired ctx: expected context.DeadlineExceeded, got: %v", err)
	}
}

func FuzzSafeArchiveExtract(f *testing.F) {
	// Seed corpus with valid, adversarial, and malformed ZIP inputs.
	f.Add(buildZipBytes(f, []testZipSpec{
		{name: "app/index.php", content: []byte("<?php echo 'ok';\n")},
	}))
	f.Add(buildZipBytes(f, []testZipSpec{
		{name: "app/", mode: os.ModeDir | 0o755},
		{name: "app/a.php", content: []byte("<?php return 1;")},
		{name: "app/b.php", content: []byte("<?php return 2;")},
	}))
	f.Add(buildZipBytes(f, []testZipSpec{
		{name: "../escape.php", content: []byte("evil")},
	}))
	f.Add(buildZipBytes(f, []testZipSpec{
		{name: "link.php", content: []byte("/etc/passwd"), mode: os.ModeSymlink | 0o777},
	}))
	f.Add(buildZipBytes(f, []testZipSpec{
		{name: "App/A.php", content: []byte("1")},
		{name: "app/a.php", content: []byte("2")},
	}))
	f.Add(buildZipBytes(f, []testZipSpec{
		{name: "bomb.bin", content: bytes.Repeat([]byte("A"), 32*1024)},
	}))
	f.Add([]byte("PK\x03\x04\x14\x00\x00\x00"))
	f.Add([]byte{})
	f.Add([]byte("not a zip"))

	lim := Limits{
		MaxFiles:            64,
		MaxFileBytes:        64 * 1024,
		MaxTotalBytes:       256 * 1024,
		MaxCompressionRatio: 50.0,
		MaxDepth:            8,
		MaxPathLength:       256,
		AllowEncrypted:      false,
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		sandbox := t.TempDir()
		canonicalSandbox, err := filepath.EvalSymlinks(sandbox)
		if err != nil {
			t.Fatalf("EvalSymlinks(sandbox): %v", err)
		}

		canaryPath := filepath.Join(canonicalSandbox, "canary.txt")
		if err := os.WriteFile(canaryPath, []byte("untouched"), 0o644); err != nil {
			t.Fatalf("write canary: %v", err)
		}

		zipPath := filepath.Join(canonicalSandbox, "fuzz.zip")
		if err := os.WriteFile(zipPath, data, 0o644); err != nil {
			t.Fatalf("write fuzz.zip: %v", err)
		}

		destDir := filepath.Join(canonicalSandbox, "out")
		res, extractErr := SafeExtract(context.Background(), zipPath, destDir, lim)

		// Canary must NEVER be modified.
		canaryBytes, err := os.ReadFile(canaryPath)
		if err != nil || string(canaryBytes) != "untouched" {
			t.Fatalf("canary corrupted or deleted: %q, err=%v", string(canaryBytes), err)
		}

		// No files may ever be created in sandbox outside destDir.
		topEntries, err := os.ReadDir(canonicalSandbox)
		if err != nil {
			t.Fatalf("ReadDir(sandbox): %v", err)
		}
		for _, e := range topEntries {
			name := e.Name()
			if name != "canary.txt" && name != "fuzz.zip" && name != "out" {
				t.Fatalf("SafeExtract wrote outside destDir: unexpected entry %q", name)
			}
		}

		if extractErr != nil {
			if _, statErr := os.Stat(destDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("destDir %q left behind after SafeExtract error %v", destDir, extractErr)
			}
			return
		}

		// On success, verify strict containment, no symlinks, and exact inventory match.
		if res.FileCount != len(res.Files) || res.FileCount > lim.MaxFiles || res.TotalBytes > lim.MaxTotalBytes {
			t.Fatalf("invalid ExtractResult bounds: %+v", res)
		}

		diskFiles := 0
		walkErr := filepath.WalkDir(res.DestDir, func(p string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if p == res.DestDir {
				return nil
			}
			info, lstatErr := os.Lstat(p)
			if lstatErr != nil {
				return lstatErr
			}
			if info.Mode()&os.ModeSymlink != 0 {
				t.Fatalf("extracted symlink found at %q", p)
			}
			resolved, evalErr := filepath.EvalSymlinks(p)
			if evalErr != nil {
				return evalErr
			}
			if err := verifyPathContained(res.DestDir, resolved); err != nil {
				t.Fatalf("extracted path %q escaped destDir %q: %v", resolved, res.DestDir, err)
			}
			if !info.IsDir() {
				diskFiles++
			}
			return nil
		})
		if walkErr != nil {
			t.Fatalf("WalkDir(destDir): %v", walkErr)
		}
		if diskFiles != res.FileCount {
			t.Fatalf("disk file count %d != ExtractResult.FileCount %d", diskFiles, res.FileCount)
		}
	})
}
