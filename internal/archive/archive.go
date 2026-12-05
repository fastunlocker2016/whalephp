package archive

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// DefaultMaxFiles is the default maximum number of regular files allowed in an archive.
	DefaultMaxFiles = 25000
	// DefaultMaxFileBytes is the default maximum uncompressed size per file (10 MiB).
	DefaultMaxFileBytes = 10 * 1024 * 1024
	// DefaultMaxTotalBytes is the default maximum aggregate uncompressed size (256 MiB).
	DefaultMaxTotalBytes = 256 * 1024 * 1024
	// DefaultMaxCompressionRatio is the default uncompressed/compressed ratio ceiling to detect ZIP bombs.
	DefaultMaxCompressionRatio = 100.0
	// DefaultMaxDepth is the default maximum number of path segments (nesting depth).
	DefaultMaxDepth = 32
	// DefaultMaxPathLength is the default maximum byte length of a normalized relative path.
	DefaultMaxPathLength = 512

	// ratioCheckMinBytes avoids false positives on tiny compressible files while catching true ZIP bombs.
	ratioCheckMinBytes = 1024

	// zipEncryptedFlag is bit 0 of the ZIP general purpose bit flag (PKWARE APPNOTE 4.4.4).
	zipEncryptedFlag uint16 = 0x1
	// zipStrongEncryptedFlag is bit 6 of the ZIP general purpose bit flag (PKWARE APPNOTE 4.4.4).
	zipStrongEncryptedFlag uint16 = 0x40
	// zipMethodWinZipAES is compression method 99 used by WinZip AES-encrypted entries.
	zipMethodWinZipAES uint16 = 99

	// forbiddenModeBits rejects symlinks, FIFOs, devices, sockets, irregular files, and setuid/setgid bits.
	forbiddenModeBits = os.ModeSymlink |
		os.ModeNamedPipe |
		os.ModeSocket |
		os.ModeDevice |
		os.ModeCharDevice |
		os.ModeIrregular |
		os.ModeSetuid |
		os.ModeSetgid

	// streamBufSize is the chunk size used for context-aware bounded streaming.
	streamBufSize = 32 * 1024
)

var (
	// ErrInvalidArchive indicates the archive is missing, unreadable, malformed, or not a valid ZIP.
	ErrInvalidArchive = errors.New("invalid archive")
	// ErrPathTraversal indicates an entry path violates traversal, containment, or cross-platform naming rules.
	ErrPathTraversal = errors.New("path traversal or unsafe path")
	// ErrSymlinkOrSpecial indicates a symlink or unsupported special file (FIFO, device, socket, setuid/setgid) was rejected.
	ErrSymlinkOrSpecial = errors.New("symlink or special file rejected")
	// ErrDuplicatePath indicates duplicate normalized paths, case-insensitive collisions, or file/directory conflicts.
	ErrDuplicatePath = errors.New("duplicate or colliding archive path")
	// ErrEncryptedEntry indicates an encrypted ZIP entry was encountered when AllowEncrypted is false.
	ErrEncryptedEntry = errors.New("encrypted archive entry rejected")
	// ErrResourceLimit indicates an archive or directory exceeded configured count, size, depth, path length, or ratio limits.
	ErrResourceLimit = errors.New("archive resource limit exceeded")
	// ErrIntegrityMismatch indicates reopen verification failed to match expected paths, sizes, or SHA-256 hashes.
	ErrIntegrityMismatch = errors.New("archive integrity verification mismatch")
	// ErrUnsafeDestination indicates the destination directory is non-empty/invalid or the output archive overlaps the source directory.
	ErrUnsafeDestination = errors.New("unsafe archive destination")

	// deterministicZipModTime is the minimum valid DOS ZIP timestamp for reproducible archive output.
	deterministicZipModTime = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
)

// Limits defines hard security and resource bounds for archive extraction and creation.
type Limits struct {
	MaxFiles            int     `json:"max_files"`
	MaxFileBytes        int64   `json:"max_file_bytes"`
	MaxTotalBytes       int64   `json:"max_total_bytes"`
	MaxCompressionRatio float64 `json:"max_compression_ratio"`
	MaxDepth            int     `json:"max_depth"`
	MaxPathLength       int     `json:"max_path_length"`
	AllowEncrypted      bool    `json:"allow_encrypted"`
}

// DefaultLimits returns conservative fail-closed archive limits.
func DefaultLimits() Limits {
	return Limits{
		MaxFiles:            DefaultMaxFiles,
		MaxFileBytes:        DefaultMaxFileBytes,
		MaxTotalBytes:       DefaultMaxTotalBytes,
		MaxCompressionRatio: DefaultMaxCompressionRatio,
		MaxDepth:            DefaultMaxDepth,
		MaxPathLength:       DefaultMaxPathLength,
		AllowEncrypted:      false,
	}
}

// Validate verifies all resource limits are positive and finite.
func (l Limits) Validate() error {
	if l.MaxFiles <= 0 {
		return fmt.Errorf("%w: max_files must be > 0", ErrResourceLimit)
	}
	if l.MaxFileBytes <= 0 {
		return fmt.Errorf("%w: max_file_bytes must be > 0", ErrResourceLimit)
	}
	if l.MaxTotalBytes <= 0 {
		return fmt.Errorf("%w: max_total_bytes must be > 0", ErrResourceLimit)
	}
	if math.IsNaN(l.MaxCompressionRatio) || math.IsInf(l.MaxCompressionRatio, 0) || l.MaxCompressionRatio < 1.0 {
		return fmt.Errorf("%w: max_compression_ratio must be finite and >= 1.0", ErrResourceLimit)
	}
	if l.MaxDepth <= 0 {
		return fmt.Errorf("%w: max_depth must be > 0", ErrResourceLimit)
	}
	if l.MaxPathLength <= 0 {
		return fmt.Errorf("%w: max_path_length must be > 0", ErrResourceLimit)
	}
	return nil
}

// ExtractedFile records the canonical POSIX relative path, byte size, and SHA-256 digest of a file.
type ExtractedFile struct {
	RelPath   string `json:"rel_path"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

// ExtractResult describes the verified output of SafeExtract.
type ExtractResult struct {
	DestDir       string          `json:"dest_dir"`
	Files         []ExtractedFile `json:"files"`
	FileCount     int             `json:"file_count"`
	TotalBytes    int64           `json:"total_bytes"`
	ArchiveSHA256 string          `json:"archive_sha256"`
}

// PackageResult describes the verified output of CreateAndVerifyZIP.
type PackageResult struct {
	ArchivePath   string          `json:"archive_path"`
	FileCount     int             `json:"file_count"`
	TotalBytes    int64           `json:"total_bytes"`
	ArchiveSHA256 string          `json:"archive_sha256"`
	Files         []ExtractedFile `json:"files"`
	Verified      bool            `json:"verified"`
}

type plannedEntry struct {
	file    *zip.File
	relPath string
	isDir   bool
}

// SafeExtract validates every ZIP entry before writing any bytes, enforces strict path containment,
// rejects symlinks/special files/duplicates/case-collisions/encrypted entries/ZIP bombs, enforces
// actual streamed byte limits (never trusting ZIP header sizes alone), and cleans up partial output on error.
func SafeExtract(ctx context.Context, zipPath, destDir string, limits Limits) (res ExtractResult, retErr error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ExtractResult{}, err
	}
	if err := limits.Validate(); err != nil {
		return ExtractResult{}, err
	}
	if strings.TrimSpace(zipPath) == "" {
		return ExtractResult{}, fmt.Errorf("%w: archive path is empty", ErrInvalidArchive)
	}
	if strings.TrimSpace(destDir) == "" {
		return ExtractResult{}, fmt.Errorf("%w: destination directory is empty", ErrUnsafeDestination)
	}

	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return ExtractResult{}, fmt.Errorf("%w: resolve destination: %v", ErrUnsafeDestination, err)
	}

	// Verify destDir is either non-existent or an existing empty non-symlink directory.
	destExisted := false
	destInfo, err := os.Lstat(absDest)
	if err == nil {
		if destInfo.Mode()&os.ModeSymlink != 0 {
			return ExtractResult{}, fmt.Errorf("%w: destination directory cannot be a symlink", ErrUnsafeDestination)
		}
		if !destInfo.IsDir() {
			return ExtractResult{}, fmt.Errorf("%w: destination path exists and is not a directory", ErrUnsafeDestination)
		}
		entries, readErr := os.ReadDir(absDest)
		if readErr != nil {
			return ExtractResult{}, fmt.Errorf("%w: read destination directory: %v", ErrUnsafeDestination, readErr)
		}
		if len(entries) > 0 {
			return ExtractResult{}, fmt.Errorf("%w: destination directory must be empty", ErrUnsafeDestination)
		}
		destExisted = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return ExtractResult{}, fmt.Errorf("%w: inspect destination directory: %v", ErrUnsafeDestination, err)
	}

	// Verify archive file exists and is a regular file before reading.
	zipStat, err := os.Stat(zipPath)
	if err != nil {
		return ExtractResult{}, fmt.Errorf("%w: stat archive: %v", ErrInvalidArchive, err)
	}
	if !zipStat.Mode().IsRegular() {
		return ExtractResult{}, fmt.Errorf("%w: archive path is not a regular file", ErrInvalidArchive)
	}

	archiveSHA256, err := hashFileSHA256(ctx, zipPath)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return ExtractResult{}, err
		}
		return ExtractResult{}, fmt.Errorf("%w: hash archive: %v", ErrInvalidArchive, err)
	}

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return ExtractResult{}, fmt.Errorf("%w: open zip: %v", ErrInvalidArchive, err)
	}
	defer func() {
		_ = zr.Close()
	}()

	// Pre-inspection pass: inspect EVERY entry before creating directories or writing bytes.
	plan, err := inspectZipEntries(ctx, zr.File, limits)
	if err != nil {
		return ExtractResult{}, err
	}

	// Create destDir only after full pre-inspection succeeds.
	if !destExisted {
		if err := os.MkdirAll(absDest, 0o755); err != nil {
			return ExtractResult{}, fmt.Errorf("%w: create destination directory: %v", ErrUnsafeDestination, err)
		}
	}

	canonicalDest, err := filepath.EvalSymlinks(absDest)
	if err != nil {
		if !destExisted {
			_ = os.RemoveAll(absDest)
		}
		return ExtractResult{}, fmt.Errorf("%w: canonicalize destination directory: %v", ErrUnsafeDestination, err)
	}

	// Re-check emptiness after canonicalization to close TOCTOU window.
	if destExisted {
		entries, readErr := os.ReadDir(canonicalDest)
		if readErr != nil {
			return ExtractResult{}, fmt.Errorf("%w: re-verify destination directory: %v", ErrUnsafeDestination, readErr)
		}
		if len(entries) > 0 {
			return ExtractResult{}, fmt.Errorf("%w: destination directory became non-empty", ErrUnsafeDestination)
		}
	}

	// Ensure partial extraction is completely cleaned up on any subsequent failure.
	defer func() {
		if retErr != nil {
			if !destExisted {
				_ = os.RemoveAll(canonicalDest)
			} else {
				_ = removeDirContents(canonicalDest)
			}
		}
	}()

	extractedFiles := make([]ExtractedFile, 0, len(plan))
	var actualTotal int64

	for _, pe := range plan {
		if err := ctx.Err(); err != nil {
			return ExtractResult{}, err
		}

		targetPath := filepath.Join(canonicalDest, filepath.FromSlash(pe.relPath))
		if err := verifyPathContained(canonicalDest, targetPath); err != nil {
			return ExtractResult{}, err
		}

		if pe.isDir {
			if err := os.MkdirAll(targetPath, 0o755); err != nil {
				return ExtractResult{}, fmt.Errorf("%w: create directory %q: %v", ErrUnsafeDestination, pe.relPath, err)
			}
			resolvedDir, err := filepath.EvalSymlinks(targetPath)
			if err != nil {
				return ExtractResult{}, fmt.Errorf("%w: resolve extracted directory %q: %v", ErrUnsafeDestination, pe.relPath, err)
			}
			if err := verifyPathContained(canonicalDest, resolvedDir); err != nil {
				return ExtractResult{}, err
			}
			continue
		}

		parentDir := filepath.Dir(targetPath)
		if err := os.MkdirAll(parentDir, 0o755); err != nil {
			return ExtractResult{}, fmt.Errorf("%w: create parent directory for %q: %v", ErrUnsafeDestination, pe.relPath, err)
		}
		resolvedParent, err := filepath.EvalSymlinks(parentDir)
		if err != nil {
			return ExtractResult{}, fmt.Errorf("%w: resolve parent directory for %q: %v", ErrUnsafeDestination, pe.relPath, err)
		}
		if resolvedParent != canonicalDest {
			if err := verifyPathContained(canonicalDest, resolvedParent); err != nil {
				return ExtractResult{}, err
			}
		}

		written, digest, err := extractSingleEntry(ctx, pe, targetPath, actualTotal, limits)
		if err != nil {
			return ExtractResult{}, err
		}

		actualTotal += written
		extractedFiles = append(extractedFiles, ExtractedFile{
			RelPath:   pe.relPath,
			SizeBytes: written,
			SHA256:    digest,
		})
	}

	sort.Slice(extractedFiles, func(i, j int) bool {
		return extractedFiles[i].RelPath < extractedFiles[j].RelPath
	})

	return ExtractResult{
		DestDir:       canonicalDest,
		Files:         extractedFiles,
		FileCount:     len(extractedFiles),
		TotalBytes:    actualTotal,
		ArchiveSHA256: archiveSHA256,
	}, nil
}

func inspectZipEntries(ctx context.Context, files []*zip.File, limits Limits) ([]plannedEntry, error) {
	// Bound explicit directory entries as well to prevent directory-entry flood attacks
	// and avoid unbounded map/slice pre-allocation on maliciously large central directories.
	maxAllowedDirs := int64(limits.MaxFiles) * int64(limits.MaxDepth)
	if maxAllowedDirs <= 0 || maxAllowedDirs > 1_000_000 {
		maxAllowedDirs = 1_000_000
	}
	maxTotalEntries := int64(limits.MaxFiles) + maxAllowedDirs
	if int64(len(files)) > maxTotalEntries {
		return nil, fmt.Errorf("%w: archive entry count %d exceeds maximum allowed entries %d", ErrResourceLimit, len(files), maxTotalEntries)
	}

	initCap := len(files)
	if initCap > 4096 {
		initCap = 4096
	}
	seenExact := make(map[string]struct{}, initCap)
	seenFold := make(map[string]string, initCap)
	fileFoldSet := make(map[string]struct{}, initCap)
	dirExactByFold := make(map[string]string)

	plan := make([]plannedEntry, 0, initCap)
	var fileCount int
	var dirCount int64
	var declaredTotal uint64
	maxTotalU64 := uint64(limits.MaxTotalBytes)
	maxFileU64 := uint64(limits.MaxFileBytes)

	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if !limits.AllowEncrypted && isEncryptedEntry(f) {
			return nil, fmt.Errorf("%w: entry %q has encryption flags set", ErrEncryptedEntry, f.Name)
		}

		mode := f.Mode()
		if isForbiddenMode(mode) {
			return nil, fmt.Errorf("%w: entry %q has forbidden mode %s", ErrSymlinkOrSpecial, f.Name, mode.String())
		}

		isDir := f.FileInfo().IsDir()
		if !isDir && !mode.IsRegular() {
			return nil, fmt.Errorf("%w: entry %q has non-regular mode %s", ErrSymlinkOrSpecial, f.Name, mode.String())
		}

		relPath, err := validateArchivePath(f.Name, isDir, limits.MaxDepth, limits.MaxPathLength)
		if err != nil {
			return nil, err
		}

		// Reject exact duplicates and case-insensitive collisions.
		if _, exists := seenExact[relPath]; exists {
			return nil, fmt.Errorf("%w: duplicate path %q", ErrDuplicatePath, relPath)
		}
		foldPath := strings.ToLower(relPath)
		if prev, exists := seenFold[foldPath]; exists {
			return nil, fmt.Errorf("%w: case-insensitive collision between %q and %q", ErrDuplicatePath, prev, relPath)
		}

		// Register and verify ancestor directory consistency (prevents App/A.php vs app/B.php
		// and file/directory collisions such as file "app" vs "app/index.php").
		segments := strings.Split(relPath, "/")
		ancestorLimit := len(segments) - 1
		if isDir {
			ancestorLimit = len(segments)
		}
		for i := 1; i <= ancestorLimit; i++ {
			dirExact := strings.Join(segments[:i], "/")
			dirFold := strings.ToLower(dirExact)
			if _, isFile := fileFoldSet[dirFold]; isFile {
				return nil, fmt.Errorf("%w: directory %q collides with file path", ErrDuplicatePath, dirExact)
			}
			if existing, ok := dirExactByFold[dirFold]; ok && existing != dirExact {
				return nil, fmt.Errorf("%w: inconsistent directory casing between %q and %q", ErrDuplicatePath, existing, dirExact)
			}
			dirExactByFold[dirFold] = dirExact
		}
		if !isDir {
			if _, isDirAlready := dirExactByFold[foldPath]; isDirAlready {
				return nil, fmt.Errorf("%w: file %q collides with directory path", ErrDuplicatePath, relPath)
			}
			fileFoldSet[foldPath] = struct{}{}
		}

		seenExact[relPath] = struct{}{}
		seenFold[foldPath] = relPath

		if isDir {
			dirCount++
			if dirCount > maxAllowedDirs {
				return nil, fmt.Errorf("%w: directory entry count %d exceeds limit %d", ErrResourceLimit, dirCount, maxAllowedDirs)
			}
			if f.UncompressedSize64 > 0 {
				return nil, fmt.Errorf("%w: directory entry %q carries unexpected payload (%d bytes)", ErrInvalidArchive, relPath, f.UncompressedSize64)
			}
			plan = append(plan, plannedEntry{file: f, relPath: relPath, isDir: true})
			continue
		}

		fileCount++
		if fileCount > limits.MaxFiles {
			return nil, fmt.Errorf("%w: file count %d exceeds max_files %d", ErrResourceLimit, fileCount, limits.MaxFiles)
		}

		if f.UncompressedSize64 > maxFileU64 {
			return nil, fmt.Errorf("%w: entry %q declared size %d exceeds max_file_bytes %d", ErrResourceLimit, relPath, f.UncompressedSize64, limits.MaxFileBytes)
		}
		if maxTotalU64-declaredTotal < f.UncompressedSize64 {
			return nil, fmt.Errorf("%w: aggregate declared size exceeds max_total_bytes %d", ErrResourceLimit, limits.MaxTotalBytes)
		}
		declaredTotal += f.UncompressedSize64

		if f.UncompressedSize64 > ratioCheckMinBytes {
			compressed := f.CompressedSize64
			if compressed == 0 {
				compressed = 1
			}
			ratio := float64(f.UncompressedSize64) / float64(compressed)
			if ratio > limits.MaxCompressionRatio {
				return nil, fmt.Errorf("%w: entry %q compression ratio %.2f exceeds limit %.2f", ErrResourceLimit, relPath, ratio, limits.MaxCompressionRatio)
			}
		}

		plan = append(plan, plannedEntry{file: f, relPath: relPath, isDir: false})
	}

	return plan, nil
}

func extractSingleEntry(ctx context.Context, pe plannedEntry, targetPath string, actualTotal int64, limits Limits) (int64, string, error) {
	remainingTotal := limits.MaxTotalBytes - actualTotal
	if remainingTotal < 0 {
		return 0, "", fmt.Errorf("%w: aggregate extracted bytes exceed max_total_bytes %d", ErrResourceLimit, limits.MaxTotalBytes)
	}

	streamLimit := limits.MaxFileBytes
	if remainingTotal < streamLimit {
		streamLimit = remainingTotal
	}

	// Also bound streaming by the maximum bytes permitted under MaxCompressionRatio
	// so spoofed-header ZIP bombs abort immediately without decompressing megabytes.
	compressed := pe.file.CompressedSize64
	if compressed == 0 {
		compressed = 1
	}
	ratioMaxFloat := float64(compressed) * limits.MaxCompressionRatio
	if !math.IsInf(ratioMaxFloat, 0) && !math.IsNaN(ratioMaxFloat) && ratioMaxFloat < float64(streamLimit) {
		ratioCap := int64(math.Ceil(ratioMaxFloat))
		if ratioCap < ratioCheckMinBytes {
			ratioCap = ratioCheckMinBytes
		}
		if ratioCap < streamLimit {
			streamLimit = ratioCap
		}
	}

	rc, err := pe.file.Open()
	if err != nil {
		return 0, "", fmt.Errorf("%w: open entry %q: %v", ErrInvalidArchive, pe.relPath, err)
	}
	defer func() {
		_ = rc.Close()
	}()

	outFile, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, sanitizeFilePerm(pe.file.Mode()))
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return 0, "", fmt.Errorf("%w: target path %q already exists", ErrDuplicatePath, pe.relPath)
		}
		return 0, "", fmt.Errorf("%w: create extracted file %q: %v", ErrUnsafeDestination, pe.relPath, err)
	}

	hasher := sha256.New()
	limited := io.LimitReader(rc, streamLimit+1)
	written, copyErr := copyWithContext(ctx, io.MultiWriter(outFile, hasher), limited)
	closeErr := outFile.Close()

	if err := ctx.Err(); err != nil {
		return 0, "", err
	}
	if written > limits.MaxFileBytes {
		return 0, "", fmt.Errorf("%w: entry %q streamed %d bytes, exceeding max_file_bytes %d", ErrResourceLimit, pe.relPath, written, limits.MaxFileBytes)
	}
	if written > remainingTotal {
		return 0, "", fmt.Errorf("%w: aggregate extracted bytes exceed max_total_bytes %d", ErrResourceLimit, limits.MaxTotalBytes)
	}
	if written > ratioCheckMinBytes {
		actualRatio := float64(written) / float64(compressed)
		if actualRatio > limits.MaxCompressionRatio {
			return 0, "", fmt.Errorf("%w: entry %q streamed compression ratio %.2f exceeds limit %.2f", ErrResourceLimit, pe.relPath, actualRatio, limits.MaxCompressionRatio)
		}
	}
	if copyErr != nil {
		return 0, "", fmt.Errorf("%w: stream entry %q: %v", ErrInvalidArchive, pe.relPath, copyErr)
	}
	if closeErr != nil {
		return 0, "", fmt.Errorf("%w: close extracted file %q: %v", ErrUnsafeDestination, pe.relPath, closeErr)
	}
	if uint64(written) != pe.file.UncompressedSize64 {
		return 0, "", fmt.Errorf("%w: entry %q declared %d bytes but streamed %d bytes", ErrInvalidArchive, pe.relPath, pe.file.UncompressedSize64, written)
	}

	return written, hex.EncodeToString(hasher.Sum(nil)), nil
}

type sourceFileEntry struct {
	absPath string
	relPath string
	mode    os.FileMode
	size    int64
}

// CreateAndVerifyZIP walks srcDir deterministically (sorted POSIX paths, rejecting symlinks,
// special files, path collisions, and overlapping output paths), writes a reproducible ZIP
// atomically via temp file + rename, and reopens the generated ZIP to verify every entry path,
// size, and SHA-256 digest matches the source inventory. Verified is true ONLY after reopen
// verification succeeds.
func CreateAndVerifyZIP(ctx context.Context, srcDir, outZipPath string, limits Limits) (PackageResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return PackageResult{}, err
	}
	if err := limits.Validate(); err != nil {
		return PackageResult{}, err
	}
	if strings.TrimSpace(srcDir) == "" {
		return PackageResult{}, fmt.Errorf("%w: source directory is empty", ErrUnsafeDestination)
	}
	if strings.TrimSpace(outZipPath) == "" {
		return PackageResult{}, fmt.Errorf("%w: output archive path is empty", ErrUnsafeDestination)
	}

	absSrc, err := filepath.Abs(srcDir)
	if err != nil {
		return PackageResult{}, fmt.Errorf("%w: resolve source directory: %v", ErrUnsafeDestination, err)
	}
	srcLstat, err := os.Lstat(absSrc)
	if err != nil {
		return PackageResult{}, fmt.Errorf("%w: inspect source directory: %v", ErrUnsafeDestination, err)
	}
	if srcLstat.Mode()&os.ModeSymlink != 0 {
		return PackageResult{}, fmt.Errorf("%w: source directory cannot be a symlink", ErrSymlinkOrSpecial)
	}
	if !srcLstat.IsDir() {
		return PackageResult{}, fmt.Errorf("%w: source path is not a directory", ErrUnsafeDestination)
	}
	canonicalSrc, err := filepath.EvalSymlinks(absSrc)
	if err != nil {
		return PackageResult{}, fmt.Errorf("%w: canonicalize source directory: %v", ErrUnsafeDestination, err)
	}

	absOut, err := filepath.Abs(outZipPath)
	if err != nil {
		return PackageResult{}, fmt.Errorf("%w: resolve output archive path: %v", ErrUnsafeDestination, err)
	}
	if outInfo, err := os.Lstat(absOut); err == nil {
		if outInfo.Mode()&os.ModeSymlink != 0 {
			return PackageResult{}, fmt.Errorf("%w: output archive path cannot be a symlink", ErrUnsafeDestination)
		}
		if outInfo.IsDir() {
			return PackageResult{}, fmt.Errorf("%w: output archive path is a directory", ErrUnsafeDestination)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return PackageResult{}, fmt.Errorf("%w: inspect output archive path: %v", ErrUnsafeDestination, err)
	}

	resolvedOut, err := resolvePathWithMissingTail(absOut)
	if err != nil {
		return PackageResult{}, fmt.Errorf("%w: canonicalize output archive path: %v", ErrUnsafeDestination, err)
	}
	if isSameOrInside(canonicalSrc, resolvedOut) {
		return PackageResult{}, fmt.Errorf("%w: output archive path %q cannot reside inside source directory %q", ErrUnsafeDestination, outZipPath, srcDir)
	}

	entries, err := collectSourceFiles(ctx, canonicalSrc, limits)
	if err != nil {
		return PackageResult{}, err
	}

	outParent := filepath.Dir(resolvedOut)
	if err := os.MkdirAll(outParent, 0o755); err != nil {
		return PackageResult{}, fmt.Errorf("%w: create output parent directory: %v", ErrUnsafeDestination, err)
	}

	tmpFile, err := os.CreateTemp(outParent, ".wallphp-zip-*.tmp")
	if err != nil {
		return PackageResult{}, fmt.Errorf("%w: create temporary archive: %v", ErrUnsafeDestination, err)
	}
	tmpPath := tmpFile.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	inventory, totalBytes, err := writeZipEntries(ctx, tmpFile, entries, limits)
	if err != nil {
		return PackageResult{}, err
	}

	if err := tmpFile.Sync(); err != nil {
		return PackageResult{}, fmt.Errorf("%w: sync temporary archive: %v", ErrInvalidArchive, err)
	}
	if err := tmpFile.Close(); err != nil {
		return PackageResult{}, fmt.Errorf("%w: close temporary archive: %v", ErrInvalidArchive, err)
	}

	if err := os.Rename(tmpPath, resolvedOut); err != nil {
		return PackageResult{}, fmt.Errorf("%w: rename archive into place: %v", ErrUnsafeDestination, err)
	}
	renamed = true

	// Reopen generated ZIP and verify every entry path, size, and SHA-256 matches the source inventory.
	if err := verifyArchiveInventory(ctx, resolvedOut, inventory, limits); err != nil {
		_ = os.Remove(resolvedOut)
		return PackageResult{
			ArchivePath: resolvedOut,
			Verified:    false,
		}, err
	}

	archiveSHA256, err := hashFileSHA256(ctx, resolvedOut)
	if err != nil {
		_ = os.Remove(resolvedOut)
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return PackageResult{ArchivePath: resolvedOut, Verified: false}, err
		}
		return PackageResult{ArchivePath: resolvedOut, Verified: false}, fmt.Errorf("%w: hash output archive: %v", ErrInvalidArchive, err)
	}

	return PackageResult{
		ArchivePath:   resolvedOut,
		FileCount:     len(inventory),
		TotalBytes:    totalBytes,
		ArchiveSHA256: archiveSHA256,
		Files:         inventory,
		Verified:      true,
	}, nil
}

func collectSourceFiles(ctx context.Context, canonicalSrc string, limits Limits) ([]sourceFileEntry, error) {
	var collected []sourceFileEntry
	var totalBytes int64
	seenFold := make(map[string]string)
	fileFoldSet := make(map[string]struct{})
	dirExactByFold := make(map[string]string)

	var walk func(absDir, relDir string) error
	walk = func(absDir, relDir string) error {
		if err := ctx.Err(); err != nil {
			return err
		}

		dirEntries, err := os.ReadDir(absDir)
		if err != nil {
			return fmt.Errorf("%w: read source directory %q: %v", ErrUnsafeDestination, relDir, err)
		}

		for _, de := range dirEntries {
			if err := ctx.Err(); err != nil {
				return err
			}

			name := de.Name()
			candidateRel := name
			if relDir != "" {
				candidateRel = relDir + "/" + name
			}

			fullPath := filepath.Join(absDir, name)
			info, err := os.Lstat(fullPath)
			if err != nil {
				return fmt.Errorf("%w: inspect source entry %q: %v", ErrUnsafeDestination, candidateRel, err)
			}

			mode := info.Mode()
			if isForbiddenMode(mode) {
				return fmt.Errorf("%w: source entry %q has forbidden mode %s", ErrSymlinkOrSpecial, candidateRel, mode.String())
			}

			isDir := info.IsDir()
			if !isDir && !mode.IsRegular() {
				return fmt.Errorf("%w: source entry %q is not a regular file (%s)", ErrSymlinkOrSpecial, candidateRel, mode.String())
			}

			if err := verifyPathContained(canonicalSrc, fullPath); err != nil {
				return err
			}

			validRel, err := validateArchivePath(candidateRel, isDir, limits.MaxDepth, limits.MaxPathLength)
			if err != nil {
				return err
			}

			foldRel := strings.ToLower(validRel)
			if prev, exists := seenFold[foldRel]; exists {
				return fmt.Errorf("%w: case-insensitive collision between %q and %q", ErrDuplicatePath, prev, validRel)
			}

			if isDir {
				if _, existsAsFile := fileFoldSet[foldRel]; existsAsFile {
					return fmt.Errorf("%w: directory %q collides with file path", ErrDuplicatePath, validRel)
				}
				if prevDir, exists := dirExactByFold[foldRel]; exists && prevDir != validRel {
					return fmt.Errorf("%w: inconsistent directory casing between %q and %q", ErrDuplicatePath, prevDir, validRel)
				}
				dirExactByFold[foldRel] = validRel
				seenFold[foldRel] = validRel
				if err := walk(fullPath, validRel); err != nil {
					return err
				}
				continue
			}

			if _, existsAsDir := dirExactByFold[foldRel]; existsAsDir {
				return fmt.Errorf("%w: file %q collides with directory path", ErrDuplicatePath, validRel)
			}
			fileFoldSet[foldRel] = struct{}{}
			seenFold[foldRel] = validRel

			if len(collected) >= limits.MaxFiles {
				return fmt.Errorf("%w: source file count exceeds max_files %d", ErrResourceLimit, limits.MaxFiles)
			}
			size := info.Size()
			if size > limits.MaxFileBytes {
				return fmt.Errorf("%w: source file %q size %d exceeds max_file_bytes %d", ErrResourceLimit, validRel, size, limits.MaxFileBytes)
			}
			if limits.MaxTotalBytes-totalBytes < size {
				return fmt.Errorf("%w: source total bytes exceed max_total_bytes %d", ErrResourceLimit, limits.MaxTotalBytes)
			}
			totalBytes += size

			collected = append(collected, sourceFileEntry{
				absPath: fullPath,
				relPath: validRel,
				mode:    mode,
				size:    size,
			})
		}
		return nil
	}

	if err := walk(canonicalSrc, ""); err != nil {
		return nil, err
	}

	sort.Slice(collected, func(i, j int) bool {
		return collected[i].relPath < collected[j].relPath
	})

	return collected, nil
}

func writeZipEntries(ctx context.Context, dst io.Writer, entries []sourceFileEntry, limits Limits) ([]ExtractedFile, int64, error) {
	zw := zip.NewWriter(dst)
	inventory := make([]ExtractedFile, 0, len(entries))
	var totalBytes int64

	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			_ = zw.Close()
			return nil, 0, err
		}

		hdr := &zip.FileHeader{
			Name:     entry.relPath,
			Method:   zip.Deflate,
			Modified: deterministicZipModTime,
		}
		hdr.SetMode(sanitizeFilePerm(entry.mode))

		w, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = zw.Close()
			return nil, 0, fmt.Errorf("%w: create zip header %q: %v", ErrInvalidArchive, entry.relPath, err)
		}

		written, digest, err := writeSingleSourceFile(ctx, w, entry, totalBytes, limits)
		if err != nil {
			_ = zw.Close()
			return nil, 0, err
		}

		totalBytes += written
		inventory = append(inventory, ExtractedFile{
			RelPath:   entry.relPath,
			SizeBytes: written,
			SHA256:    digest,
		})
	}

	if err := zw.Close(); err != nil {
		return nil, 0, fmt.Errorf("%w: finalize zip archive: %v", ErrInvalidArchive, err)
	}

	return inventory, totalBytes, nil
}

func writeSingleSourceFile(ctx context.Context, dst io.Writer, entry sourceFileEntry, totalBytes int64, limits Limits) (int64, string, error) {
	srcFile, err := os.Open(entry.absPath)
	if err != nil {
		return 0, "", fmt.Errorf("%w: open source file %q: %v", ErrUnsafeDestination, entry.relPath, err)
	}
	defer func() {
		_ = srcFile.Close()
	}()

	statInfo, err := srcFile.Stat()
	if err != nil {
		return 0, "", fmt.Errorf("%w: stat open source file %q: %v", ErrUnsafeDestination, entry.relPath, err)
	}
	if isForbiddenMode(statInfo.Mode()) || !statInfo.Mode().IsRegular() {
		return 0, "", fmt.Errorf("%w: source file %q changed to non-regular mode %s", ErrSymlinkOrSpecial, entry.relPath, statInfo.Mode().String())
	}

	remaining := limits.MaxTotalBytes - totalBytes
	readCap := limits.MaxFileBytes
	if remaining < readCap {
		readCap = remaining
	}

	hasher := sha256.New()
	limited := io.LimitReader(srcFile, readCap+1)
	written, err := copyWithContext(ctx, io.MultiWriter(dst, hasher), limited)
	if err != nil {
		return 0, "", err
	}
	if written > limits.MaxFileBytes {
		return 0, "", fmt.Errorf("%w: source file %q exceeded max_file_bytes %d while reading", ErrResourceLimit, entry.relPath, limits.MaxFileBytes)
	}
	if written > remaining {
		return 0, "", fmt.Errorf("%w: source files exceeded max_total_bytes %d while reading", ErrResourceLimit, limits.MaxTotalBytes)
	}

	return written, hex.EncodeToString(hasher.Sum(nil)), nil
}

func verifyArchiveInventory(ctx context.Context, zipPath string, expected []ExtractedFile, limits Limits) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("%w: reopen archive for verification: %v", ErrIntegrityMismatch, err)
	}
	defer func() {
		_ = zr.Close()
	}()

	if len(zr.File) != len(expected) {
		return fmt.Errorf("%w: archive entry count %d != expected %d", ErrIntegrityMismatch, len(zr.File), len(expected))
	}

	for i, f := range zr.File {
		if err := ctx.Err(); err != nil {
			return err
		}

		exp := expected[i]
		if !limits.AllowEncrypted && isEncryptedEntry(f) {
			return fmt.Errorf("%w: verified entry %q unexpectedly encrypted", ErrIntegrityMismatch, f.Name)
		}
		if isForbiddenMode(f.Mode()) || !f.Mode().IsRegular() {
			return fmt.Errorf("%w: verified entry %q has unexpected mode %s", ErrIntegrityMismatch, f.Name, f.Mode().String())
		}

		relPath, err := validateArchivePath(f.Name, false, limits.MaxDepth, limits.MaxPathLength)
		if err != nil {
			return fmt.Errorf("%w: verified entry %q failed path check: %v", ErrIntegrityMismatch, f.Name, err)
		}
		if relPath != exp.RelPath {
			return fmt.Errorf("%w: entry %d path %q != expected %q", ErrIntegrityMismatch, i, relPath, exp.RelPath)
		}

		rc, err := f.Open()
		if err != nil {
			return fmt.Errorf("%w: open verified entry %q: %v", ErrIntegrityMismatch, relPath, err)
		}

		hasher := sha256.New()
		written, copyErr := copyWithContext(ctx, hasher, io.LimitReader(rc, exp.SizeBytes+1))
		closeErr := rc.Close()

		if err := ctx.Err(); err != nil {
			return err
		}
		if copyErr != nil {
			return fmt.Errorf("%w: read verified entry %q: %v", ErrIntegrityMismatch, relPath, copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("%w: close verified entry %q: %v", ErrIntegrityMismatch, relPath, closeErr)
		}
		if written != exp.SizeBytes {
			return fmt.Errorf("%w: entry %q size %d != expected %d", ErrIntegrityMismatch, relPath, written, exp.SizeBytes)
		}

		actualSHA := hex.EncodeToString(hasher.Sum(nil))
		if actualSHA != exp.SHA256 {
			return fmt.Errorf("%w: entry %q sha256 %s != expected %s", ErrIntegrityMismatch, relPath, actualSHA, exp.SHA256)
		}
	}

	return nil
}

// validateArchivePath canonicalizes and validates a relative path inside an archive.
func validateArchivePath(raw string, isDir bool, maxDepth, maxLen int) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: empty path", ErrPathTraversal)
	}
	if !utf8.ValidString(raw) {
		return "", fmt.Errorf("%w: invalid UTF-8 path", ErrPathTraversal)
	}

	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b == 0 {
			return "", fmt.Errorf("%w: NUL byte rejected", ErrPathTraversal)
		}
		if b < 0x20 || b == 0x7f {
			return "", fmt.Errorf("%w: control character rejected", ErrPathTraversal)
		}
	}

	if strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "\\") {
		return "", fmt.Errorf("%w: absolute or UNC path rejected: %q", ErrPathTraversal, raw)
	}
	if hasWindowsDrivePrefix(raw) {
		return "", fmt.Errorf("%w: Windows drive prefix rejected: %q", ErrPathTraversal, raw)
	}
	if filepath.IsAbs(raw) {
		return "", fmt.Errorf("%w: absolute path rejected: %q", ErrPathTraversal, raw)
	}

	normalized := strings.ReplaceAll(raw, "\\", "/")
	if isDir && strings.HasSuffix(normalized, "/") {
		normalized = normalized[:len(normalized)-1]
	}
	if normalized == "" {
		return "", fmt.Errorf("%w: empty normalized path", ErrPathTraversal)
	}

	segments := strings.Split(normalized, "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: invalid path segment %q in %q", ErrPathTraversal, seg, raw)
		}
		if hasWindowsDrivePrefix(seg) {
			return "", fmt.Errorf("%w: Windows drive prefix in segment %q", ErrPathTraversal, seg)
		}
		if strings.ContainsAny(seg, ":<>\"|?*") {
			return "", fmt.Errorf("%w: unsafe cross-platform character in segment %q", ErrPathTraversal, seg)
		}
		if strings.HasSuffix(seg, " ") || strings.HasSuffix(seg, ".") {
			return "", fmt.Errorf("%w: trailing space or dot in segment %q", ErrPathTraversal, seg)
		}
		if isWindowsReservedName(seg) {
			return "", fmt.Errorf("%w: Windows reserved device name %q rejected", ErrPathTraversal, seg)
		}
	}

	cleaned := path.Clean(normalized)
	if cleaned != normalized || cleaned == "." || strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "..") {
		return "", fmt.Errorf("%w: non-canonical path %q", ErrPathTraversal, raw)
	}
	if filepath.IsAbs(filepath.FromSlash(cleaned)) {
		return "", fmt.Errorf("%w: resolved path is absolute: %q", ErrPathTraversal, cleaned)
	}

	if maxLen > 0 && len(cleaned) > maxLen {
		return "", fmt.Errorf("%w: path length %d exceeds max_path_length %d", ErrResourceLimit, len(cleaned), maxLen)
	}
	if maxDepth > 0 && len(segments) > maxDepth {
		return "", fmt.Errorf("%w: path depth %d exceeds max_depth %d", ErrResourceLimit, len(segments), maxDepth)
	}

	return cleaned, nil
}

func hasWindowsDrivePrefix(s string) bool {
	if len(s) < 2 {
		return false
	}
	c := s[0]
	isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	return isAlpha && s[1] == ':'
}

func isWindowsReservedName(seg string) bool {
	base := seg
	if idx := strings.IndexByte(base, '.'); idx >= 0 {
		base = base[:idx]
	}
	base = strings.ToUpper(strings.TrimRight(base, " "))
	switch base {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}

func isForbiddenMode(mode os.FileMode) bool {
	return mode&forbiddenModeBits != 0
}

func isEncryptedEntry(f *zip.File) bool {
	return (f.Flags&zipEncryptedFlag) != 0 ||
		(f.Flags&zipStrongEncryptedFlag) != 0 ||
		f.Method == zipMethodWinZipAES
}

func sanitizeFilePerm(mode os.FileMode) os.FileMode {
	if mode.Perm()&0o100 != 0 {
		return 0o755
	}
	return 0o644
}

func verifyPathContained(canonicalRoot, candidate string) error {
	rel, err := filepath.Rel(canonicalRoot, candidate)
	if err != nil {
		return fmt.Errorf("%w: containment check failed: %v", ErrPathTraversal, err)
	}
	slashRel := filepath.ToSlash(rel)
	if slashRel == "." || slashRel == ".." || strings.HasPrefix(slashRel, "../") || strings.HasPrefix(slashRel, "/") || filepath.IsAbs(rel) {
		return fmt.Errorf("%w: path %q escapes destination root", ErrPathTraversal, candidate)
	}
	return nil
}

func isSameOrInside(canonicalRoot, candidate string) bool {
	rel, err := filepath.Rel(canonicalRoot, candidate)
	if err != nil {
		return false
	}
	slashRel := filepath.ToSlash(rel)
	if slashRel == "." {
		return true
	}
	if slashRel == ".." || strings.HasPrefix(slashRel, "../") || filepath.IsAbs(rel) {
		return false
	}
	return true
}

func resolvePathWithMissingTail(absPath string) (string, error) {
	cur := filepath.Clean(absPath)
	var tail []string

	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				return "", evalErr
			}
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}

		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(absPath), nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, streamBufSize)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, readErr := src.Read(buf)
		if n > 0 {
			if err := ctx.Err(); err != nil {
				return total, err
			}
			written, writeErr := dst.Write(buf[:n])
			total += int64(written)
			if writeErr != nil {
				return total, writeErr
			}
			if written != n {
				return total, io.ErrShortWrite
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return total, nil
			}
			return total, readErr
		}
	}
}

func hashFileSHA256(ctx context.Context, filePath string) (string, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = f.Close()
	}()

	hasher := sha256.New()
	if _, err := copyWithContext(ctx, hasher, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func removeDirContents(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var firstErr error
	for _, entry := range entries {
		if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
