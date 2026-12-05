package scanner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/config"
)

// FileClass categorizes scanned files without persisting source contents.
type FileClass string

const (
	ClassPHP      FileClass = "php"
	ClassConfig   FileClass = "config"
	ClassComposer FileClass = "composer"
	ClassAsset    FileClass = "asset"
	ClassOther    FileClass = "other"
)

// FileEntry holds metadata and integrity hash for a single regular file.
// File contents are never stored.
type FileEntry struct {
	RelPath   string    `json:"rel_path"`
	SizeBytes int64     `json:"size_bytes"`
	SHA256    string    `json:"sha256"`
	Class     FileClass `json:"class"`
}

// ExcludedEntry documents a directory or file explicitly skipped during inspection.
type ExcludedEntry struct {
	RelPath string `json:"rel_path"`
	Reason  string `json:"reason"`
}

// Warning captures a non-fatal condition (unreadable file, symlink, limit, mutation).
type Warning struct {
	Code    string `json:"code"`
	RelPath string `json:"rel_path,omitempty"`
	Message string `json:"message"`
}

// ScanResult is the deterministic output of a read-only bounded directory scan.
type ScanResult struct {
	RootPath         string            `json:"root_path"`
	ScannedAt        time.Time         `json:"scanned_at"`
	DurationMS       int64             `json:"duration_ms"`
	Files            []FileEntry       `json:"files"`
	FileCount        int               `json:"file_count"`
	TotalBytes       int64             `json:"total_bytes"`
	ClassCounts      map[FileClass]int `json:"class_counts"`
	ExcludedEntries  []ExcludedEntry   `json:"excluded_entries"`
	ExcludedCount    int               `json:"excluded_count"`
	Warnings         []Warning         `json:"warnings"`
	LimitReached     bool              `json:"limit_reached"`
	LimitsHit        []string          `json:"limits_hit,omitempty"`
	TreeDigestSHA256 string            `json:"tree_digest_sha256"`
}

// Scanner performs strictly read-only, bounded filesystem inventory and SHA-256 hashing.
type Scanner struct {
	clk clock.Clock
}

// New creates a Scanner with an injectable clock.
func New(clk clock.Clock) *Scanner {
	if clk == nil {
		clk = clock.SystemClock{}
	}
	return &Scanner{clk: clk}
}

// Scan inventories rootDir strictly read-only within limits without ever following symlinks
// or writing inside the source tree.
func (s *Scanner) Scan(ctx context.Context, rootDir string, limits config.ScanLimits) (ScanResult, error) {
	if err := limits.Validate(); err != nil {
		return ScanResult{}, fmt.Errorf("%w: %v", ErrInvalidLimits, err)
	}
	resolvedRoot, err := resolveRootDir(rootDir)
	if err != nil {
		return ScanResult{}, err
	}

	start := s.clk.Now().UTC()
	scanCtx, cancel := context.WithTimeout(ctx, limits.Timeout)
	defer cancel()

	w := &walkState{
		ctx:          scanCtx,
		callerCtx:    ctx,
		resolvedRoot: resolvedRoot,
		limits:       limits,
		excludeNames: make(map[string]struct{}),
		excludePaths: make(map[string]struct{}),
		limitsHitSet: make(map[string]struct{}),
		classCounts: map[FileClass]int{
			ClassPHP:      0,
			ClassConfig:   0,
			ClassComposer: 0,
			ClassAsset:    0,
			ClassOther:    0,
		},
	}

	for _, rawEx := range limits.ExcludeDirs {
		ex := strings.Trim(strings.ReplaceAll(strings.TrimSpace(rawEx), "\\", "/"), "/")
		if ex == "" {
			continue
		}
		if strings.Contains(ex, "/") {
			w.excludePaths[ex] = struct{}{}
		} else {
			w.excludeNames[ex] = struct{}{}
		}
	}

	walkErr := w.walkDir(resolvedRoot, "", 0)

	sort.Slice(w.files, func(i, j int) bool {
		return w.files[i].RelPath < w.files[j].RelPath
	})
	sort.Slice(w.excluded, func(i, j int) bool {
		if w.excluded[i].RelPath == w.excluded[j].RelPath {
			return w.excluded[i].Reason < w.excluded[j].Reason
		}
		return w.excluded[i].RelPath < w.excluded[j].RelPath
	})

	limitsHit := make([]string, 0, len(w.limitsHitSet))
	for k := range w.limitsHitSet {
		limitsHit = append(limitsHit, k)
	}
	sort.Strings(limitsHit)

	finished := s.clk.Now().UTC()
	durMS := finished.Sub(start).Milliseconds()
	if durMS < 0 {
		durMS = 0
	}

	res := ScanResult{
		RootPath:         resolvedRoot,
		ScannedAt:        start,
		DurationMS:       durMS,
		Files:            w.files,
		FileCount:        len(w.files),
		TotalBytes:       w.totalBytes,
		ClassCounts:      w.classCounts,
		ExcludedEntries:  w.excluded,
		ExcludedCount:    len(w.excluded),
		Warnings:         w.warnings,
		LimitReached:     len(limitsHit) > 0,
		LimitsHit:        limitsHit,
		TreeDigestSHA256: computeTreeDigest(w.files),
	}

	if walkErr != nil {
		return res, walkErr
	}
	return res, nil
}

type walkState struct {
	ctx          context.Context
	callerCtx    context.Context
	resolvedRoot string
	limits       config.ScanLimits
	excludeNames map[string]struct{}
	excludePaths map[string]struct{}

	files        []FileEntry
	totalBytes   int64
	classCounts  map[FileClass]int
	excluded     []ExcludedEntry
	warnings     []Warning
	limitsHitSet map[string]struct{}
	stopScan     bool
}

func (w *walkState) markLimit(name, relPath, msg string) {
	w.limitsHitSet[name] = struct{}{}
	w.warnings = append(w.warnings, Warning{
		Code:    name,
		RelPath: relPath,
		Message: msg,
	})
}

func (w *walkState) walkDir(absDir, relDir string, depth int) error {
	if w.stopScan {
		return nil
	}
	if err := w.checkContext(); err != nil {
		return err
	}

	entries, err := os.ReadDir(absDir)
	if err != nil {
		w.warnings = append(w.warnings, Warning{
			Code:    "read_dir_error",
			RelPath: relDir,
			Message: fmt.Sprintf("unable to read directory: %v", err),
		})
		return nil
	}

	for _, entry := range entries {
		if w.stopScan {
			return nil
		}
		if err := w.checkContext(); err != nil {
			return err
		}

		name := entry.Name()
		candidateRel := name
		if relDir != "" {
			candidateRel = relDir + "/" + name
		}

		validRel, err := ValidateRelativePath(candidateRel, w.limits.MaxPathLength)
		if err != nil {
			code := "unsafe_path_rejected"
			if errors.Is(err, ErrPathTooLong) {
				code = "max_path_length_exceeded"
				w.limitsHitSet["max_path_length"] = struct{}{}
			}
			w.warnings = append(w.warnings, Warning{
				Code:    code,
				RelPath: candidateRel,
				Message: err.Error(),
			})
			w.excluded = append(w.excluded, ExcludedEntry{
				RelPath: candidateRel,
				Reason:  code,
			})
			continue
		}

		fullPath := filepath.Join(w.resolvedRoot, filepath.FromSlash(validRel))
		if _, err := VerifyContained(w.resolvedRoot, fullPath, w.limits.MaxPathLength); err != nil {
			w.warnings = append(w.warnings, Warning{
				Code:    "containment_rejected",
				RelPath: validRel,
				Message: err.Error(),
			})
			w.excluded = append(w.excluded, ExcludedEntry{
				RelPath: validRel,
				Reason:  "containment_rejected",
			})
			continue
		}

		// Always use Lstat; never follow symlinks or reparse points.
		info, err := os.Lstat(fullPath)
		if err != nil {
			w.warnings = append(w.warnings, Warning{
				Code:    "stat_error",
				RelPath: validRel,
				Message: fmt.Sprintf("unable to inspect entry: %v", err),
			})
			continue
		}

		mode := info.Mode()
		if mode&os.ModeSymlink != 0 {
			w.recordSymlink(fullPath, validRel)
			continue
		}

		if info.IsDir() {
			if w.isExcludedDir(name, validRel) {
				w.excluded = append(w.excluded, ExcludedEntry{
					RelPath: validRel,
					Reason:  "excluded_dir",
				})
				continue
			}
			nextDepth := depth + 1
			if nextDepth >= w.limits.MaxDepth {
				w.markLimit("max_depth", validRel, fmt.Sprintf("directory depth limit (%d) reached; subtree skipped", w.limits.MaxDepth))
				w.excluded = append(w.excluded, ExcludedEntry{
					RelPath: validRel,
					Reason:  "max_depth",
				})
				continue
			}
			if err := w.walkDir(fullPath, validRel, nextDepth); err != nil {
				return err
			}
			continue
		}

		if !mode.IsRegular() {
			w.warnings = append(w.warnings, Warning{
				Code:    "special_file_skipped",
				RelPath: validRel,
				Message: fmt.Sprintf("unsupported special file mode %s skipped", mode.String()),
			})
			w.excluded = append(w.excluded, ExcludedEntry{
				RelPath: validRel,
				Reason:  "special_file",
			})
			continue
		}

		if err := w.processRegularFile(fullPath, validRel, info); err != nil {
			return err
		}
	}

	return nil
}

func (w *walkState) processRegularFile(fullPath, relPath string, lstatInfo os.FileInfo) error {
	if len(w.files) >= w.limits.MaxFiles {
		w.markLimit("max_files", relPath, fmt.Sprintf("max_files limit (%d) reached", w.limits.MaxFiles))
		w.stopScan = true
		return nil
	}

	if lstatInfo.Size() > w.limits.MaxFileBytes {
		w.markLimit("max_file_bytes", relPath, fmt.Sprintf("file size %d exceeds max_file_bytes %d; skipped", lstatInfo.Size(), w.limits.MaxFileBytes))
		w.excluded = append(w.excluded, ExcludedEntry{
			RelPath: relPath,
			Reason:  "oversized_file",
		})
		return nil
	}

	if w.totalBytes+lstatInfo.Size() > w.limits.MaxTotalBytes {
		w.markLimit("max_total_bytes", relPath, fmt.Sprintf("aggregate size limit (%d bytes) reached", w.limits.MaxTotalBytes))
		w.stopScan = true
		return nil
	}

	f, err := os.Open(fullPath)
	if err != nil {
		w.warnings = append(w.warnings, Warning{
			Code:    "read_file_error",
			RelPath: relPath,
			Message: fmt.Sprintf("unable to open file: %v", err),
		})
		return nil
	}
	defer f.Close()

	fstat, err := f.Stat()
	if err != nil {
		w.warnings = append(w.warnings, Warning{
			Code:    "stat_error",
			RelPath: relPath,
			Message: fmt.Sprintf("unable to stat open file: %v", err),
		})
		return nil
	}
	if !fstat.Mode().IsRegular() || !os.SameFile(lstatInfo, fstat) {
		w.warnings = append(w.warnings, Warning{
			Code:    "file_changed_during_scan",
			RelPath: relPath,
			Message: "file changed or replaced before read; skipped",
		})
		return nil
	}

	hasher := sha256.New()
	bytesRead, err := w.copyHashedWithContext(hasher, io.LimitReader(f, w.limits.MaxFileBytes+1))
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		w.warnings = append(w.warnings, Warning{
			Code:    "read_file_error",
			RelPath: relPath,
			Message: fmt.Sprintf("read error while hashing file: %v", err),
		})
		return nil
	}

	if bytesRead > w.limits.MaxFileBytes {
		w.markLimit("max_file_bytes", relPath, "file grew beyond max_file_bytes during scan; skipped")
		w.excluded = append(w.excluded, ExcludedEntry{
			RelPath: relPath,
			Reason:  "oversized_file",
		})
		return nil
	}
	if bytesRead != lstatInfo.Size() || !fstat.ModTime().Equal(lstatInfo.ModTime()) {
		w.warnings = append(w.warnings, Warning{
			Code:    "file_changed_during_scan",
			RelPath: relPath,
			Message: "file size or modification time changed during scan",
		})
	}
	if w.totalBytes+bytesRead > w.limits.MaxTotalBytes {
		w.markLimit("max_total_bytes", relPath, fmt.Sprintf("aggregate size limit (%d bytes) reached during read", w.limits.MaxTotalBytes))
		w.stopScan = true
		return nil
	}

	cls := ClassifyFile(relPath)
	w.totalBytes += bytesRead
	w.classCounts[cls]++
	w.files = append(w.files, FileEntry{
		RelPath:   relPath,
		SizeBytes: bytesRead,
		SHA256:    hex.EncodeToString(hasher.Sum(nil)),
		Class:     cls,
	})
	return nil
}

func (w *walkState) copyHashedWithContext(dst io.Writer, src io.Reader) (int64, error) {
	buf := make([]byte, 32*1024)
	var total int64
	for {
		if err := w.checkContext(); err != nil {
			return total, err
		}
		n, rErr := src.Read(buf)
		if n > 0 {
			if _, wErr := dst.Write(buf[:n]); wErr != nil {
				return total, wErr
			}
			total += int64(n)
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				return total, nil
			}
			return total, rErr
		}
	}
}

func (w *walkState) checkContext() error {
	if err := w.ctx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) && w.callerCtx.Err() == nil {
			w.markLimit("timeout", "", fmt.Sprintf("scan exceeded timeout (%s)", w.limits.Timeout))
		}
		return err
	}
	if deadline, ok := w.ctx.Deadline(); ok && !time.Now().Before(deadline) {
		if w.callerCtx.Err() == nil {
			w.markLimit("timeout", "", fmt.Sprintf("scan exceeded timeout (%s)", w.limits.Timeout))
		}
		return context.DeadlineExceeded
	}
	return nil
}

func (w *walkState) recordSymlink(fullPath, relPath string) {
	code := "symlink_skipped"
	msg := "symbolic link was not followed"

	if target, err := os.Readlink(fullPath); err == nil {
		resolvedTarget := target
		if !filepath.IsAbs(resolvedTarget) {
			resolvedTarget = filepath.Join(filepath.Dir(fullPath), target)
		}
		cleanTarget := filepath.Clean(resolvedTarget)
		if _, cErr := VerifyContained(w.resolvedRoot, cleanTarget, 0); cErr != nil {
			code = "symlink_escape_rejected"
			msg = "symbolic link pointing outside scan root was rejected and not followed"
		}
	}

	w.warnings = append(w.warnings, Warning{
		Code:    code,
		RelPath: relPath,
		Message: msg,
	})
	w.excluded = append(w.excluded, ExcludedEntry{
		RelPath: relPath,
		Reason:  "symlink",
	})
}

func (w *walkState) isExcludedDir(baseName, relPath string) bool {
	if _, ok := w.excludeNames[baseName]; ok {
		return true
	}
	if _, ok := w.excludePaths[relPath]; ok {
		return true
	}
	return false
}

// ClassifyFile assigns a deterministic FileClass based on normalized relative path.
func ClassifyFile(relPath string) FileClass {
	base := strings.ToLower(filepath.Base(relPath))
	if base == "composer.json" || base == "composer.lock" {
		return ClassComposer
	}
	ext := strings.ToLower(filepath.Ext(base))
	switch ext {
	case ".php", ".phtml":
		return ClassPHP
	case ".ini", ".yaml", ".yml", ".toml", ".xml", ".json", ".conf", ".env":
		return ClassConfig
	case ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".svelte", ".vue",
		".css", ".scss", ".sass", ".less", ".html", ".htm",
		".svg", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico",
		".woff", ".woff2", ".ttf", ".eot":
		return ClassAsset
	}
	if strings.HasPrefix(base, ".env.") || base == ".htaccess" || base == "robots.txt" || strings.HasSuffix(base, "ignore") {
		return ClassConfig
	}
	return ClassOther
}

func resolveRootDir(rootDir string) (string, error) {
	if strings.TrimSpace(rootDir) == "" || strings.ContainsRune(rootDir, '\x00') {
		return "", ErrInvalidRoot
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRoot, err)
	}
	resolved, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRoot, err)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidRoot, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: path is not a directory", ErrInvalidRoot)
	}
	return resolved, nil
}

func computeTreeDigest(files []FileEntry) string {
	h := sha256.New()
	for _, f := range files {
		_, _ = io.WriteString(h, f.RelPath)
		_, _ = h.Write([]byte{0})
		_, _ = io.WriteString(h, strconv.FormatInt(f.SizeBytes, 10))
		_, _ = h.Write([]byte{0})
		_, _ = io.WriteString(h, f.SHA256)
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}
