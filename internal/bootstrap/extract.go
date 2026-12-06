package bootstrap

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/fastunlocker2016/whalephp/internal/archive"
)

// TarLimits bounds .tar.gz extraction against decompression bombs, traversal, and path collisions.
type TarLimits struct {
	MaxEntries           int
	MaxSingleFileBytes   int64
	MaxTotalUncompressed int64
	MaxPathDepth         int
	MaxPathLength        int
}

// DefaultToolchainTarLimits returns bounded limits sized for official Go/Node toolchain tarballs.
func DefaultToolchainTarLimits() TarLimits {
	return TarLimits{
		MaxEntries:           45000,
		MaxSingleFileBytes:   128 * 1024 * 1024, // 128 MiB single file
		MaxTotalUncompressed: 768 * 1024 * 1024, // 768 MiB aggregate
		MaxPathDepth:         32,
		MaxPathLength:        512,
	}
}

// DefaultToolchainZIPLimits returns bounded internal/archive.Limits sized for official PHP/Go/Node ZIPs.
func DefaultToolchainZIPLimits() archive.Limits {
	return archive.Limits{
		MaxFiles:            45000,
		MaxFileBytes:        128 * 1024 * 1024,
		MaxTotalBytes:       768 * 1024 * 1024,
		MaxCompressionRatio: 200,
		MaxDepth:            32,
		MaxPathLength:       512,
		AllowEncrypted:      false,
	}
}

// extractZIPSafe delegates ZIP extraction to WALLPHP's hardened internal/archive.SafeExtract.
func extractZIPSafe(ctx context.Context, zipPath, destDir string) error {
	_, err := archive.SafeExtract(ctx, zipPath, destDir, DefaultToolchainZIPLimits())
	return err
}

// SafeExtractTarGz safely extracts a verified .tar.gz archive into destDir, rejecting:
// traversal (..), absolute paths, NUL bytes, Windows drive prefixes/reserved names,
// case-folded duplicate path collisions, hardlinks, special device/FIFO nodes,
// symlinks escaping destDir, excessive depth/entry counts, and decompression bombs.
func SafeExtractTarGz(ctx context.Context, tarGzPath, destDir string, limits TarLimits) (int, int64, error) {
	if limits.MaxEntries <= 0 || limits.MaxSingleFileBytes <= 0 || limits.MaxTotalUncompressed <= 0 {
		return 0, 0, errors.New("tar extract: limits must be positive")
	}
	if err := os.MkdirAll(destDir, 0o750); err != nil {
		return 0, 0, fmt.Errorf("create extract directory: %w", err)
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return 0, 0, fmt.Errorf("resolve extract directory: %w", err)
	}
	canonicalDest := filepath.Clean(absDest)
	if eval, evalErr := filepath.EvalSymlinks(canonicalDest); evalErr == nil {
		canonicalDest = filepath.Clean(eval)
	}

	f, err := os.Open(tarGzPath)
	if err != nil {
		return 0, 0, fmt.Errorf("open tar.gz archive: %w", err)
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return 0, 0, fmt.Errorf("open gzip stream: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	seenFolded := make(map[string]struct{})
	var entries int
	var totalBytes int64

	type deferredSymlink struct {
		relPath  string
		linkName string
	}
	var symlinks []deferredSymlink

	for {
		if err := ctx.Err(); err != nil {
			return entries, totalBytes, err
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return entries, totalBytes, fmt.Errorf("read tar header: %w", err)
		}

		// Ignore PAX metadata pseudo-headers.
		if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader || hdr.Typeflag == tar.TypeGNULongName || hdr.Typeflag == tar.TypeGNULongLink {
			continue
		}

		entries++
		if entries > limits.MaxEntries {
			return entries, totalBytes, fmt.Errorf("tar extract: entry count exceeds limit (%d)", limits.MaxEntries)
		}

		cleanRel, err := validateTarEntryPath(hdr.Name, limits.MaxPathDepth, limits.MaxPathLength)
		if err != nil {
			return entries, totalBytes, err
		}
		if cleanRel == "" {
			continue // root "." directory entry
		}

		folded := strings.ToLower(cleanRel)
		if hdr.Typeflag != tar.TypeDir {
			if _, dup := seenFolded[folded]; dup {
				return entries, totalBytes, fmt.Errorf("tar extract: duplicate or case-colliding path %q", cleanRel)
			}
			seenFolded[folded] = struct{}{}
		}

		targetPath := filepath.Join(canonicalDest, filepath.FromSlash(cleanRel))
		if !isPathWithinRoot(canonicalDest, targetPath) {
			return entries, totalBytes, fmt.Errorf("tar extract: path %q escapes destination root", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(targetPath, 0o750); err != nil {
				return entries, totalBytes, fmt.Errorf("create dir %q: %w", cleanRel, err)
			}
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 || hdr.Size > limits.MaxSingleFileBytes {
				return entries, totalBytes, fmt.Errorf("tar extract: file %q size %d exceeds single-file cap %d", cleanRel, hdr.Size, limits.MaxSingleFileBytes)
			}
			if totalBytes+hdr.Size > limits.MaxTotalUncompressed {
				return entries, totalBytes, fmt.Errorf("tar extract: uncompressed total exceeds cap %d", limits.MaxTotalUncompressed)
			}
			if err := os.MkdirAll(filepath.Dir(targetPath), 0o750); err != nil {
				return entries, totalBytes, fmt.Errorf("create parent dir for %q: %w", cleanRel, err)
			}
			if err := ensureParentChainNoSymlink(canonicalDest, filepath.Dir(targetPath)); err != nil {
				return entries, totalBytes, err
			}
			mode := sanitizeTarFileMode(os.FileMode(hdr.Mode))
			out, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, mode)
			if err != nil {
				return entries, totalBytes, fmt.Errorf("create file %q: %w", cleanRel, err)
			}
			remainingBudget := limits.MaxTotalUncompressed - totalBytes
			perFileCap := limits.MaxSingleFileBytes
			if remainingBudget < perFileCap {
				perFileCap = remainingBudget
			}
			written, copyErr := io.Copy(out, io.LimitReader(tr, perFileCap+1))
			closeErr := out.Close()
			if copyErr != nil {
				return entries, totalBytes, fmt.Errorf("write file %q: %w", cleanRel, copyErr)
			}
			if closeErr != nil {
				return entries, totalBytes, fmt.Errorf("close file %q: %w", cleanRel, closeErr)
			}
			if written > perFileCap {
				return entries, totalBytes, fmt.Errorf("tar extract: file %q exceeded decompression byte cap", cleanRel)
			}
			totalBytes += written
		case tar.TypeSymlink:
			// Defer symlink creation until after regular files, and strictly verify target stays inside canonicalDest.
			if err := validateContainedSymlink(canonicalDest, cleanRel, hdr.Linkname); err != nil {
				return entries, totalBytes, err
			}
			symlinks = append(symlinks, deferredSymlink{relPath: cleanRel, linkName: hdr.Linkname})
		case tar.TypeLink:
			return entries, totalBytes, fmt.Errorf("tar extract: hardlink entry %q is prohibited", hdr.Name)
		default:
			return entries, totalBytes, fmt.Errorf("tar extract: unsupported special entry type %q for %q", string(hdr.Typeflag), hdr.Name)
		}
	}

	// Materialize validated internal relative symlinks (used by official Node.js Linux/macOS tarballs for bin/npm).
	for _, sl := range symlinks {
		linkTargetPath := filepath.Join(canonicalDest, filepath.FromSlash(sl.relPath))
		if err := os.MkdirAll(filepath.Dir(linkTargetPath), 0o750); err != nil {
			return entries, totalBytes, fmt.Errorf("create symlink parent for %q: %w", sl.relPath, err)
		}
		if err := os.Symlink(sl.linkName, linkTargetPath); err != nil {
			return entries, totalBytes, fmt.Errorf("create validated internal symlink %q: %w", sl.relPath, err)
		}
	}

	return entries, totalBytes, nil
}

func validateTarEntryPath(raw string, maxDepth, maxLen int) (string, error) {
	if strings.ContainsRune(raw, '\x00') {
		return "", errors.New("tar extract: NUL byte in entry path rejected")
	}
	if len(raw) > maxLen {
		return "", fmt.Errorf("tar extract: entry path exceeds max length (%d)", maxLen)
	}
	norm := strings.ReplaceAll(raw, "\\", "/")
	for strings.HasPrefix(norm, "./") {
		norm = strings.TrimPrefix(norm, "./")
	}
	norm = strings.TrimSuffix(norm, "/")
	if norm == "" || norm == "." {
		return "", nil
	}
	if strings.HasPrefix(norm, "/") {
		return "", fmt.Errorf("tar extract: absolute path %q rejected", raw)
	}
	if len(norm) >= 2 && ((norm[0] >= 'a' && norm[0] <= 'z') || (norm[0] >= 'A' && norm[0] <= 'Z')) && norm[1] == ':' {
		return "", fmt.Errorf("tar extract: Windows drive prefix in %q rejected", raw)
	}
	segments := strings.Split(norm, "/")
	if len(segments) > maxDepth {
		return "", fmt.Errorf("tar extract: entry path depth %d exceeds limit %d", len(segments), maxDepth)
	}
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("tar extract: traversal or empty segment in %q rejected", raw)
		}
		if strings.ContainsRune(seg, ':') {
			return "", fmt.Errorf("tar extract: colon/ADS segment in %q rejected", raw)
		}
		if isReservedWindowsName(seg) {
			return "", fmt.Errorf("tar extract: Windows reserved device name in %q rejected", raw)
		}
	}
	return path.Clean(norm), nil
}

func validateContainedSymlink(canonicalDest, relPath, linkName string) error {
	trimmed := strings.TrimSpace(linkName)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return fmt.Errorf("tar extract: empty or NUL symlink target for %q rejected", relPath)
	}
	normLink := strings.ReplaceAll(trimmed, "\\", "/")
	if strings.HasPrefix(normLink, "/") {
		return fmt.Errorf("tar extract: absolute symlink target %q for %q rejected", linkName, relPath)
	}
	if len(normLink) >= 2 && ((normLink[0] >= 'a' && normLink[0] <= 'z') || (normLink[0] >= 'A' && normLink[0] <= 'Z')) && normLink[1] == ':' {
		return fmt.Errorf("tar extract: drive-qualified symlink target %q rejected", linkName)
	}
	linkDir := filepath.Dir(filepath.Join(canonicalDest, filepath.FromSlash(relPath)))
	resolvedTarget := filepath.Clean(filepath.Join(linkDir, filepath.FromSlash(normLink)))
	if !isPathWithinRoot(canonicalDest, resolvedTarget) {
		return fmt.Errorf("tar extract: symlink %q -> %q escapes extraction root", relPath, linkName)
	}
	return nil
}

func ensureParentChainNoSymlink(canonicalRoot, dirPath string) error {
	rel, err := filepath.Rel(canonicalRoot, dirPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("tar extract: directory %q outside root", dirPath)
	}
	if rel == "." {
		return nil
	}
	curr := canonicalRoot
	for _, seg := range strings.Split(rel, string(os.PathSeparator)) {
		if seg == "" || seg == "." {
			continue
		}
		curr = filepath.Join(curr, seg)
		info, err := os.Lstat(curr)
		if err != nil {
			return fmt.Errorf("tar extract: lstat parent %q: %w", curr, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("tar extract: symlink traversal through parent %q rejected", curr)
		}
	}
	return nil
}

func isPathWithinRoot(canonicalRoot, candidate string) bool {
	rel, err := filepath.Rel(canonicalRoot, candidate)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func sanitizeTarFileMode(m os.FileMode) os.FileMode {
	perm := m & 0o777 // Strip setuid/setgid/sticky bits
	if perm&0o111 != 0 {
		return 0o750
	}
	return 0o640
}

func isReservedWindowsName(seg string) bool {
	base := strings.ToUpper(seg)
	if dot := strings.IndexByte(base, '.'); dot >= 0 {
		base = base[:dot]
	}
	switch base {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	}
	return false
}

// writePortablePHPIni generates a hardened portable php.ini next to php.exe enabling
// only the WALLPHP/Laravel extensions whose DLLs actually exist under ext/.
func writePortablePHPIni(phpDir string) (string, error) {
	extDir := filepath.Join(phpDir, "ext")
	wanted := []string{
		"openssl",
		"sodium",
		"pdo_sqlite",
		"mbstring",
		"fileinfo",
		"curl",
		"zip",
		"intl",
		"sqlite3",
	}
	var b strings.Builder
	b.WriteString("; WALLPHP Portable Hardened php.ini (auto-generated for isolated managed PHP CLI)\n")
	b.WriteString("[PHP]\n")
	b.WriteString("expose_php = Off\n")
	b.WriteString("display_errors = Off\n")
	b.WriteString("log_errors = On\n")
	b.WriteString("memory_limit = 512M\n")
	b.WriteString("max_execution_time = 120\n")
	b.WriteString("date.timezone = UTC\n")
	b.WriteString("extension_dir = \"ext\"\n")

	for _, ext := range wanted {
		dll := filepath.Join(extDir, "php_"+ext+".dll")
		if info, err := os.Stat(dll); err == nil && !info.IsDir() {
			b.WriteString("extension=" + ext + "\n")
		}
	}

	iniPath := filepath.Join(phpDir, "php.ini")
	if err := os.WriteFile(iniPath, []byte(b.String()), 0o640); err != nil {
		return "", fmt.Errorf("write portable php.ini: %w", err)
	}
	return iniPath, nil
}

// writeComposerShims writes safe portable launcher wrappers for composer.phar inside composerDir.
func writeComposerShims(composerDir, phpPath string) error {
	if strings.TrimSpace(phpPath) == "" {
		phpPath = "php"
	}
	cmdScript := "@echo off\r\nsetlocal\r\n\"" + phpPath + "\" \"%~dp0composer.phar\" %*\r\n"
	if err := os.WriteFile(filepath.Join(composerDir, "composer.cmd"), []byte(cmdScript), 0o640); err != nil {
		return fmt.Errorf("write composer.cmd shim: %w", err)
	}
	shScript := "#!/usr/bin/env sh\nset -eu\nDIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\"\nexec \"" + strings.ReplaceAll(phpPath, "\"", "") + "\" \"$DIR/composer.phar\" \"$@\"\n"
	if err := os.WriteFile(filepath.Join(composerDir, "composer"), []byte(shScript), 0o750); err != nil {
		return fmt.Errorf("write composer sh shim: %w", err)
	}
	return nil
}
