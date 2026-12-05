package scanner

import (
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"strings"
)

var (
	// ErrUnsafePath indicates a path violated containment, traversal, or character safety rules.
	ErrUnsafePath = errors.New("unsafe relative path")
	// ErrPathTooLong indicates a relative path exceeded the configured maximum byte length.
	ErrPathTooLong = errors.New("path exceeds maximum configured length")
	// ErrInvalidRoot indicates the scan root does not exist or is not a valid directory.
	ErrInvalidRoot = errors.New("invalid scan root")
	// ErrInvalidLimits indicates the provided ScanLimits failed validation.
	ErrInvalidLimits = errors.New("invalid scan limits")
)

// ValidateRelativePath validates and normalizes a relative path under a scan root.
// It rejects empty paths, NUL bytes, ASCII control characters, absolute paths,
// Windows drive prefixes, UNC paths, empty/dot/dot-dot segments, and paths exceeding maxLen.
func ValidateRelativePath(rel string, maxLen int) (string, error) {
	if rel == "" {
		return "", fmt.Errorf("%w: empty path", ErrUnsafePath)
	}

	for i := 0; i < len(rel); i++ {
		b := rel[i]
		if b == 0 {
			return "", fmt.Errorf("%w: NUL byte rejected", ErrUnsafePath)
		}
		if b < 0x20 || b == 0x7f {
			return "", fmt.Errorf("%w: control character rejected", ErrUnsafePath)
		}
	}

	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "\\") {
		return "", fmt.Errorf("%w: absolute or UNC path rejected", ErrUnsafePath)
	}
	if hasWindowsDrivePrefix(rel) {
		return "", fmt.Errorf("%w: drive prefix rejected", ErrUnsafePath)
	}
	if filepath.IsAbs(rel) {
		return "", fmt.Errorf("%w: absolute path rejected", ErrUnsafePath)
	}

	normalized := strings.ReplaceAll(rel, "\\", "/")
	if maxLen > 0 && len(normalized) > maxLen {
		return "", fmt.Errorf("%w: %d > %d", ErrPathTooLong, len(normalized), maxLen)
	}

	segments := strings.Split(normalized, "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: invalid path segment %q", ErrUnsafePath, seg)
		}
		if hasWindowsDrivePrefix(seg) {
			return "", fmt.Errorf("%w: drive prefix in segment %q", ErrUnsafePath, seg)
		}
	}

	cleaned := path.Clean(normalized)
	if cleaned != normalized || strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "..") {
		return "", fmt.Errorf("%w: non-canonical path", ErrUnsafePath)
	}
	if filepath.IsAbs(filepath.FromSlash(cleaned)) {
		return "", fmt.Errorf("%w: resolved path is absolute", ErrUnsafePath)
	}

	return cleaned, nil
}

// VerifyContained checks that candidatePath resides strictly inside resolvedRoot
// and returns its validated forward-slash relative path.
func VerifyContained(resolvedRoot, candidatePath string, maxLen int) (string, error) {
	rel, err := filepath.Rel(resolvedRoot, candidatePath)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}
	if rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || strings.HasPrefix(rel, "../") || strings.HasPrefix(rel, "..\\") {
		return "", fmt.Errorf("%w: path escapes root", ErrUnsafePath)
	}
	return ValidateRelativePath(filepath.ToSlash(rel), maxLen)
}

func hasWindowsDrivePrefix(s string) bool {
	if len(s) < 2 {
		return false
	}
	c := s[0]
	isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	return isAlpha && s[1] == ':'
}
