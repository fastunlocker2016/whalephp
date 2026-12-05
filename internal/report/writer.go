package report

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var (
	// ErrInvalidOutputDir indicates the target report directory is empty or unsafe.
	ErrInvalidOutputDir = errors.New("invalid report output directory")
	// ErrOutputInsideSourceTree indicates an attempt to write reports inside a project's source root.
	ErrOutputInsideSourceTree = errors.New("report output directory must not be inside project source tree")
	// ErrDigestMismatch indicates a report artifact's computed SHA-256 did not match the expected digest.
	ErrDigestMismatch = errors.New("report digest mismatch")
	// ErrInvalidDigest indicates an expected digest is not a valid 64-character lowercase hex SHA-256 string.
	ErrInvalidDigest = errors.New("invalid sha256 digest format")
)

// ArtifactInfo describes one written and digest-verified report artifact.
type ArtifactInfo struct {
	Format    string `json:"format"`
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	SizeBytes int64  `json:"size_bytes"`
}

// WriteResult holds metadata and verified SHA-256 digests for the written JSON and Markdown artifacts.
type WriteResult struct {
	OutputDir        string       `json:"output_dir"`
	JSONArtifact     ArtifactInfo `json:"json_artifact"`
	MarkdownArtifact ArtifactInfo `json:"markdown_artifact"`
}

// Writer atomically writes deterministic JSON and Markdown inspection reports to an explicit
// WALLPHP-managed output directory outside the project source tree and verifies integrity digests.
type Writer struct{}

// NewWriter creates a report Writer.
func NewWriter() *Writer {
	return &Writer{}
}

// WriteArtifacts writes report.json and report.md atomically to outputDir after verifying
// outputDir is outside the project's source root, then verifies SHA-256 digests on disk before returning.
func (w *Writer) WriteArtifacts(outputDir string, rep InspectionReport) (WriteResult, error) {
	if strings.TrimSpace(rep.Project.RootPath) == "" {
		return WriteResult{}, fmt.Errorf("%w: project root_path is required", ErrInvalidReport)
	}

	resolvedOut, err := validateOutputDirOutsideSource(outputDir, rep.Project.RootPath, rep.Scan.RootPath)
	if err != nil {
		return WriteResult{}, err
	}

	if err := os.MkdirAll(resolvedOut, 0o750); err != nil {
		return WriteResult{}, fmt.Errorf("create report output directory: %w", err)
	}

	// Re-check after creation in case of symlink race.
	if _, err := validateOutputDirOutsideSource(resolvedOut, rep.Project.RootPath, rep.Scan.RootPath); err != nil {
		return WriteResult{}, err
	}

	jsonBytes, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return WriteResult{}, fmt.Errorf("marshal inspection report json: %w", err)
	}
	jsonBytes = append(jsonBytes, '\n')
	mdBytes := []byte(RenderMarkdown(rep))

	jsonPath := filepath.Join(resolvedOut, "report.json")
	jsonArtifact, err := writeAtomicAndVerify(resolvedOut, jsonPath, "json", jsonBytes)
	if err != nil {
		return WriteResult{}, err
	}

	mdPath := filepath.Join(resolvedOut, "report.md")
	mdArtifact, err := writeAtomicAndVerify(resolvedOut, mdPath, "markdown", mdBytes)
	if err != nil {
		return WriteResult{}, err
	}

	return WriteResult{
		OutputDir:        resolvedOut,
		JSONArtifact:     jsonArtifact,
		MarkdownArtifact: mdArtifact,
	}, nil
}

// VerifyReportDigest streams filePath from disk and verifies its SHA-256 matches expectedSHA256
// in constant time. Rejects symlinks, directories, and malformed expected digests.
func VerifyReportDigest(filePath, expectedSHA256 string) error {
	expected := strings.TrimSpace(expectedSHA256)
	if !isLowerSHA256Hex(expected) {
		return ErrInvalidDigest
	}
	if strings.TrimSpace(filePath) == "" || strings.ContainsRune(filePath, '\x00') {
		return ErrInvalidOutputDir
	}

	info, err := os.Lstat(filePath)
	if err != nil {
		return fmt.Errorf("stat report artifact: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("report artifact %s is not a regular file", filepath.Base(filePath))
	}

	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("open report artifact: %w", err)
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return fmt.Errorf("hash report artifact: %w", err)
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(expected)) != 1 {
		return fmt.Errorf("%w: expected %s, got %s", ErrDigestMismatch, expected, actual)
	}
	return nil
}

func writeAtomicAndVerify(dir, finalPath, format string, content []byte) (ArtifactInfo, error) {
	tmpFile, err := os.CreateTemp(dir, ".wallphp-report-*.tmp")
	if err != nil {
		return ArtifactInfo{}, fmt.Errorf("create temp report file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	sum := sha256.Sum256(content)
	digest := hex.EncodeToString(sum[:])

	if _, err := tmpFile.Write(content); err != nil {
		_ = tmpFile.Close()
		return ArtifactInfo{}, fmt.Errorf("write temp report file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return ArtifactInfo{}, fmt.Errorf("sync temp report file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return ArtifactInfo{}, fmt.Errorf("close temp report file: %w", err)
	}
	if err := os.Chmod(tmpPath, 0o640); err != nil {
		return ArtifactInfo{}, fmt.Errorf("chmod temp report file: %w", err)
	}
	if err := os.Rename(tmpPath, finalPath); err != nil {
		return ArtifactInfo{}, fmt.Errorf("rename temp report into place: %w", err)
	}
	cleanupTmp = false

	if err := VerifyReportDigest(finalPath, digest); err != nil {
		return ArtifactInfo{}, fmt.Errorf("verify written %s artifact: %w", format, err)
	}

	return ArtifactInfo{
		Format:    format,
		Path:      finalPath,
		SHA256:    digest,
		SizeBytes: int64(len(content)),
	}, nil
}

func validateOutputDirOutsideSource(outputDir string, sourceRoots ...string) (string, error) {
	if strings.TrimSpace(outputDir) == "" || strings.ContainsRune(outputDir, '\x00') {
		return "", ErrInvalidOutputDir
	}

	resolvedOut, err := resolveCanonicalPathAllowMissing(outputDir)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidOutputDir, err)
	}

	for _, src := range sourceRoots {
		if strings.TrimSpace(src) == "" {
			continue
		}
		resolvedSrc, err := resolveCanonicalPathAllowMissing(src)
		if err != nil {
			return "", fmt.Errorf("%w: unable to resolve source root: %v", ErrInvalidOutputDir, err)
		}
		if isSameOrSubpath(resolvedSrc, resolvedOut) {
			return "", fmt.Errorf("%w: output %q is inside source root %q", ErrOutputInsideSourceTree, resolvedOut, resolvedSrc)
		}
	}

	return resolvedOut, nil
}

// resolveCanonicalPathAllowMissing resolves symlinks on the deepest existing ancestor
// of p so symlinked paths to non-existent subdirectories cannot bypass containment checks.
func resolveCanonicalPathAllowMissing(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	cur := filepath.Clean(abs)
	var tail []string

	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, rErr := filepath.EvalSymlinks(cur)
			if rErr != nil {
				return "", rErr
			}
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(abs), nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func isSameOrSubpath(parent, target string) bool {
	rel, err := filepath.Rel(parent, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

func isLowerSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
