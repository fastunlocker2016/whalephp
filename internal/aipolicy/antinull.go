package aipolicy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
)

const (
	// ManifestSchemaVersion is the current signed manifest schema version.
	ManifestSchemaVersion = "1.0"
	manifestDomainPrefix  = "wallphp.manifest.v1\n"

	// DefaultMaxManifestFiles bounds manifest walks against resource exhaustion.
	DefaultMaxManifestFiles = 50000
	// DefaultMaxManifestFileBytes bounds single file hashing (128 MiB).
	DefaultMaxManifestFileBytes int64 = 128 * 1024 * 1024
)

var (
	// ErrIntegrityFailure indicates fail-closed manifest or artifact verification failure.
	ErrIntegrityFailure = errors.New("aipolicy: integrity_failure")
)

// FileDigest records the canonical relative path, byte size, and SHA-256 hex digest of a file.
type FileDigest struct {
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256"`
}

// SignedManifest is a canonical build/package manifest signed with RFC 8032 Ed25519.
type SignedManifest struct {
	Version         string       `json:"version"`
	Product         string       `json:"product"`
	CreatedAt       string       `json:"created_at"`
	KeyID           string       `json:"key_id"`
	Files           []FileDigest `json:"files"`
	SignatureBase64 string       `json:"signature_base64"`
}

type unsignedManifestPayload struct {
	Version   string       `json:"version"`
	Product   string       `json:"product"`
	CreatedAt string       `json:"created_at"`
	KeyID     string       `json:"key_id"`
	Files     []FileDigest `json:"files"`
}

// IntegrityReport summarizes the outcome of fail-closed manifest verification.
type IntegrityReport struct {
	Valid           bool     `json:"valid"`
	Product         string   `json:"product"`
	KeyID           string   `json:"key_id"`
	CheckedFiles    int      `json:"checked_files"`
	MissingFiles    []string `json:"missing_files,omitempty"`
	ModifiedFiles   []string `json:"modified_files,omitempty"`
	UnexpectedFiles []string `json:"unexpected_files,omitempty"`
	Errors          []string `json:"errors,omitempty"`
}

// BuildAndSignManifest hashes every regular file under rootDir (refusing symlinks)
// and signs the canonical manifest with priv.
func BuildAndSignManifest(rootDir, product, keyID string, priv ed25519.PrivateKey) (SignedManifest, error) {
	return BuildAndSignManifestWithClock(rootDir, product, keyID, priv, clock.SystemClock{})
}

// BuildAndSignManifestWithClock allows deterministic timestamps in tests.
func BuildAndSignManifestWithClock(rootDir, product, keyID string, priv ed25519.PrivateKey, clk clock.Clock) (SignedManifest, error) {
	if strings.TrimSpace(product) == "" {
		return SignedManifest{}, fmt.Errorf("%w: product is required", ErrIntegrityFailure)
	}
	if strings.TrimSpace(keyID) == "" {
		return SignedManifest{}, fmt.Errorf("%w: key_id is required", ErrIntegrityFailure)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return SignedManifest{}, fmt.Errorf("%w: invalid Ed25519 private key length", ErrIntegrityFailure)
	}
	if clk == nil {
		clk = clock.SystemClock{}
	}

	resolvedRoot, err := resolveRegularDir(rootDir)
	if err != nil {
		return SignedManifest{}, fmt.Errorf("%w: %v", ErrIntegrityFailure, err)
	}

	digests, err := collectDirectoryDigests(resolvedRoot)
	if err != nil {
		return SignedManifest{}, fmt.Errorf("%w: %v", ErrIntegrityFailure, err)
	}

	manifest := SignedManifest{
		Version:   ManifestSchemaVersion,
		Product:   product,
		CreatedAt: clk.Now().UTC().Format(time.RFC3339),
		KeyID:     keyID,
		Files:     digests,
	}

	payload, err := canonicalManifestBytes(manifest)
	if err != nil {
		return SignedManifest{}, fmt.Errorf("%w: %v", ErrIntegrityFailure, err)
	}

	sig := ed25519.Sign(priv, payload)
	manifest.SignatureBase64 = base64.StdEncoding.EncodeToString(sig)
	return manifest, nil
}

// VerifyManifest performs fail-closed Ed25519 signature verification and per-file
// SHA-256 inventory validation against rootDir. Any missing signature, invalid signature,
// tampered file, missing file, symlink, or unexpected extra file returns ErrIntegrityFailure.
func VerifyManifest(rootDir string, manifest SignedManifest, pub ed25519.PublicKey) (IntegrityReport, error) {
	report := IntegrityReport{
		Valid:   false,
		Product: manifest.Product,
		KeyID:   manifest.KeyID,
	}

	if len(pub) != ed25519.PublicKeySize {
		msg := "invalid Ed25519 public key length"
		report.Errors = append(report.Errors, msg)
		return report, fmt.Errorf("%w: %s", ErrIntegrityFailure, msg)
	}
	if strings.TrimSpace(manifest.Version) == "" || strings.TrimSpace(manifest.Product) == "" || strings.TrimSpace(manifest.KeyID) == "" {
		msg := "manifest missing required metadata (version, product, or key_id)"
		report.Errors = append(report.Errors, msg)
		return report, fmt.Errorf("%w: %s", ErrIntegrityFailure, msg)
	}
	if strings.TrimSpace(manifest.SignatureBase64) == "" {
		msg := "manifest signature is missing"
		report.Errors = append(report.Errors, msg)
		return report, fmt.Errorf("%w: %s", ErrIntegrityFailure, msg)
	}

	sig, err := base64.StdEncoding.DecodeString(manifest.SignatureBase64)
	if err != nil || len(sig) != ed25519.SignatureSize {
		msg := "manifest signature encoding or length is invalid"
		report.Errors = append(report.Errors, msg)
		return report, fmt.Errorf("%w: %s", ErrIntegrityFailure, msg)
	}

	// Validate manifest file list entries before verifying signature and touching disk.
	expectedByPath := make(map[string]FileDigest, len(manifest.Files))
	for _, f := range manifest.Files {
		if err := validateSafeRelPath(f.Path); err != nil {
			msg := fmt.Sprintf("unsafe path in manifest: %q", f.Path)
			report.Errors = append(report.Errors, msg)
			return report, fmt.Errorf("%w: %s", ErrIntegrityFailure, msg)
		}
		if f.SizeBytes < 0 || !isLowerHexSHA256(f.SHA256) {
			msg := fmt.Sprintf("invalid digest metadata for %q", f.Path)
			report.Errors = append(report.Errors, msg)
			return report, fmt.Errorf("%w: %s", ErrIntegrityFailure, msg)
		}
		if _, dup := expectedByPath[f.Path]; dup {
			msg := fmt.Sprintf("duplicate manifest path %q", f.Path)
			report.Errors = append(report.Errors, msg)
			return report, fmt.Errorf("%w: %s", ErrIntegrityFailure, msg)
		}
		expectedByPath[f.Path] = f
	}

	payload, err := canonicalManifestBytes(manifest)
	if err != nil {
		msg := fmt.Sprintf("canonicalize manifest: %v", err)
		report.Errors = append(report.Errors, msg)
		return report, fmt.Errorf("%w: %s", ErrIntegrityFailure, msg)
	}
	if !ed25519.Verify(pub, payload, sig) {
		msg := "Ed25519 signature verification failed"
		report.Errors = append(report.Errors, msg)
		return report, fmt.Errorf("%w: %s", ErrIntegrityFailure, msg)
	}

	resolvedRoot, err := resolveRegularDir(rootDir)
	if err != nil {
		msg := fmt.Sprintf("invalid root directory: %v", err)
		report.Errors = append(report.Errors, msg)
		return report, fmt.Errorf("%w: %s", ErrIntegrityFailure, msg)
	}

	actualDigests, err := collectDirectoryDigests(resolvedRoot)
	if err != nil {
		msg := fmt.Sprintf("scan root directory: %v", err)
		report.Errors = append(report.Errors, msg)
		return report, fmt.Errorf("%w: %s", ErrIntegrityFailure, msg)
	}

	actualByPath := make(map[string]FileDigest, len(actualDigests))
	for _, a := range actualDigests {
		actualByPath[a.Path] = a
	}

	for _, exp := range manifest.Files {
		act, ok := actualByPath[exp.Path]
		if !ok {
			report.MissingFiles = append(report.MissingFiles, exp.Path)
			continue
		}
		report.CheckedFiles++
		if act.SizeBytes != exp.SizeBytes || act.SHA256 != exp.SHA256 {
			report.ModifiedFiles = append(report.ModifiedFiles, exp.Path)
		}
	}

	for _, act := range actualDigests {
		if _, ok := expectedByPath[act.Path]; !ok {
			report.UnexpectedFiles = append(report.UnexpectedFiles, act.Path)
		}
	}

	sort.Strings(report.MissingFiles)
	sort.Strings(report.ModifiedFiles)
	sort.Strings(report.UnexpectedFiles)

	if len(report.MissingFiles) > 0 || len(report.ModifiedFiles) > 0 || len(report.UnexpectedFiles) > 0 {
		if len(report.MissingFiles) > 0 {
			report.Errors = append(report.Errors, fmt.Sprintf("%d missing file(s)", len(report.MissingFiles)))
		}
		if len(report.ModifiedFiles) > 0 {
			report.Errors = append(report.Errors, fmt.Sprintf("%d modified file(s)", len(report.ModifiedFiles)))
		}
		if len(report.UnexpectedFiles) > 0 {
			report.Errors = append(report.Errors, fmt.Sprintf("%d unexpected file(s)", len(report.UnexpectedFiles)))
		}
		return report, fmt.Errorf("%w: %s", ErrIntegrityFailure, strings.Join(report.Errors, "; "))
	}

	report.Valid = true
	return report, nil
}

func canonicalManifestBytes(m SignedManifest) ([]byte, error) {
	filesCopy := make([]FileDigest, len(m.Files))
	copy(filesCopy, m.Files)
	sort.Slice(filesCopy, func(i, j int) bool {
		return filesCopy[i].Path < filesCopy[j].Path
	})

	payload := unsignedManifestPayload{
		Version:   m.Version,
		Product:   m.Product,
		CreatedAt: m.CreatedAt,
		KeyID:     m.KeyID,
		Files:     filesCopy,
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(manifestDomainPrefix)+len(encoded))
	out = append(out, manifestDomainPrefix...)
	out = append(out, encoded...)
	return out, nil
}

func resolveRegularDir(rootDir string) (string, error) {
	if strings.TrimSpace(rootDir) == "" {
		return "", errors.New("root directory is empty")
	}
	if strings.ContainsRune(rootDir, '\x00') {
		return "", errors.New("root directory contains NUL byte")
	}
	abs, err := filepath.Abs(rootDir)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("root directory must not be a symlink")
	}
	if !info.IsDir() {
		return "", errors.New("root path is not a directory")
	}
	return filepath.EvalSymlinks(abs)
}

func collectDirectoryDigests(resolvedRoot string) ([]FileDigest, error) {
	digests := make([]FileDigest, 0, 32)
	err := filepath.WalkDir(resolvedRoot, func(current string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if current == resolvedRoot {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink rejected during manifest walk: %q", current)
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("non-regular special file rejected: %q", current)
		}
		if len(digests) >= DefaultMaxManifestFiles {
			return fmt.Errorf("file count limit exceeded (%d)", DefaultMaxManifestFiles)
		}

		relOS, err := filepath.Rel(resolvedRoot, current)
		if err != nil {
			return err
		}
		relPOSIX := filepath.ToSlash(relOS)
		if err := validateSafeRelPath(relPOSIX); err != nil {
			return err
		}

		size, sum, err := hashRegularFile(current, DefaultMaxManifestFileBytes)
		if err != nil {
			return fmt.Errorf("hash %q: %w", relPOSIX, err)
		}

		digests = append(digests, FileDigest{
			Path:      relPOSIX,
			SizeBytes: size,
			SHA256:    sum,
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(digests, func(i, j int) bool {
		return digests[i].Path < digests[j].Path
	})
	return digests, nil
}

func hashRegularFile(filePath string, maxBytes int64) (int64, string, error) {
	info, err := os.Lstat(filePath)
	if err != nil {
		return 0, "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0, "", errors.New("refusing to hash symlink or non-regular file")
	}
	if info.Size() > maxBytes {
		return 0, "", fmt.Errorf("file exceeds maximum allowed size (%d > %d)", info.Size(), maxBytes)
	}

	f, err := os.Open(filePath)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return 0, "", err
	}
	if n > maxBytes {
		return 0, "", fmt.Errorf("file grew beyond maximum allowed size (%d)", maxBytes)
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

func isLowerHexSHA256(s string) bool {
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

// Finding represents a deterministic static anti-nulling or AI-protection finding.
// Summaries never contain raw secret values or full source snippets.
type Finding struct {
	RuleID     string `json:"rule_id"`
	Severity   string `json:"severity"`
	FilePath   string `json:"file_path"`
	Line       int    `json:"line"`
	ByteOffset int    `json:"byte_offset"`
	Summary    string `json:"summary"`
}

var (
	reObfuscatedExec     = regexp.MustCompile(`(?i)\b(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(`)
	reNulledMarker       = regexp.MustCompile(`(?i)(?:nulled\s+by|license\s+bypassed|cracked\s+by|return\s+true\s*;\s*//\s*bypass\s+license)`)
	reRuntimeTamper      = regexp.MustCompile(`(?i)\b(?:runkit7?_function_redefine|uopz_set_return|uopz_set_hook|override_function)\s*\(`)
	reDebugIntrospection = regexp.MustCompile(`(?i)\b(?:phpinfo|xdebug_[a-z0-9_]+|vld_[a-z0-9_]+|opcache_get_status)\s*\(`)
	reLeakedSecret       = regexp.MustCompile(`(?:-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----|\bWALLPHP_(?:NATIVE_KEY|ENVELOPE_KEY|ENCODER_MASTER_KEY|ENCODER_SIGNING_SEED)\s*[:=]\s*['"]?[0-9a-fA-F]{64}['"]?|\bghp_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b|\bAKIA[0-9A-Z]{16}\b|\bsk_live_[A-Za-z0-9]{16,}\b)`)
)

var knownBinaryAssetExts = map[string]struct{}{
	".png":   {},
	".jpg":   {},
	".jpeg":  {},
	".gif":   {},
	".webp":  {},
	".ico":   {},
	".woff":  {},
	".woff2": {},
	".ttf":   {},
	".otf":   {},
	".pdf":   {},
	".zip":   {},
	".gz":    {},
	".tar":   {},
	".mp3":   {},
	".mp4":   {},
}

// ScanForNullingIndicators runs purely static anti-nulling, reverse-engineering-surface,
// and secret-leak checks on file bytes without executing PHP or untrusted code.
//
// Rules:
//   - AN-001: Embedded NUL byte (\x00) inside PHP/text source files.
//   - AN-002: Suspicious obfuscated dynamic execution chains (eval(base64_decode(, eval(gzinflate(, assert(base64_decode().
//   - AN-003: Explicit nulled/bypass stub markers (nulled by, license bypassed, cracked by, return true; // bypass license).
//   - AN-004: Dangerous PHP runtime hook tampering (runkit_function_redefine, uopz_set_return, override_function).
//   - AN-006: Reverse-engineering surface / debug exposure (.js.map/.css.map/.ts.map source maps or phpinfo/xdebug_/vld_/opcache_get_status calls).
//   - AN-007: Leaked private keys, WALLPHP signing/master keys, or live cloud/payment API tokens in release artifacts.
func ScanForNullingIndicators(relPath string, content []byte) []Finding {
	findings := make([]Finding, 0)

	lowerPath := strings.ToLower(relPath)
	if strings.HasSuffix(lowerPath, ".js.map") || strings.HasSuffix(lowerPath, ".css.map") || strings.HasSuffix(lowerPath, ".ts.map") {
		findings = append(findings, Finding{
			RuleID:     "AN-006",
			Severity:   "warning",
			FilePath:   relPath,
			Line:       1,
			ByteOffset: 0,
			Summary:    "Source map artifact (.map) exposes unobfuscated frontend source in release output",
		})
	}

	if len(content) == 0 {
		return findings
	}

	ext := strings.ToLower(filepath.Ext(relPath))
	_, isBinaryAsset := knownBinaryAssetExts[ext]

	// For WALLPHP Native WPHP01 binary protected PHP files, scan the PHP guard prefix
	// before the binary WPHP01 payload (still flagging any tampering/NUL in the stub).
	scanBytes := content
	if wphpOffset, isWPHP := detectWPHP01FrameOffset(content); isWPHP {
		scanBytes = content[:wphpOffset]
	}

	// AN-001: Embedded NUL byte in PHP/text source files.
	if !isBinaryAsset {
		if idx := bytes.IndexByte(scanBytes, 0x00); idx >= 0 {
			findings = append(findings, Finding{
				RuleID:     "AN-001",
				Severity:   "error",
				FilePath:   relPath,
				Line:       lineNumberAtOffset(scanBytes, idx),
				ByteOffset: idx,
				Summary:    "Embedded NUL byte (0x00) detected inside PHP or text source file",
			})
		}
	}

	// AN-002: Suspicious obfuscated dynamic execution chains.
	for _, loc := range reObfuscatedExec.FindAllIndex(scanBytes, 16) {
		findings = append(findings, Finding{
			RuleID:     "AN-002",
			Severity:   "error",
			FilePath:   relPath,
			Line:       lineNumberAtOffset(scanBytes, loc[0]),
			ByteOffset: loc[0],
			Summary:    "Suspicious obfuscated dynamic execution chain detected (eval/assert with decoder)",
		})
	}

	// AN-003: Explicit nulled/bypass stub markers.
	for _, loc := range reNulledMarker.FindAllIndex(scanBytes, 16) {
		findings = append(findings, Finding{
			RuleID:     "AN-003",
			Severity:   "error",
			FilePath:   relPath,
			Line:       lineNumberAtOffset(scanBytes, loc[0]),
			ByteOffset: loc[0],
			Summary:    "Explicit license-bypass or nulled distribution marker detected",
		})
	}

	// AN-004: Dangerous PHP runtime hook tampering.
	for _, loc := range reRuntimeTamper.FindAllIndex(scanBytes, 16) {
		findings = append(findings, Finding{
			RuleID:     "AN-004",
			Severity:   "error",
			FilePath:   relPath,
			Line:       lineNumberAtOffset(scanBytes, loc[0]),
			ByteOffset: loc[0],
			Summary:    "Dangerous PHP runtime function-tampering hook detected",
		})
	}

	// AN-006: PHP debug / runtime introspection exposure in release PHP files.
	if ext == ".php" || ext == ".phtml" {
		for _, loc := range reDebugIntrospection.FindAllIndex(scanBytes, 16) {
			findings = append(findings, Finding{
				RuleID:     "AN-006",
				Severity:   "warning",
				FilePath:   relPath,
				Line:       lineNumberAtOffset(scanBytes, loc[0]),
				ByteOffset: loc[0],
				Summary:    "PHP runtime debug or introspection call (phpinfo/xdebug/vld/opcache_get_status) widens reverse-engineering surface",
			})
		}
	}

	// AN-007: Leaked private keys, WALLPHP hex master/signing keys, or live cloud/payment credentials.
	if !isBinaryAsset {
		for _, loc := range reLeakedSecret.FindAllIndex(scanBytes, 16) {
			findings = append(findings, Finding{
				RuleID:     "AN-007",
				Severity:   "error",
				FilePath:   relPath,
				Line:       lineNumberAtOffset(scanBytes, loc[0]),
				ByteOffset: loc[0],
				Summary:    "Leaked private key, WALLPHP cryptographic secret, or live API credential detected in artifact (value redacted)",
			})
		}
	}

	return findings
}

func detectWPHP01FrameOffset(content []byte) (int, bool) {
	armorCap := len(content)
	if armorCap > 1024 {
		armorCap = 1024
	}
	if idx := bytes.Index(content[:armorCap], []byte("/* WHALEPHP:B64:")); idx >= 0 && bytes.Contains(content[idx:], []byte("WHALEPHP:END */")) {
		return idx, true
	}
	magic := []byte("WPHP01")
	if bytes.HasPrefix(content, magic) {
		return 0, true
	}
	capLen := len(content)
	if capLen > 512 {
		capLen = 512
	}
	marker := []byte("__halt_compiler();")
	idx := bytes.Index(content[:capLen], marker)
	if idx < 0 {
		return 0, false
	}
	off := idx + len(marker)
	for off < len(content) && (content[off] == '\r' || content[off] == '\n' || content[off] == ' ') {
		off++
	}
	if off+len(magic) <= len(content) && bytes.Equal(content[off:off+len(magic)], magic) {
		return off, true
	}
	return 0, false
}

func lineNumberAtOffset(content []byte, offset int) int {
	if offset <= 0 {
		return 1
	}
	if offset > len(content) {
		offset = len(content)
	}
	return 1 + bytes.Count(content[:offset], []byte{'\n'})
}

type aiProtectionRequirement struct {
	canonicalPath string
	alternatives  []string
	description   string
}

var projectAIProtectionRequirements = []aiProtectionRequirement{
	{
		canonicalPath: "robots.txt",
		alternatives:  []string{"robots.txt", "public/robots.txt"},
		description:   "robots.txt with AI crawler opt-out directives",
	},
	{
		canonicalPath: ".well-known/ai.txt",
		alternatives:  []string{".well-known/ai.txt", "well-known/ai.txt", "public/.well-known/ai.txt"},
		description:   "/.well-known/ai.txt declaration (draft-car-ai-txt-wellknown-00)",
	},
	{
		canonicalPath: ".well-known/ai.json",
		alternatives:  []string{".well-known/ai.json", "well-known/ai.json", "public/.well-known/ai.json"},
		description:   "/.well-known/ai.json structured declaration",
	},
	{
		canonicalPath: ".well-known/tdmrep.json",
		alternatives:  []string{".well-known/tdmrep.json", "well-known/tdmrep.json", "public/.well-known/tdmrep.json"},
		description:   "/.well-known/tdmrep.json W3C TDM reservation file",
	},
	{
		canonicalPath: ".aiignore",
		alternatives:  []string{".aiignore"},
		description:   ".aiignore IDE and coding-agent exclusion file",
	},
}

// AuditProjectAIProtection inspects rootDir for missing static AI-directive protection files
// and reports AN-005 findings for each absent artifact.
func AuditProjectAIProtection(rootDir string) ([]Finding, error) {
	resolvedRoot, err := resolveRegularDir(rootDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafePath, err)
	}

	findings := make([]Finding, 0)
	for _, req := range projectAIProtectionRequirements {
		found := false
		for _, alt := range req.alternatives {
			candidate := filepath.Join(resolvedRoot, filepath.FromSlash(alt))
			if !isPathWithinRoot(resolvedRoot, candidate) {
				continue
			}
			info, statErr := os.Lstat(candidate)
			if statErr == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0 {
				found = true
				break
			}
		}
		if !found {
			findings = append(findings, Finding{
				RuleID:     "AN-005",
				Severity:   "warning",
				FilePath:   req.canonicalPath,
				Line:       0,
				ByteOffset: 0,
				Summary:    fmt.Sprintf("Missing static AI protection file: %s", req.description),
			})
		}
	}
	return findings, nil
}
