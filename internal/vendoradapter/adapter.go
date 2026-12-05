package vendoradapter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// CompatibilityStatus uses the exact canonical vocabulary from docs/04-platforms/COMPATIBILITY-MATRIX.md.
// Only StatusVerified means WALLPHP automated testing passed on the exact environment.
type CompatibilityStatus string

const (
	StatusVerified     CompatibilityStatus = "Verified"
	StatusVendorStated CompatibilityStatus = "Vendor-stated"
	StatusPlanned      CompatibilityStatus = "Planned"
	StatusBlocked      CompatibilityStatus = "Blocked"
	StatusUnsupported  CompatibilityStatus = "Unsupported"
	StatusUnknown      CompatibilityStatus = "Unknown"
)

const (
	defaultProbeTimeout  = 5 * time.Second
	defaultMaxProbeBytes = 64 * 1024
)

var (
	// ErrInvalidBinaryPath indicates a malformed, unallowlisted, or unsafe vendor binary path.
	ErrInvalidBinaryPath = errors.New("vendoradapter: invalid or unallowlisted binary path")
	// ErrProbeFailed indicates a read-only version probe failed or timed out.
	ErrProbeFailed = errors.New("vendoradapter: read-only binary probe failed")
)

// IsValidStatus reports whether s is a canonical WALLPHP compatibility status.
func IsValidStatus(s CompatibilityStatus) bool {
	switch s {
	case StatusVerified, StatusVendorStated, StatusPlanned, StatusBlocked, StatusUnsupported, StatusUnknown:
		return true
	default:
		return false
	}
}

// TargetEnvironment describes the target PHP runtime and hosting environment for read-only preflight.
type TargetEnvironment struct {
	OS               string `json:"os"`
	Arch             string `json:"arch"`
	Libc             string `json:"libc,omitempty"`
	Compiler         string `json:"compiler,omitempty"`
	PHPVersion       string `json:"php_version"`
	ZendModuleAPI    string `json:"zend_module_api,omitempty"`
	ThreadSafety     string `json:"thread_safety,omitempty"`
	DebugBuild       bool   `json:"debug_build,omitempty"`
	SAPI             string `json:"sapi,omitempty"`
	SharedHosting    bool   `json:"shared_hosting,omitempty"`
	CanInstallLoader bool   `json:"can_install_loader,omitempty"`
}

// InstallationInfo summarizes read-only local detection of an official customer-licensed vendor binary.
type InstallationInfo struct {
	Vendor          string              `json:"vendor"`
	Installed       bool                `json:"installed"`
	BinaryPath      string              `json:"binary_path,omitempty"`
	DetectedVersion string              `json:"detected_version,omitempty"`
	Status          CompatibilityStatus `json:"status"`
	LicenseStatus   string              `json:"license_status"`
	Notes           []string            `json:"notes,omitempty"`
}

// CapabilityClaim pairs a documented vendor capability with its honest evidence status.
type CapabilityClaim struct {
	Feature     string              `json:"feature"`
	Description string              `json:"description"`
	Status      CompatibilityStatus `json:"status"`
	SourceURL   string              `json:"source_url,omitempty"`
}

// Capabilities reports vendor-stated capabilities and honest verification boundaries.
type Capabilities struct {
	Vendor              string            `json:"vendor"`
	Product             string            `json:"product"`
	ReadOnlyPhase1      bool              `json:"read_only_phase1"`
	SupportedPHPSyntax  []string          `json:"supported_php_syntax"`
	SupportedPHPRuntime []string          `json:"supported_php_runtime"`
	SupportedPlatforms  []string          `json:"supported_platforms"`
	Claims              []CapabilityClaim `json:"claims"`
	HonestBoundaryNote  string            `json:"honest_boundary_note"`
}

// PreflightCheck is a single evaluated compatibility check inside a PreflightReport.
type PreflightCheck struct {
	Name    string              `json:"name"`
	Status  CompatibilityStatus `json:"status"`
	Message string              `json:"message"`
}

// PreflightReport summarizes Phase 1 strictly read-only compatibility evaluation.
type PreflightReport struct {
	Vendor        string              `json:"vendor"`
	ReadOnly      bool                `json:"read_only"`
	OverallStatus CompatibilityStatus `json:"overall_status"`
	Installation  InstallationInfo    `json:"installation"`
	Target        TargetEnvironment   `json:"target"`
	Checks        []PreflightCheck    `json:"checks"`
	Blockers      []string            `json:"blockers,omitempty"`
	Warnings      []string            `json:"warnings,omitempty"`
}

// Adapter defines WALLPHP's strictly read-only Phase 1 vendor preflight contract.
// Implementations NEVER emulate, patch, bypass, or invoke encoding mutations in Phase 1.
type Adapter interface {
	Name() string
	DetectInstallation(ctx context.Context) (InstallationInfo, error)
	GetCapabilities() Capabilities
	Preflight(ctx context.Context, target TargetEnvironment) (PreflightReport, error)
}

// VersionProbe executes an allowlisted read-only version flag (argument array only, no shell).
type VersionProbe interface {
	ProbeVersion(ctx context.Context, binaryPath string, args []string) (string, error)
}

// SafeExecProbe runs an allowlisted binary with explicit argument arrays, cleaned environment,
// bounded output capture, and strict timeout/cancellation.
type SafeExecProbe struct {
	Timeout  time.Duration
	MaxBytes int64
}

// ProbeVersion runs binaryPath with args via exec.CommandContext without shell interpolation.
func (p SafeExecProbe) ProbeVersion(ctx context.Context, binaryPath string, args []string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	timeout := p.Timeout
	if timeout <= 0 {
		timeout = defaultProbeTimeout
	}
	maxBytes := p.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxProbeBytes
	}

	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(probeCtx, binaryPath, args...)
	cmd.Env = []string{"LC_ALL=C", "LANG=C"}

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return "", fmt.Errorf("%w: stdout pipe: %v", ErrProbeFailed, err)
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return "", fmt.Errorf("%w: stderr pipe: %v", ErrProbeFailed, err)
	}

	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("%w: start: %v", ErrProbeFailed, err)
	}

	outBytes, _ := io.ReadAll(io.LimitReader(stdoutPipe, maxBytes))
	errBytes, _ := io.ReadAll(io.LimitReader(stderrPipe, maxBytes))
	waitErr := cmd.Wait()
	if probeCtx.Err() != nil {
		return "", fmt.Errorf("%w: %v", ErrProbeFailed, probeCtx.Err())
	}
	if waitErr != nil {
		return "", fmt.Errorf("%w: %v", ErrProbeFailed, waitErr)
	}

	combined := strings.TrimSpace(string(bytes.TrimSpace(outBytes)))
	if combined == "" {
		combined = strings.TrimSpace(string(bytes.TrimSpace(errBytes)))
	}
	firstLine := firstNonEmptyLine(combined)
	if len(firstLine) > 256 {
		firstLine = firstLine[:256]
	}
	return firstLine, nil
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func validateAllowlistedBinary(rawPath string, allowlistedNames map[string]struct{}) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsRune(trimmed, '\x00') || strings.ContainsAny(trimmed, ";|&`$><\r\n") {
		return "", fmt.Errorf("%w: unsafe characters in path", ErrInvalidBinaryPath)
	}
	normalizedSlashes := strings.ReplaceAll(trimmed, "\\", "/")
	for _, seg := range strings.Split(normalizedSlashes, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path traversal rejected", ErrInvalidBinaryPath)
		}
	}

	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: resolve path: %v", ErrInvalidBinaryPath, err)
	}

	base := strings.ToLower(filepath.Base(absPath))
	if _, ok := allowlistedNames[base]; !ok {
		return "", fmt.Errorf("%w: executable %q is not in vendor allowlist", ErrInvalidBinaryPath, base)
	}

	info, err := os.Lstat(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", os.ErrNotExist
		}
		return "", fmt.Errorf("%w: stat binary: %v", ErrInvalidBinaryPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: symlinked binary path rejected", ErrInvalidBinaryPath)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: binary path is not a regular file", ErrInvalidBinaryPath)
	}
	return absPath, nil
}

func normalizeMinorPHP(ver string) string {
	trimmed := strings.TrimSpace(ver)
	if trimmed == "" {
		return ""
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) >= 2 {
		return parts[0] + "." + parts[1]
	}
	return trimmed
}

func isEmptyTarget(t TargetEnvironment) bool {
	return strings.TrimSpace(t.OS) == "" &&
		strings.TrimSpace(t.Arch) == "" &&
		strings.TrimSpace(t.PHPVersion) == ""
}
