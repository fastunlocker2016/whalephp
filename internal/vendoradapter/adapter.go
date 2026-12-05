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
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/fastunlocker2016/whalephp/internal/privacy"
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
	defaultProbeTimeout   = 5 * time.Second
	defaultMaxProbeBytes  = 64 * 1024
	defaultEncodeTimeout  = 2 * time.Minute
	defaultMaxOutputBytes = 256 * 1024 // 256 KiB cap per output stream
	redactedPlaceholder   = "[REDACTED]"
)

var (
	// ErrInvalidBinaryPath indicates a malformed, unallowlisted, or unsafe vendor binary path.
	ErrInvalidBinaryPath = errors.New("vendoradapter: invalid or unallowlisted binary path")
	// ErrProbeFailed indicates a read-only version probe failed or timed out.
	ErrProbeFailed = errors.New("vendoradapter: read-only binary probe failed")
	// ErrInvalidEncodeRequest indicates malformed or unsafe encoding request parameters.
	ErrInvalidEncodeRequest = errors.New("vendoradapter: invalid encode request")
	// ErrUnsafeOutputPath indicates OutputDir overlaps WorkspaceDir or SourceDir or escapes containment.
	ErrUnsafeOutputPath = errors.New("vendoradapter: output directory must be isolated from workspace and source directories")
	// ErrMissingPrerequisite indicates a required official vendor binary, script, or PHP runtime is missing.
	ErrMissingPrerequisite = errors.New("vendoradapter: missing vendor binary or runtime prerequisite")
	// ErrMissingLicense indicates a required vendor license file or user-supplied key is missing or invalid.
	ErrMissingLicense = errors.New("vendoradapter: missing or invalid vendor license prerequisite")
	// ErrUnsupportedFlag indicates a requested CLI flag is forbidden or outside the vendor allowlist.
	ErrUnsupportedFlag = errors.New("vendoradapter: unsupported or forbidden vendor CLI flag")
	// ErrVendorExecutionFailed indicates the vendor subprocess failed to start or exited with a non-zero code.
	ErrVendorExecutionFailed = errors.New("vendoradapter: vendor encoder execution failed")
	// ErrExecutionTimeout indicates the vendor subprocess exceeded its wall-clock timeout.
	ErrExecutionTimeout = errors.New("vendoradapter: vendor encoder execution timed out")

	// CLI flag redaction scrubbers supplementing internal/privacy.RedactSecrets.
	reCLIFlagEqSecret    = regexp.MustCompile(`(?i)(--?(?:key|passphrase|with-passphrase|license-key|external-key|dynamic-key|secret|token|password)=)(?:"[^"]*"|'[^']*'|[^\s;,&]+)`)
	reCLIFlagSpaceSecret = regexp.MustCompile(`(?i)(--(?:key|passphrase|with-passphrase|license-key|external-key|dynamic-key|secret|token|password)\s+)(?:"[^"]*"|'[^']*'|[^\s;,&]+)`)
	reVendorEnvSecret    = regexp.MustCompile(`(?i)\b((?:phpcube|ioncube|wallphp|vendor|license|encryption)[_-]?(?:key|secret|token|passphrase)\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s;,&]+)`)

	sensitiveFlagPrefixes = []string{
		"--key=",
		"--passphrase=",
		"--with-passphrase=",
		"--license-key=",
		"--external-key=",
		"--dynamic-key=",
		"--secret=",
		"--token=",
		"--password=",
		"-k=",
	}

	sensitiveValueFlags = map[string]struct{}{
		"--key":             {},
		"--passphrase":      {},
		"--with-passphrase": {},
		"--license-key":     {},
		"--external-key":    {},
		"--dynamic-key":     {},
		"--secret":          {},
		"--token":           {},
		"--password":        {},
		"-k":                {},
	}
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

// EncodeRequest captures all validated inputs for Phase 3 isolated-workspace vendor encoding.
type EncodeRequest struct {
	WorkspaceDir          string        `json:"workspace_dir"`
	OutputDir             string        `json:"output_dir"`
	SourceDir             string        `json:"source_dir,omitempty"`
	PHPTarget             string        `json:"php_target,omitempty"`
	ProtectedRelPaths     []string      `json:"protected_rel_paths,omitempty"`
	ExcludeDirs           []string      `json:"exclude_dirs,omitempty"`
	IgnorePatterns        []string      `json:"ignore_patterns,omitempty"`
	EncodePatterns        []string      `json:"encode_patterns,omitempty"`
	LicenseFilePath       string        `json:"license_file_path,omitempty"`
	EncoderBinaryPath     string        `json:"encoder_binary_path,omitempty"`
	PHPRuntimePath        string        `json:"php_runtime_path,omitempty"`
	EncryptScriptPath     string        `json:"encrypt_script_path,omitempty"`
	EncryptionKey         string        `json:"-"` // User-supplied only; NEVER serialized or logged unredacted.
	IgnoreStrictWarnings  bool          `json:"ignore_strict_warnings,omitempty"`
	Timeout               time.Duration `json:"timeout,omitempty"`
	ExtraAllowlistedFlags []string      `json:"extra_allowlisted_flags,omitempty"`
}

// EncodeResult captures redacted execution diagnostics and bounded outputs from an official vendor CLI run.
type EncodeResult struct {
	Engine         string              `json:"engine"`
	CommandSummary string              `json:"command_summary"`
	Args           []string            `json:"args"`
	ExitCode       int                 `json:"exit_code"`
	DurationMS     int64               `json:"duration_ms"`
	StdoutRedacted string              `json:"stdout_redacted"`
	StderrRedacted string              `json:"stderr_redacted"`
	OutputDir      string              `json:"output_dir"`
	ProtectedCount int                 `json:"protected_count"`
	Status         CompatibilityStatus `json:"status"`
	Warnings       []string            `json:"warnings,omitempty"`
}

// Adapter defines WALLPHP's strictly read-only Phase 1 vendor preflight contract.
// Implementations NEVER emulate, patch, or bypass vendor tools.
type Adapter interface {
	Name() string
	DetectInstallation(ctx context.Context) (InstallationInfo, error)
	GetCapabilities() Capabilities
	Preflight(ctx context.Context, target TargetEnvironment) (PreflightReport, error)
}

// EncoderAdapter extends Adapter with Phase 3 allowlisted argument construction and
// isolated-workspace vendor CLI execution.
type EncoderAdapter interface {
	Adapter
	BuildArguments(req EncodeRequest) (executable string, args []string, redactedCmd string, err error)
	Encode(ctx context.Context, req EncodeRequest) (EncodeResult, error)
}

// VersionProbe executes an allowlisted read-only version flag (argument array only, no shell).
type VersionProbe interface {
	ProbeVersion(ctx context.Context, binaryPath string, args []string) (string, error)
}

// CommandRequest defines one allowlisted subprocess invocation executed without shell interpolation.
type CommandRequest struct {
	Executable     string
	Args           []string
	WorkingDir     string
	Timeout        time.Duration
	MaxOutputBytes int
}

// CommandOutput captures bounded stdout/stderr, exit code, truncation markers, and elapsed milliseconds.
type CommandOutput struct {
	Stdout          []byte
	Stderr          []byte
	ExitCode        int
	StdoutTruncated bool
	StderrTruncated bool
	DurationMS      int64
}

// CommandRunner executes allowlisted vendor or PHP binaries via explicit argument arrays.
type CommandRunner interface {
	Run(ctx context.Context, req CommandRequest) (CommandOutput, error)
}

// SafeCommandRunner runs allowlisted executables via exec.CommandContext with zero shell interpolation,
// clean minimal environment, bounded 256 KiB output capture, timeout, and cancellation.
type SafeCommandRunner struct {
	DefaultTimeout time.Duration
	MaxOutputBytes int
}

// Run executes req via exec.CommandContext with strict resource bounds and clean environment.
func (r SafeCommandRunner) Run(ctx context.Context, req CommandRequest) (CommandOutput, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return CommandOutput{}, err
	}
	if strings.TrimSpace(req.Executable) == "" || hasUnsafeBinaryChars(req.Executable) {
		return CommandOutput{}, fmt.Errorf("%w: unsafe executable path", ErrInvalidBinaryPath)
	}
	for _, arg := range req.Args {
		if strings.ContainsRune(arg, '\x00') {
			return CommandOutput{}, fmt.Errorf("%w: NUL byte in command argument", ErrInvalidEncodeRequest)
		}
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = r.DefaultTimeout
	}
	if timeout <= 0 {
		timeout = defaultEncodeTimeout
	}

	maxBytes := req.MaxOutputBytes
	if maxBytes <= 0 {
		maxBytes = r.MaxOutputBytes
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxOutputBytes
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, req.Executable, req.Args...)
	if req.WorkingDir != "" {
		cmd.Dir = req.WorkingDir
	}
	cmd.Env = minimalProcessEnv(req.Executable)

	stdoutBuf := &limitedBuffer{limit: maxBytes}
	stderrBuf := &limitedBuffer{limit: maxBytes}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	start := time.Now()
	err := cmd.Run()
	durMS := time.Since(start).Milliseconds()
	if durMS < 0 {
		durMS = 0
	}

	out := CommandOutput{
		Stdout:          stdoutBuf.Bytes(),
		Stderr:          stderrBuf.Bytes(),
		StdoutTruncated: stdoutBuf.truncated,
		StderrTruncated: stderrBuf.truncated,
		DurationMS:      durMS,
	}

	if err != nil {
		if parentErr := ctx.Err(); parentErr != nil {
			out.ExitCode = -1
			return out, parentErr
		}
		if runErr := runCtx.Err(); runErr != nil {
			out.ExitCode = -1
			if errors.Is(runErr, context.DeadlineExceeded) {
				return out, fmt.Errorf("%w: %w", ErrExecutionTimeout, context.DeadlineExceeded)
			}
			return out, runErr
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			out.ExitCode = exitErr.ExitCode()
			return out, nil
		}
		out.ExitCode = -1
		return out, fmt.Errorf("%w: execute %s: %v", ErrVendorExecutionFailed, filepath.Base(req.Executable), err)
	}

	return out, nil
}

func minimalProcessEnv(executable string) []string {
	safeDir := filepath.Dir(executable)
	env := []string{
		"LC_ALL=C",
		"LANG=C",
		"PATH=" + safeDir,
	}
	if runtime.GOOS == "windows" {
		if sysRoot := os.Getenv("SystemRoot"); sysRoot != "" {
			env = append(env, "SystemRoot="+sysRoot)
		}
		if tmp := os.Getenv("TEMP"); tmp != "" {
			env = append(env, "TEMP="+tmp)
		}
	}
	return env
}

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	remaining := l.limit - l.buf.Len()
	if remaining <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		_, _ = l.buf.Write(p[:remaining])
		l.truncated = true
		return len(p), nil
	}
	_, _ = l.buf.Write(p)
	return len(p), nil
}

func (l *limitedBuffer) Bytes() []byte {
	out := make([]byte, l.buf.Len())
	copy(out, l.buf.Bytes())
	return out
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

// RedactCommandOutput scrubs secrets (PEM blocks, tokens, license keys, --key=..., --passphrase=...)
// from vendor command output and diagnostics using internal/privacy.RedactSecrets plus CLI flag scrubbers.
func RedactCommandOutput(raw string, extraSecrets ...string) string {
	if raw == "" {
		return ""
	}
	out := privacy.RedactSecrets(raw)
	out = reCLIFlagEqSecret.ReplaceAllString(out, "${1}"+redactedPlaceholder)
	out = reCLIFlagSpaceSecret.ReplaceAllString(out, "${1}"+redactedPlaceholder)
	out = reVendorEnvSecret.ReplaceAllString(out, "${1}"+redactedPlaceholder)
	for _, secret := range extraSecrets {
		if secret != "" {
			out = strings.ReplaceAll(out, secret, redactedPlaceholder)
		}
	}
	return out
}

// RedactArgs returns a safe display copy of args with all sensitive CLI flag values and embedded secrets redacted.
func RedactArgs(args []string, extraSecrets ...string) []string {
	if len(args) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(args))
	redactNext := false
	for _, arg := range args {
		if redactNext {
			out = append(out, redactedPlaceholder)
			redactNext = false
			continue
		}
		lower := strings.ToLower(arg)
		if _, isValFlag := sensitiveValueFlags[lower]; isValFlag {
			out = append(out, arg)
			redactNext = true
			continue
		}
		matchedPrefix := false
		for _, prefix := range sensitiveFlagPrefixes {
			if strings.HasPrefix(lower, prefix) {
				out = append(out, arg[:len(prefix)]+redactedPlaceholder)
				matchedPrefix = true
				break
			}
		}
		if matchedPrefix {
			continue
		}
		out = append(out, RedactCommandOutput(arg, extraSecrets...))
	}
	return out
}

// FormatRedactedCommand returns a redacted safe display copy of args and a single-line redacted command summary.
func FormatRedactedCommand(executable string, args []string, extraSecrets ...string) ([]string, string) {
	redactedArgs := RedactArgs(args, extraSecrets...)
	parts := make([]string, 0, 1+len(redactedArgs))
	parts = append(parts, quoteForDisplay(RedactCommandOutput(executable, extraSecrets...)))
	for _, a := range redactedArgs {
		parts = append(parts, quoteForDisplay(a))
	}
	return redactedArgs, strings.Join(parts, " ")
}

func quoteForDisplay(token string) string {
	if token == "" {
		return `""`
	}
	if strings.ContainsAny(token, " \t\"'") {
		return fmt.Sprintf("%q", token)
	}
	return token
}

func boundAndRedactStream(raw []byte, alreadyTruncated bool, limit int, extraSecrets ...string) (string, bool) {
	if limit <= 0 {
		limit = defaultMaxOutputBytes
	}
	truncated := alreadyTruncated
	if len(raw) > limit {
		raw = raw[:limit]
		truncated = true
	}
	redacted := RedactCommandOutput(string(raw), extraSecrets...)
	if len(redacted) > limit {
		redacted = redacted[:limit]
		truncated = true
	}
	return redacted, truncated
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

func hasUnsafeBinaryChars(raw string) bool {
	if strings.ContainsRune(raw, '\x00') || strings.ContainsAny(raw, ";|&`$><\r\n") {
		return true
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func hasTraversalSegment(raw string) bool {
	normalizedSlashes := strings.ReplaceAll(raw, "\\", "/")
	for _, seg := range strings.Split(normalizedSlashes, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

func validateAllowlistedBinary(rawPath string, allowlistedNames map[string]struct{}) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", nil
	}
	if hasUnsafeBinaryChars(trimmed) {
		return "", fmt.Errorf("%w: unsafe characters in path", ErrInvalidBinaryPath)
	}
	if hasTraversalSegment(trimmed) {
		return "", fmt.Errorf("%w: path traversal rejected", ErrInvalidBinaryPath)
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

func validateRegularFilePath(rawPath, fieldName string, notExistErr, invalidErr error, requireNonEmpty bool) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", fmt.Errorf("%w: %s must not be empty", invalidErr, fieldName)
	}
	if hasUnsafeBinaryChars(trimmed) {
		return "", fmt.Errorf("%w: unsafe characters in %s", invalidErr, fieldName)
	}
	if hasTraversalSegment(trimmed) {
		return "", fmt.Errorf("%w: path traversal rejected in %s", invalidErr, fieldName)
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: resolve %s: %v", invalidErr, fieldName, err)
	}
	info, err := os.Lstat(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w: %s does not exist on disk", notExistErr, fieldName)
		}
		return "", fmt.Errorf("%w: stat %s: %v", invalidErr, fieldName, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: symlinked %s rejected", invalidErr, fieldName)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: %s must be a regular file", invalidErr, fieldName)
	}
	if requireNonEmpty && info.Size() == 0 {
		return "", fmt.Errorf("%w: %s is empty", notExistErr, fieldName)
	}
	return absPath, nil
}

func validateDirPath(rawPath, fieldName string, mustExist bool) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", fmt.Errorf("%w: %s must not be empty", ErrInvalidEncodeRequest, fieldName)
	}
	if hasUnsafeBinaryChars(trimmed) {
		return "", fmt.Errorf("%w: unsafe characters in %s", ErrInvalidEncodeRequest, fieldName)
	}
	if hasTraversalSegment(trimmed) {
		return "", fmt.Errorf("%w: path traversal rejected in %s", ErrInvalidEncodeRequest, fieldName)
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: resolve %s: %v", ErrInvalidEncodeRequest, fieldName, err)
	}
	info, err := os.Lstat(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if mustExist {
				return "", fmt.Errorf("%w: %s does not exist", ErrInvalidEncodeRequest, fieldName)
			}
			return absPath, nil
		}
		return "", fmt.Errorf("%w: stat %s: %v", ErrInvalidEncodeRequest, fieldName, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: symlinked %s rejected", ErrInvalidEncodeRequest, fieldName)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: %s must be a directory", ErrInvalidEncodeRequest, fieldName)
	}
	return absPath, nil
}

func evalPathBestEffort(absPath string) string {
	cleaned := filepath.Clean(absPath)
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return filepath.Clean(resolved)
	}
	// Resolve nearest existing ancestor and re-attach remaining relative tail.
	var tail []string
	cur := cleaned
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return cleaned
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{resolved}, tail...)
			return filepath.Clean(filepath.Join(parts...))
		}
	}
}

func isSameOrSubpath(baseDir, candidate string) bool {
	if runtime.GOOS == "windows" {
		baseDir = strings.ToLower(baseDir)
		candidate = strings.ToLower(candidate)
	}
	rel, err := filepath.Rel(baseDir, candidate)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func ensureIsolatedOutputDir(outputAbs string, forbiddenDirs ...string) error {
	normOut := evalPathBestEffort(outputAbs)
	for _, rawForbidden := range forbiddenDirs {
		if strings.TrimSpace(rawForbidden) == "" {
			continue
		}
		normForbidden := evalPathBestEffort(rawForbidden)
		if isSameOrSubpath(normForbidden, normOut) {
			return fmt.Errorf("%w: output directory must not equal or reside inside workspace/source directory", ErrUnsafeOutputPath)
		}
		if isSameOrSubpath(normOut, normForbidden) {
			return fmt.Errorf("%w: output directory must not enclose workspace/source directory", ErrUnsafeOutputPath)
		}
	}
	return nil
}

func validateRelPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: relative path must not be empty", ErrInvalidEncodeRequest)
	}
	for _, r := range trimmed {
		if r == '\x00' || unicode.IsControl(r) {
			return "", fmt.Errorf("%w: control or NUL character in relative path", ErrInvalidEncodeRequest)
		}
	}
	// Reject absolute POSIX paths, UNC paths, and Windows drive-letter paths.
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") {
		return "", fmt.Errorf("%w: absolute path rejected: %q", ErrInvalidEncodeRequest, trimmed)
	}
	if len(trimmed) >= 2 && trimmed[1] == ':' && ((trimmed[0] >= 'a' && trimmed[0] <= 'z') || (trimmed[0] >= 'A' && trimmed[0] <= 'Z')) {
		return "", fmt.Errorf("%w: drive-qualified path rejected: %q", ErrInvalidEncodeRequest, trimmed)
	}
	if strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("%w: relative path starting with '-' rejected to prevent CLI option injection", ErrInvalidEncodeRequest)
	}

	normalized := strings.ReplaceAll(trimmed, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: unsafe path segment in %q", ErrInvalidEncodeRequest, raw)
		}
	}
	return normalized, nil
}

func validateProtectedRelPaths(rawPaths []string) ([]string, error) {
	seen := make(map[string]struct{}, len(rawPaths))
	out := make([]string, 0, len(rawPaths))
	for _, p := range rawPaths {
		norm, err := validateRelPath(p)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[norm]; dup {
			return nil, fmt.Errorf("%w: duplicate normalized relative path %q", ErrInvalidEncodeRequest, norm)
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out, nil
}

func validatePatternToken(raw, fieldName string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("%w: %s entry must not be empty", ErrInvalidEncodeRequest, fieldName)
	}
	for _, r := range trimmed {
		if r == '\x00' || unicode.IsControl(r) {
			return "", fmt.Errorf("%w: control or NUL character in %s", ErrInvalidEncodeRequest, fieldName)
		}
	}
	if strings.ContainsAny(trimmed, ";|&`$><\r\n") {
		return "", fmt.Errorf("%w: unsafe characters in %s", ErrInvalidEncodeRequest, fieldName)
	}
	if strings.HasPrefix(trimmed, "-") {
		return "", fmt.Errorf("%w: %s entry starting with '-' rejected", ErrInvalidEncodeRequest, fieldName)
	}
	if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") {
		return "", fmt.Errorf("%w: absolute path rejected in %s", ErrInvalidEncodeRequest, fieldName)
	}
	if len(trimmed) >= 2 && trimmed[1] == ':' && ((trimmed[0] >= 'a' && trimmed[0] <= 'z') || (trimmed[0] >= 'A' && trimmed[0] <= 'Z')) {
		return "", fmt.Errorf("%w: drive-qualified path rejected in %s", ErrInvalidEncodeRequest, fieldName)
	}
	if hasTraversalSegment(trimmed) {
		return "", fmt.Errorf("%w: path traversal rejected in %s", ErrInvalidEncodeRequest, fieldName)
	}
	return strings.ReplaceAll(trimmed, "\\", "/"), nil
}

func validateSafeSecretValue(val, flagName string) error {
	if strings.TrimSpace(val) == "" {
		return fmt.Errorf("%w: %s requires a non-empty value", ErrInvalidEncodeRequest, flagName)
	}
	for _, r := range val {
		if r == '\x00' || r == '\r' || r == '\n' || unicode.IsControl(r) {
			return fmt.Errorf("%w: %s contains invalid control characters", ErrInvalidEncodeRequest, flagName)
		}
	}
	return nil
}

// copyWorkspaceIsolated copies regular files from workspaceAbs into outputAbs without following symlinks
// and without modifying workspaceAbs. Returns warnings for skipped symlinks/special files.
func copyWorkspaceIsolated(workspaceAbs, outputAbs string, excludeDirs []string) ([]string, error) {
	if err := os.MkdirAll(outputAbs, 0o755); err != nil {
		return nil, fmt.Errorf("%w: create isolated output directory: %v", ErrInvalidEncodeRequest, err)
	}

	excludedSet := make(map[string]struct{}, len(excludeDirs))
	for _, ex := range excludeDirs {
		cleaned := strings.Trim(strings.ReplaceAll(strings.TrimSpace(ex), "\\", "/"), "/")
		if cleaned != "" {
			excludedSet[cleaned] = struct{}{}
		}
	}

	var warnings []string
	var walk func(relDir string) error
	walk = func(relDir string) error {
		srcDir := workspaceAbs
		dstDir := outputAbs
		if relDir != "" {
			srcDir = filepath.Join(workspaceAbs, filepath.FromSlash(relDir))
			dstDir = filepath.Join(outputAbs, filepath.FromSlash(relDir))
		}
		entries, err := os.ReadDir(srcDir)
		if err != nil {
			return fmt.Errorf("read workspace directory: %w", err)
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, entry := range entries {
			name := entry.Name()
			relPath := name
			if relDir != "" {
				relPath = relDir + "/" + name
			}
			info, err := os.Lstat(filepath.Join(srcDir, name))
			if err != nil {
				return fmt.Errorf("stat workspace entry %q: %w", relPath, err)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				warnings = append(warnings, fmt.Sprintf("skipped symlink in workspace: %s", relPath))
				continue
			}
			if info.IsDir() {
				if _, skip := excludedSet[relPath]; skip {
					continue
				}
				if _, skipName := excludedSet[name]; skipName {
					continue
				}
				if err := os.MkdirAll(filepath.Join(dstDir, name), 0o755); err != nil {
					return fmt.Errorf("create output subdirectory %q: %w", relPath, err)
				}
				if err := walk(relPath); err != nil {
					return err
				}
				continue
			}
			if !info.Mode().IsRegular() {
				warnings = append(warnings, fmt.Sprintf("skipped non-regular workspace entry: %s", relPath))
				continue
			}
			if err := copyRegularFile(filepath.Join(srcDir, name), filepath.Join(dstDir, name), info.Mode().Perm()); err != nil {
				return fmt.Errorf("copy %q to isolated output: %w", relPath, err)
			}
		}
		return nil
	}

	if err := walk(""); err != nil {
		return warnings, err
	}
	return warnings, nil
}

func copyRegularFile(src, dst string, perm os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	if perm == 0 {
		perm = 0o644
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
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
