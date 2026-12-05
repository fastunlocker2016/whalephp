package vendoradapter

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
)

var phpcubeAllowedBinaries = map[string]struct{}{
	"phpcube":         {},
	"phpcube-cli":     {},
	"phpcube.exe":     {},
	"phpcube-cli.exe": {},
}

var phpcubeAllowedBoolFlags = map[string]struct{}{
	"--strict":  {},
	"--verbose": {},
	"--quiet":   {},
}

var phpcubeAllowedPHPTargets = map[string]struct{}{
	"8.3": {},
	"8.4": {},
	"8.5": {},
}

// PHPcubePreflightAdapter implements read-only Phase 1 detection/preflight and Phase 3
// isolated-workspace encoding orchestration for customer-licensed PHPcube V2 installations.
type PHPcubePreflightAdapter struct {
	BinaryPath        string
	PHPRuntimePath    string
	EncryptScriptPath string
	LicenseFilePath   string
	Probe             VersionProbe
	Runner            CommandRunner
}

// Compile-time assertion that PHPcubePreflightAdapter implements EncoderAdapter.
var _ EncoderAdapter = (*PHPcubePreflightAdapter)(nil)

// NewPHPcubePreflightAdapter creates a PHPcube V2 adapter with safe read-only probe and command runner defaults.
func NewPHPcubePreflightAdapter(binaryPath string) *PHPcubePreflightAdapter {
	return &PHPcubePreflightAdapter{
		BinaryPath: binaryPath,
		Probe:      SafeExecProbe{},
		Runner:     SafeCommandRunner{},
	}
}

// NewPHPcubeAdapter creates a Phase 3 PHPcube V2 EncoderAdapter (backward-compatible alias for NewPHPcubePreflightAdapter).
func NewPHPcubeAdapter(binaryPath string) *PHPcubePreflightAdapter {
	return NewPHPcubePreflightAdapter(binaryPath)
}

// Name returns the canonical vendor adapter name.
func (a *PHPcubePreflightAdapter) Name() string {
	return "phpcube"
}

// GetCapabilities returns honest Vendor-stated PHPcube V2 capabilities without fabricating Verified status.
func (a *PHPcubePreflightAdapter) GetCapabilities() Capabilities {
	return Capabilities{
		Vendor:              "phpcube",
		Product:             "PHPcube V2",
		ReadOnlyPhase1:      true,
		SupportedPHPSyntax:  []string{"8.3", "8.4", "8.5"},
		SupportedPHPRuntime: []string{"8.3", "8.4", "8.5"},
		SupportedPlatforms:  []string{"linux/x86_64"},
		Claims: []CapabilityClaim{
			{
				Feature:     "V2 Binary Format & Cryptography",
				Description: "Binary format PHPCUBE\\x02 combining AES-256 encryption, HMAC-SHA256 integrity verification, and Ed25519 signatures via standalone phpcube-cli or tools/encrypt.php list mode.",
				Status:      StatusVendorStated,
				SourceURL:   "https://phpcube.dev/security",
			},
			{
				Feature:     "Native Zend Loader (phpcube.so)",
				Description: "Native C Zend extension executing decrypted Zend opcodes in RAM for Linux x86_64 PHP 8.3, 8.4, and 8.5 with anti-debug, explicit_bzero hardening, and explicit protected_files.txt list mode.",
				Status:      StatusVendorStated,
				SourceURL:   "https://phpcube.dev/installation",
			},
			{
				Feature:     "Windows x64 & Linux ARM64 Runtime Loaders",
				Description: "Not claimed without written vendor confirmation and approved native binaries.",
				Status:      StatusUnsupported,
				SourceURL:   "https://phpcube.dev/download",
			},
		},
		HonestBoundaryNote: "All PHPcube V2 capabilities remain Vendor-stated until WALLPHP executes reproducible exact-environment tests with a customer-licensed binary and loader. WALLPHP never emulates, patches, or bypasses PHPcube.",
	}
}

// DetectInstallation performs strictly read-only inspection of the configured allowlisted PHPcube binary.
func (a *PHPcubePreflightAdapter) DetectInstallation(ctx context.Context) (InstallationInfo, error) {
	if ctx != nil && ctx.Err() != nil {
		return InstallationInfo{}, ctx.Err()
	}

	info := InstallationInfo{
		Vendor:        a.Name(),
		Installed:     false,
		Status:        StatusUnknown,
		LicenseStatus: "not_detected",
	}

	if strings.TrimSpace(a.BinaryPath) == "" {
		info.Notes = []string{
			"No licensed PHPcube CLI binary path configured; Phase 1 adapter operates in read-only preflight mode only.",
		}
		return info, nil
	}

	validPath, err := validateAllowlistedBinary(a.BinaryPath, phpcubeAllowedBinaries)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			info.BinaryPath = a.BinaryPath
			info.Status = StatusBlocked
			info.Notes = []string{"Configured PHPcube binary path does not exist on disk."}
			return info, nil
		}
		return info, err
	}

	probe := a.Probe
	if probe == nil {
		probe = SafeExecProbe{}
	}
	versionOut, err := probe.ProbeVersion(ctx, validPath, []string{"--version"})
	if err != nil {
		info.BinaryPath = validPath
		info.Status = StatusBlocked
		info.Notes = []string{"Configured PHPcube binary failed read-only --version probe."}
		return info, err
	}

	info.Installed = true
	info.BinaryPath = validPath
	info.DetectedVersion = versionOut
	info.Status = StatusVendorStated
	info.LicenseStatus = "customer_managed_unverified"
	info.Notes = []string{
		"Official binary detected via read-only version probe; encoding requires isolated workspace and authorized license.lic or user-supplied key.",
	}
	return info, nil
}

// Preflight runs strictly read-only compatibility checks for target without mutating files or invoking encoding.
func (a *PHPcubePreflightAdapter) Preflight(ctx context.Context, target TargetEnvironment) (PreflightReport, error) {
	inst, err := a.DetectInstallation(ctx)
	if err != nil && errors.Is(err, ErrInvalidBinaryPath) {
		return PreflightReport{}, err
	}

	report := PreflightReport{
		Vendor:       a.Name(),
		ReadOnly:     true,
		Installation: inst,
		Target:       target,
		Checks:       make([]PreflightCheck, 0, 5),
	}

	hasUnsupported := false
	hasBlocked := false
	hasUnknown := false

	// 1. Installation check.
	if !inst.Installed {
		status := StatusBlocked
		if isEmptyTarget(target) && strings.TrimSpace(a.BinaryPath) == "" {
			status = StatusUnknown
			hasUnknown = true
		} else {
			hasBlocked = true
		}
		msg := "Licensed PHPcube CLI binary is not installed or configured."
		report.Checks = append(report.Checks, PreflightCheck{Name: "binary_installation", Status: status, Message: msg})
		report.Blockers = append(report.Blockers, msg)
	} else {
		report.Checks = append(report.Checks, PreflightCheck{
			Name:    "binary_installation",
			Status:  StatusVendorStated,
			Message: fmt.Sprintf("Detected PHPcube CLI (%s) in read-only mode.", inst.DetectedVersion),
		})
	}

	// 2. Target OS & Architecture check (PHPcube public docs specify Linux x86_64 only).
	osLower := strings.ToLower(strings.TrimSpace(target.OS))
	archLower := strings.ToLower(strings.TrimSpace(target.Arch))
	switch {
	case osLower == "" || archLower == "":
		hasUnknown = true
		msg := "Target OS or CPU architecture not specified; cannot assess PHPcube Linux x86_64 loader match."
		report.Checks = append(report.Checks, PreflightCheck{Name: "platform_abi", Status: StatusUnknown, Message: msg})
		report.Warnings = append(report.Warnings, msg)
	case osLower == "windows" || archLower == "arm64" || archLower == "aarch64":
		hasUnsupported = true
		msg := fmt.Sprintf("Target %s/%s is outside vendor-stated PHPcube Linux x86_64 loader scope; do not claim support without vendor confirmation.", target.OS, target.Arch)
		report.Checks = append(report.Checks, PreflightCheck{Name: "platform_abi", Status: StatusUnsupported, Message: msg})
		report.Blockers = append(report.Blockers, msg)
	case osLower == "linux" && (archLower == "x86_64" || archLower == "amd64"):
		report.Checks = append(report.Checks, PreflightCheck{
			Name:    "platform_abi",
			Status:  StatusVendorStated,
			Message: "Linux x86_64 matches vendor-stated phpcube.so platform scope (exact glibc/musl verification still required).",
		})
	default:
		hasUnsupported = true
		msg := fmt.Sprintf("Target %s/%s is unsupported by documented PHPcube Linux x86_64 scope.", target.OS, target.Arch)
		report.Checks = append(report.Checks, PreflightCheck{Name: "platform_abi", Status: StatusUnsupported, Message: msg})
		report.Blockers = append(report.Blockers, msg)
	}

	// 3. Target PHP minor version check (vendor-stated: 8.3, 8.4, 8.5).
	minor := normalizeMinorPHP(target.PHPVersion)
	switch minor {
	case "":
		hasUnknown = true
		msg := "Target PHP minor version not specified."
		report.Checks = append(report.Checks, PreflightCheck{Name: "php_version", Status: StatusUnknown, Message: msg})
		report.Warnings = append(report.Warnings, msg)
	case "8.3", "8.4", "8.5":
		report.Checks = append(report.Checks, PreflightCheck{
			Name:    "php_version",
			Status:  StatusVendorStated,
			Message: fmt.Sprintf("PHP %s is within vendor-stated PHPcube 8.3–8.5 scope; exact ZEND_MODULE_API_NO verification still required.", minor),
		})
	default:
		hasUnsupported = true
		msg := fmt.Sprintf("PHP %s is outside vendor-stated PHPcube 8.3–8.5 range.", minor)
		report.Checks = append(report.Checks, PreflightCheck{Name: "php_version", Status: StatusUnsupported, Message: msg})
		report.Blockers = append(report.Blockers, msg)
	}

	// 4. Shared hosting & Zend loader installation gate.
	if target.SharedHosting && !target.CanInstallLoader {
		hasBlocked = true
		msg := "Shared hosting target prohibits installing custom native phpcube.so Zend extension."
		report.Checks = append(report.Checks, PreflightCheck{Name: "hosting_loader_permission", Status: StatusBlocked, Message: msg})
		report.Blockers = append(report.Blockers, msg)
	}

	// 5. Web/FPM SAPI check.
	sapiLower := strings.ToLower(strings.TrimSpace(target.SAPI))
	if sapiLower == "" || sapiLower == "unknown" || sapiLower == "cli" {
		msg := "Web/FPM SAPI runtime has not been independently verified; CLI facts must not be assumed to match web SAPI."
		report.Checks = append(report.Checks, PreflightCheck{Name: "web_sapi_evidence", Status: StatusUnknown, Message: msg})
		report.Warnings = append(report.Warnings, msg)
	}

	// Never fabricate StatusVerified in read-only preflight!
	switch {
	case hasUnsupported:
		report.OverallStatus = StatusUnsupported
	case hasBlocked:
		report.OverallStatus = StatusBlocked
	case hasUnknown:
		report.OverallStatus = StatusUnknown
	default:
		report.OverallStatus = StatusVendorStated
	}

	return report, nil
}

type phpcubeResolvedPlan struct {
	scriptMode     bool
	executable     string
	scriptPath     string
	workspaceAbs   string
	outputAbs      string
	listFilePath   string
	protectedPaths []string
	excludeDirs    []string
	extraFlags     []string
	secretValues   []string
	timeout        time.Duration
}

func (a *PHPcubePreflightAdapter) resolveEncodePlan(req EncodeRequest) (phpcubeResolvedPlan, error) {
	workspaceAbs, err := validateDirPath(req.WorkspaceDir, "workspace_dir", true)
	if err != nil {
		return phpcubeResolvedPlan{}, err
	}
	outputAbs, err := validateDirPath(req.OutputDir, "output_dir", false)
	if err != nil {
		return phpcubeResolvedPlan{}, err
	}

	var sourceAbs string
	if strings.TrimSpace(req.SourceDir) != "" {
		sourceAbs, err = validateDirPath(req.SourceDir, "source_dir", true)
		if err != nil {
			return phpcubeResolvedPlan{}, err
		}
	}
	if err := ensureIsolatedOutputDir(outputAbs, workspaceAbs, sourceAbs); err != nil {
		return phpcubeResolvedPlan{}, err
	}

	if minor := normalizeMinorPHP(req.PHPTarget); minor != "" {
		if _, ok := phpcubeAllowedPHPTargets[minor]; !ok {
			return phpcubeResolvedPlan{}, fmt.Errorf("%w: PHPcube supports PHP 8.3–8.5 targets only, got %q", ErrInvalidEncodeRequest, req.PHPTarget)
		}
	}

	if len(req.ProtectedRelPaths) == 0 {
		return phpcubeResolvedPlan{}, fmt.Errorf("%w: PHPcube has no --exclude flag; ProtectedRelPaths must explicitly list at least one relative PHP file", ErrInvalidEncodeRequest)
	}
	protectedPaths, err := validateProtectedRelPaths(req.ProtectedRelPaths)
	if err != nil {
		return phpcubeResolvedPlan{}, err
	}

	excludeDirs := make([]string, 0, len(req.ExcludeDirs))
	for _, ex := range req.ExcludeDirs {
		tok, err := validatePatternToken(ex, "exclude_dirs")
		if err != nil {
			return phpcubeResolvedPlan{}, err
		}
		excludeDirs = append(excludeDirs, tok)
	}

	// Determine PHP CLI script mode (tools/encrypt.php) vs standalone C binary mode (phpcube-cli).
	binCandidate := strings.TrimSpace(req.EncoderBinaryPath)
	if binCandidate == "" {
		binCandidate = strings.TrimSpace(a.BinaryPath)
	}
	scriptCandidate := strings.TrimSpace(req.EncryptScriptPath)
	if scriptCandidate == "" {
		scriptCandidate = strings.TrimSpace(a.EncryptScriptPath)
	}
	if scriptCandidate == "" && strings.EqualFold(filepath.Base(strings.ReplaceAll(binCandidate, "\\", "/")), "encrypt.php") {
		scriptCandidate = binCandidate
	}

	plan := phpcubeResolvedPlan{
		workspaceAbs:   workspaceAbs,
		outputAbs:      outputAbs,
		protectedPaths: protectedPaths,
		excludeDirs:    excludeDirs,
		timeout:        req.Timeout,
	}
	if plan.timeout <= 0 {
		plan.timeout = defaultEncodeTimeout
	}

	var toolDir string
	if scriptCandidate != "" {
		plan.scriptMode = true
		scriptAbs, err := validatePHPcubeScript(scriptCandidate)
		if err != nil {
			return phpcubeResolvedPlan{}, err
		}
		phpCandidate := strings.TrimSpace(req.PHPRuntimePath)
		if phpCandidate == "" {
			phpCandidate = strings.TrimSpace(a.PHPRuntimePath)
		}
		phpAbs, err := validatePHPRuntime(phpCandidate)
		if err != nil {
			return phpcubeResolvedPlan{}, err
		}
		plan.executable = phpAbs
		plan.scriptPath = scriptAbs
		plan.listFilePath = filepath.Join(outputAbs, "protected_files.txt")
		toolDir = filepath.Dir(scriptAbs)
	} else {
		if binCandidate == "" {
			return phpcubeResolvedPlan{}, fmt.Errorf("%w: configure an official PHPcube CLI binary (phpcube-cli) or tools/encrypt.php script path", ErrMissingPrerequisite)
		}
		binAbs, err := validateAllowlistedBinary(binCandidate, phpcubeAllowedBinaries)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return phpcubeResolvedPlan{}, fmt.Errorf("%w: PHPcube CLI binary does not exist on disk", ErrMissingPrerequisite)
			}
			return phpcubeResolvedPlan{}, err
		}
		plan.executable = binAbs
		toolDir = filepath.Dir(binAbs)
	}

	// Validate controlled key and extra allowlisted flags.
	extraFlags, keyFromFlags, err := parsePHPcubeExtraFlags(req.ExtraAllowlistedFlags)
	if err != nil {
		return phpcubeResolvedPlan{}, err
	}

	keySupplied := false
	if req.EncryptionKey != "" {
		if keyFromFlags != "" {
			return phpcubeResolvedPlan{}, fmt.Errorf("%w: duplicate encryption key specified in both EncryptionKey and ExtraAllowlistedFlags", ErrInvalidEncodeRequest)
		}
		if err := validateSafeSecretValue(req.EncryptionKey, "--key"); err != nil {
			return phpcubeResolvedPlan{}, err
		}
		extraFlags = append(extraFlags, "--key="+req.EncryptionKey)
		plan.secretValues = append(plan.secretValues, req.EncryptionKey)
		keySupplied = true
	} else if keyFromFlags != "" {
		plan.secretValues = append(plan.secretValues, keyFromFlags)
		keySupplied = true
	}
	plan.extraFlags = extraFlags

	// Enforce authorized PHPcube license.lic or explicit user-supplied key (fail closed).
	licenseRaw := req.LicenseFilePath
	if licenseRaw == "" {
		licenseRaw = a.LicenseFilePath
	}
	if licenseRaw != "" {
		if _, err := validateRegularFilePath(licenseRaw, "license.lic", ErrMissingLicense, ErrMissingLicense, true); err != nil {
			return phpcubeResolvedPlan{}, err
		}
	} else if !keySupplied {
		if !hasAuthorizedPHPcubeLicenseBeside(toolDir, plan.scriptMode) {
			return phpcubeResolvedPlan{}, fmt.Errorf("%w: PHPcube requires an authorized license.lic file (set LicenseFilePath or install license.lic beside the official PHPcube tool) or an explicitly user-supplied --key; WALLPHP never bypasses vendor licensing", ErrMissingLicense)
		}
	}

	return plan, nil
}

func validatePHPcubeScript(rawPath string) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", fmt.Errorf("%w: encrypt.php script path must not be empty", ErrMissingPrerequisite)
	}
	if hasUnsafeBinaryChars(trimmed) {
		return "", fmt.Errorf("%w: unsafe characters in PHPcube script path", ErrInvalidBinaryPath)
	}
	if hasTraversalSegment(trimmed) {
		return "", fmt.Errorf("%w: path traversal rejected in PHPcube script path", ErrInvalidBinaryPath)
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(trimmed, "\\", "/")))
	if base != "encrypt.php" {
		return "", fmt.Errorf("%w: PHPcube script %q is not allowlisted (expected encrypt.php)", ErrInvalidBinaryPath, base)
	}
	return validateRegularFilePath(trimmed, "encrypt.php", ErrMissingPrerequisite, ErrInvalidBinaryPath, true)
}

func validatePHPRuntime(rawPath string) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", fmt.Errorf("%w: PHP CLI runtime path (PHPRuntimePath) is required for tools/encrypt.php mode", ErrMissingPrerequisite)
	}
	if hasUnsafeBinaryChars(trimmed) {
		return "", fmt.Errorf("%w: unsafe characters in PHP runtime path", ErrInvalidBinaryPath)
	}
	if hasTraversalSegment(trimmed) {
		return "", fmt.Errorf("%w: path traversal rejected in PHP runtime path", ErrInvalidBinaryPath)
	}
	resolved, err := runtimephp.ValidateBinary(trimmed)
	if err != nil {
		if errors.Is(err, runtimephp.ErrDisallowedBinary) {
			return "", fmt.Errorf("%w: %v", ErrInvalidBinaryPath, err)
		}
		if _, statErr := os.Stat(trimmed); errors.Is(statErr, os.ErrNotExist) {
			return "", fmt.Errorf("%w: PHP runtime does not exist on disk: %v", ErrMissingPrerequisite, err)
		}
		return "", fmt.Errorf("%w: %v", ErrInvalidBinaryPath, err)
	}
	return resolved, nil
}

func hasAuthorizedPHPcubeLicenseBeside(toolDir string, scriptMode bool) bool {
	candidates := []string{filepath.Join(toolDir, "license.lic")}
	if scriptMode {
		parent := filepath.Dir(toolDir)
		if parent != "" && parent != toolDir {
			candidates = append(candidates, filepath.Join(parent, "license.lic"))
		}
	}
	for _, cand := range candidates {
		if _, err := validateRegularFilePath(cand, "license.lic", ErrMissingLicense, ErrMissingLicense, true); err == nil {
			return true
		}
	}
	return false
}

func parsePHPcubeExtraFlags(rawFlags []string) (flags []string, keyValue string, err error) {
	out := make([]string, 0, len(rawFlags))
	for i := 0; i < len(rawFlags); i++ {
		raw := rawFlags[i]
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil, "", fmt.Errorf("%w: empty flag in ExtraAllowlistedFlags", ErrUnsupportedFlag)
		}
		if strings.ContainsRune(raw, '\x00') || strings.ContainsAny(raw, "\r\n") {
			return nil, "", fmt.Errorf("%w: control characters in ExtraAllowlistedFlags", ErrUnsupportedFlag)
		}
		lower := strings.ToLower(trimmed)
		if lower == "--exclude" || strings.HasPrefix(lower, "--exclude=") {
			return nil, "", fmt.Errorf("%w: PHPcube has no --exclude flag; enforce exclusions via ProtectedRelPaths", ErrUnsupportedFlag)
		}
		if _, ok := phpcubeAllowedBoolFlags[lower]; ok {
			out = append(out, lower)
			continue
		}
		if strings.HasPrefix(lower, "--php-version=") {
			ver := strings.TrimSpace(trimmed[len("--php-version="):])
			minor := normalizeMinorPHP(ver)
			if _, ok := phpcubeAllowedPHPTargets[minor]; !ok {
				return nil, "", fmt.Errorf("%w: unsupported --php-version %q for PHPcube", ErrUnsupportedFlag, ver)
			}
			out = append(out, "--php-version="+minor)
			continue
		}
		if strings.HasPrefix(lower, "--key=") {
			if keyValue != "" {
				return nil, "", fmt.Errorf("%w: duplicate --key flag", ErrInvalidEncodeRequest)
			}
			val := trimmed[len("--key="):]
			if err := validateSafeSecretValue(val, "--key"); err != nil {
				return nil, "", err
			}
			keyValue = val
			out = append(out, "--key="+val)
			continue
		}
		if lower == "--key" {
			if keyValue != "" {
				return nil, "", fmt.Errorf("%w: duplicate --key flag", ErrInvalidEncodeRequest)
			}
			if i+1 >= len(rawFlags) {
				return nil, "", fmt.Errorf("%w: --key requires a non-empty value", ErrInvalidEncodeRequest)
			}
			i++
			val := rawFlags[i]
			if err := validateSafeSecretValue(val, "--key"); err != nil {
				return nil, "", err
			}
			keyValue = val
			out = append(out, "--key="+val)
			continue
		}
		return nil, "", fmt.Errorf("%w: flag %q is not allowlisted for PHPcube", ErrUnsupportedFlag, trimmed)
	}
	return out, keyValue, nil
}

func (p phpcubeResolvedPlan) buildScriptArgs() []string {
	args := make([]string, 0, 3+len(p.extraFlags))
	args = append(args, p.scriptPath, "--list="+p.listFilePath, "--in-place")
	args = append(args, p.extraFlags...)
	return args
}

func (p phpcubeResolvedPlan) buildCLIArgsForRelPath(relPath string) []string {
	targetFile := filepath.Join(p.outputAbs, filepath.FromSlash(relPath))
	args := make([]string, 0, 3+len(p.extraFlags))
	args = append(args, "encrypt", targetFile, "--in-place")
	args = append(args, p.extraFlags...)
	return args
}

// BuildArguments constructs the exact allowlisted PHPcube argument array without shell interpolation
// and returns a redacted display command summary (never containing --key or other secrets).
//
// In tools/encrypt.php mode it constructs:
//
//	php <encrypt.php> --list=<outputDir>/protected_files.txt --in-place [...allowlisted flags]
//
// In standalone phpcube-cli mode it constructs:
//
//	phpcube-cli encrypt <outputDir>/<firstProtectedRelPath> --in-place [...allowlisted flags]
func (a *PHPcubePreflightAdapter) BuildArguments(req EncodeRequest) (executable string, args []string, redactedCmd string, err error) {
	plan, err := a.resolveEncodePlan(req)
	if err != nil {
		return "", nil, "", err
	}
	if plan.scriptMode {
		args = plan.buildScriptArgs()
	} else {
		args = plan.buildCLIArgsForRelPath(plan.protectedPaths[0])
	}
	_, redactedCmd = FormatRedactedCommand(plan.executable, args, plan.secretValues...)
	return plan.executable, args, redactedCmd, nil
}

// Encode copies WorkspaceDir into isolated OutputDir (never mutating WorkspaceDir or SourceDir)
// and executes the official customer-licensed PHPcube CLI or tools/encrypt.php tool via CommandRunner.
func (a *PHPcubePreflightAdapter) Encode(ctx context.Context, req EncodeRequest) (EncodeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return EncodeResult{Engine: a.Name(), Status: StatusBlocked}, err
	}

	plan, err := a.resolveEncodePlan(req)
	if err != nil {
		return EncodeResult{Engine: a.Name(), Status: StatusBlocked}, err
	}

	// Verify every requested protected path exists as a regular non-symlink file inside WorkspaceDir
	// before copying into the isolated output directory.
	for _, relPath := range plan.protectedPaths {
		srcFile := filepath.Join(plan.workspaceAbs, filepath.FromSlash(relPath))
		info, statErr := os.Lstat(srcFile)
		if statErr != nil {
			return EncodeResult{Engine: a.Name(), Status: StatusBlocked}, fmt.Errorf("%w: protected file %q missing in workspace", ErrInvalidEncodeRequest, relPath)
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return EncodeResult{Engine: a.Name(), Status: StatusBlocked}, fmt.Errorf("%w: protected file %q must be a regular non-symlink file", ErrInvalidEncodeRequest, relPath)
		}
	}

	copyWarnings, err := copyWorkspaceIsolated(plan.workspaceAbs, plan.outputAbs, plan.excludeDirs)
	if err != nil {
		return EncodeResult{Engine: a.Name(), OutputDir: plan.outputAbs, Status: StatusBlocked}, err
	}

	// Confirm every protected file is present in the isolated output copy (not shadowed by ExcludeDirs).
	for _, relPath := range plan.protectedPaths {
		dstFile := filepath.Join(plan.outputAbs, filepath.FromSlash(relPath))
		info, statErr := os.Lstat(dstFile)
		if statErr != nil || !info.Mode().IsRegular() {
			return EncodeResult{Engine: a.Name(), OutputDir: plan.outputAbs, Status: StatusBlocked}, fmt.Errorf("%w: protected file %q was excluded or unavailable in isolated output copy", ErrInvalidEncodeRequest, relPath)
		}
	}

	warnings := append([]string(nil), copyWarnings...)
	if len(plan.excludeDirs) > 0 {
		warnings = append(warnings, "PHPcube has no native --exclude flag; exclusions were enforced via WALLPHP's isolated copy and explicit protected file list.")
	}

	runner := a.Runner
	if runner == nil {
		runner = SafeCommandRunner{}
	}

	if plan.scriptMode {
		return a.encodeViaScript(ctx, runner, plan, warnings)
	}
	return a.encodeViaCLI(ctx, runner, plan, warnings)
}

func (a *PHPcubePreflightAdapter) encodeViaScript(ctx context.Context, runner CommandRunner, plan phpcubeResolvedPlan, warnings []string) (EncodeResult, error) {
	listContent := strings.Join(plan.protectedPaths, "\n") + "\n"
	if err := os.WriteFile(plan.listFilePath, []byte(listContent), 0o600); err != nil {
		return EncodeResult{Engine: a.Name(), OutputDir: plan.outputAbs, Status: StatusBlocked}, fmt.Errorf("%w: write protected_files.txt: %v", ErrInvalidEncodeRequest, err)
	}
	defer func() {
		_ = os.Remove(plan.listFilePath)
	}()

	args := plan.buildScriptArgs()
	redactedArgs, redactedCmd := FormatRedactedCommand(plan.executable, args, plan.secretValues...)

	out, runErr := runner.Run(ctx, CommandRequest{
		Executable:     plan.executable,
		Args:           args,
		WorkingDir:     plan.outputAbs,
		Timeout:        plan.timeout,
		MaxOutputBytes: defaultMaxOutputBytes,
	})

	stdoutRedacted, stdoutTrunc := boundAndRedactStream(out.Stdout, out.StdoutTruncated, defaultMaxOutputBytes, plan.secretValues...)
	stderrRedacted, stderrTrunc := boundAndRedactStream(out.Stderr, out.StderrTruncated, defaultMaxOutputBytes, plan.secretValues...)
	if stdoutTrunc {
		warnings = append(warnings, "stdout exceeded 256 KiB cap and was truncated")
	}
	if stderrTrunc {
		warnings = append(warnings, "stderr exceeded 256 KiB cap and was truncated")
	}

	res := EncodeResult{
		Engine:         a.Name(),
		CommandSummary: redactedCmd,
		Args:           redactedArgs,
		ExitCode:       out.ExitCode,
		DurationMS:     out.DurationMS,
		StdoutRedacted: stdoutRedacted,
		StderrRedacted: stderrRedacted,
		OutputDir:      plan.outputAbs,
		Warnings:       warnings,
	}

	if runErr != nil {
		res.Status = StatusBlocked
		return res, runErr
	}
	if out.ExitCode != 0 {
		res.Status = StatusBlocked
		return res, fmt.Errorf("%w: phpcube encrypt.php exited with code %d", ErrVendorExecutionFailed, out.ExitCode)
	}

	res.ProtectedCount = len(plan.protectedPaths)
	res.Status = StatusVendorStated
	return res, nil
}

func (a *PHPcubePreflightAdapter) encodeViaCLI(ctx context.Context, runner CommandRunner, plan phpcubeResolvedPlan, warnings []string) (EncodeResult, error) {
	deadline := time.Now().Add(plan.timeout)

	var stdoutAccum bytes.Buffer
	var stderrAccum bytes.Buffer
	var stdoutTruncated, stderrTruncated bool
	var totalDurationMS int64
	var lastRedactedArgs []string
	var lastRedactedCmd string
	protectedCount := 0

	for idx, relPath := range plan.protectedPaths {
		if err := ctx.Err(); err != nil {
			stdoutRedacted, _ := boundAndRedactStream(stdoutAccum.Bytes(), stdoutTruncated, defaultMaxOutputBytes, plan.secretValues...)
			stderrRedacted, _ := boundAndRedactStream(stderrAccum.Bytes(), stderrTruncated, defaultMaxOutputBytes, plan.secretValues...)
			return EncodeResult{
				Engine:         a.Name(),
				CommandSummary: lastRedactedCmd,
				Args:           lastRedactedArgs,
				ExitCode:       -1,
				DurationMS:     totalDurationMS,
				StdoutRedacted: stdoutRedacted,
				StderrRedacted: stderrRedacted,
				OutputDir:      plan.outputAbs,
				ProtectedCount: protectedCount,
				Status:         StatusBlocked,
				Warnings:       warnings,
			}, err
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			stdoutRedacted, _ := boundAndRedactStream(stdoutAccum.Bytes(), stdoutTruncated, defaultMaxOutputBytes, plan.secretValues...)
			stderrRedacted, _ := boundAndRedactStream(stderrAccum.Bytes(), stderrTruncated, defaultMaxOutputBytes, plan.secretValues...)
			return EncodeResult{
				Engine:         a.Name(),
				CommandSummary: lastRedactedCmd,
				Args:           lastRedactedArgs,
				ExitCode:       -1,
				DurationMS:     totalDurationMS,
				StdoutRedacted: stdoutRedacted,
				StderrRedacted: stderrRedacted,
				OutputDir:      plan.outputAbs,
				ProtectedCount: protectedCount,
				Status:         StatusBlocked,
				Warnings:       warnings,
			}, fmt.Errorf("%w: %w", ErrExecutionTimeout, context.DeadlineExceeded)
		}

		args := plan.buildCLIArgsForRelPath(relPath)
		lastRedactedArgs, lastRedactedCmd = FormatRedactedCommand(plan.executable, args, plan.secretValues...)

		out, runErr := runner.Run(ctx, CommandRequest{
			Executable:     plan.executable,
			Args:           args,
			WorkingDir:     plan.outputAbs,
			Timeout:        remaining,
			MaxOutputBytes: defaultMaxOutputBytes,
		})
		totalDurationMS += out.DurationMS

		if out.StdoutTruncated {
			stdoutTruncated = true
		}
		if out.StderrTruncated {
			stderrTruncated = true
		}
		if appendBounded(&stdoutAccum, out.Stdout, defaultMaxOutputBytes) {
			stdoutTruncated = true
		}
		if appendBounded(&stderrAccum, out.Stderr, defaultMaxOutputBytes) {
			stderrTruncated = true
		}

		if runErr != nil || out.ExitCode != 0 {
			stdoutRedacted, sT := boundAndRedactStream(stdoutAccum.Bytes(), stdoutTruncated, defaultMaxOutputBytes, plan.secretValues...)
			stderrRedacted, eT := boundAndRedactStream(stderrAccum.Bytes(), stderrTruncated, defaultMaxOutputBytes, plan.secretValues...)
			if sT {
				warnings = append(warnings, "stdout exceeded 256 KiB cap and was truncated")
			}
			if eT {
				warnings = append(warnings, "stderr exceeded 256 KiB cap and was truncated")
			}
			summary := lastRedactedCmd
			if len(plan.protectedPaths) > 1 {
				summary = fmt.Sprintf("%s (file %d/%d)", lastRedactedCmd, idx+1, len(plan.protectedPaths))
			}
			res := EncodeResult{
				Engine:         a.Name(),
				CommandSummary: summary,
				Args:           lastRedactedArgs,
				ExitCode:       out.ExitCode,
				DurationMS:     totalDurationMS,
				StdoutRedacted: stdoutRedacted,
				StderrRedacted: stderrRedacted,
				OutputDir:      plan.outputAbs,
				ProtectedCount: protectedCount,
				Status:         StatusBlocked,
				Warnings:       warnings,
			}
			if runErr != nil {
				return res, runErr
			}
			return res, fmt.Errorf("%w: phpcube-cli exited with code %d on %s", ErrVendorExecutionFailed, out.ExitCode, relPath)
		}
		protectedCount++
	}

	stdoutRedacted, sT := boundAndRedactStream(stdoutAccum.Bytes(), stdoutTruncated, defaultMaxOutputBytes, plan.secretValues...)
	stderrRedacted, eT := boundAndRedactStream(stderrAccum.Bytes(), stderrTruncated, defaultMaxOutputBytes, plan.secretValues...)
	if sT {
		warnings = append(warnings, "stdout exceeded 256 KiB cap and was truncated")
	}
	if eT {
		warnings = append(warnings, "stderr exceeded 256 KiB cap and was truncated")
	}

	summary := lastRedactedCmd
	if len(plan.protectedPaths) > 1 {
		summary = fmt.Sprintf("%s (%d files encoded)", lastRedactedCmd, protectedCount)
	}
	return EncodeResult{
		Engine:         a.Name(),
		CommandSummary: summary,
		Args:           lastRedactedArgs,
		ExitCode:       0,
		DurationMS:     totalDurationMS,
		StdoutRedacted: stdoutRedacted,
		StderrRedacted: stderrRedacted,
		OutputDir:      plan.outputAbs,
		ProtectedCount: protectedCount,
		Status:         StatusVendorStated,
		Warnings:       warnings,
	}, nil
}

func appendBounded(dst *bytes.Buffer, chunk []byte, limit int) (truncated bool) {
	if len(chunk) == 0 {
		return false
	}
	remaining := limit - dst.Len()
	if remaining <= 0 {
		return true
	}
	if len(chunk) > remaining {
		_, _ = dst.Write(chunk[:remaining])
		return true
	}
	_, _ = dst.Write(chunk)
	return false
}
