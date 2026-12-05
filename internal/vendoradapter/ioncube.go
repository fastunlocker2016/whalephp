package vendoradapter

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

var ioncubeAllowedBinaries = map[string]struct{}{
	"ioncube_encoder":       {},
	"ioncube_encoder.exe":   {},
	"ioncube_encoder15":     {},
	"ioncube_encoder15.exe": {},
	"ioncube_encoder84":     {},
	"ioncube_encoder84.exe": {},
	"ioncube_encoder83":     {},
	"ioncube_encoder83.exe": {},
	"ioncube_encoder82":     {},
	"ioncube_encoder82.exe": {},
	"ioncube_encoder81":     {},
	"ioncube_encoder81.exe": {},
}

var ioncubeAllowedPHPTargets = map[string]struct{}{
	"8.1": {},
	"8.2": {},
	"8.3": {},
	"8.4": {},
	"8.5": {},
}

var ioncubeAllowedBoolFlags = map[string]struct{}{
	"--ignore-strict-warnings":         {},
	"--no-short-open-tags":             {},
	"--keep-file-info":                 {},
	"--without-runtime-loader-support": {},
	"--binary":                         {},
	"--ascii":                          {},
	"--optimize=max":                   {},
	"--optimize=more":                  {},
	"--optimize=none":                  {},
	"--obfuscate=functions":            {},
	"--obfuscate=classes":              {},
	"--obfuscate=locals":               {},
	"--obfuscate=all":                  {},
}

var ioncubeSecretValueFlags = map[string]struct{}{
	"--passphrase":      {},
	"--with-passphrase": {},
	"--dynamic-key":     {},
	"--external-key":    {},
}

// IonCubePreflightAdapter implements read-only Phase 1 detection/preflight and Phase 3
// isolated-workspace encoding orchestration for customer-licensed ionCube Encoder 15 installations.
type IonCubePreflightAdapter struct {
	BinaryPath string
	Probe      VersionProbe
	Runner     CommandRunner
}

// Compile-time assertion that IonCubePreflightAdapter implements EncoderAdapter.
var _ EncoderAdapter = (*IonCubePreflightAdapter)(nil)

// NewIonCubePreflightAdapter creates an ionCube Encoder 15 adapter with safe read-only probe and command runner defaults.
func NewIonCubePreflightAdapter(binaryPath string) *IonCubePreflightAdapter {
	return &IonCubePreflightAdapter{
		BinaryPath: binaryPath,
		Probe:      SafeExecProbe{},
		Runner:     SafeCommandRunner{},
	}
}

// NewIonCubeAdapter creates a Phase 3 ionCube Encoder 15 EncoderAdapter (backward-compatible alias for NewIonCubePreflightAdapter).
func NewIonCubeAdapter(binaryPath string) *IonCubePreflightAdapter {
	return NewIonCubePreflightAdapter(binaryPath)
}

// Name returns the canonical vendor adapter name.
func (a *IonCubePreflightAdapter) Name() string {
	return "ioncube"
}

// GetCapabilities returns honest Vendor-stated ionCube Encoder 15 capabilities without fabricating Verified status.
func (a *IonCubePreflightAdapter) GetCapabilities() Capabilities {
	return Capabilities{
		Vendor:              "ioncube",
		Product:             "ionCube Encoder 15",
		ReadOnlyPhase1:      true,
		SupportedPHPSyntax:  []string{"8.1", "8.2", "8.3", "8.4"},
		SupportedPHPRuntime: []string{"8.1", "8.2", "8.3", "8.4", "8.5"},
		SupportedPlatforms:  []string{"linux/x86_64 (glibc)", "linux/x86_64 (musl)", "linux/aarch64", "windows/x64 (VC17 TS/NTS)"},
		Claims: []CapabilityClaim{
			{
				Feature:     "Compiled Bytecode & PHP 8.4 Syntax / 8.5 Runtime",
				Description: "Encoder 15 documents PHP syntax encoding through PHP 8.4 and runtime Loader v15.5.1 (2026-09-18) compatibility across PHP 8.3–8.5 under stated loader rules.",
				Status:      StatusVendorStated,
				SourceURL:   "https://www.ioncube.com/php_encoder.php?page=features",
			},
			{
				Feature:     "Dynamic Keys & External Keys",
				Description: "Runtime-generated Dynamic Keys and externally supplied External Keys alongside tamper protection and file signatures.",
				Status:      StatusVendorStated,
				SourceURL:   "https://www.ioncube.com/php_encoder.php?page=features",
			},
			{
				Feature:     "Platform-Specific Loaders (v15.5.1)",
				Description: "Publishes production Loader v15.5.1 (2026-09-18) builds for Linux glibc, Linux musl, Linux ARM64, and Windows VC17 TS/NTS differentiated by PHP minor version.",
				Status:      StatusVendorStated,
				SourceURL:   "https://www.ioncube.com/loaders.php",
			},
		},
		HonestBoundaryNote: "All ionCube Encoder 15 capabilities remain Vendor-stated until WALLPHP runs reproducible exact-environment tests on Ubuntu and Windows independently with a customer-licensed encoder and loader. WALLPHP never emulates, patches, or bypasses ionCube.",
	}
}

// DetectInstallation performs strictly read-only inspection of the configured allowlisted ionCube binary.
func (a *IonCubePreflightAdapter) DetectInstallation(ctx context.Context) (InstallationInfo, error) {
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
			"No licensed ionCube Encoder CLI binary path configured; Phase 1 adapter operates in read-only preflight mode only.",
		}
		return info, nil
	}

	validPath, err := validateAllowlistedBinary(a.BinaryPath, ioncubeAllowedBinaries)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			info.BinaryPath = a.BinaryPath
			info.Status = StatusBlocked
			info.Notes = []string{"Configured ionCube Encoder binary path does not exist on disk."}
			return info, nil
		}
		return info, err
	}

	probe := a.Probe
	if probe == nil {
		probe = SafeExecProbe{}
	}
	versionOut, err := probe.ProbeVersion(ctx, validPath, []string{"-V"})
	if err != nil {
		info.BinaryPath = validPath
		info.Status = StatusBlocked
		info.Notes = []string{"Configured ionCube Encoder binary failed read-only -V version probe."}
		return info, err
	}

	info.Installed = true
	info.BinaryPath = validPath
	info.DetectedVersion = versionOut
	info.Status = StatusVendorStated
	info.LicenseStatus = "customer_managed_unverified"
	info.Notes = []string{
		"Official binary detected via read-only version probe; encoding requires isolated --into output directory and customer-managed ionCube license.",
	}
	return info, nil
}

// Preflight runs strictly read-only compatibility checks for target without mutating files or invoking encoding.
func (a *IonCubePreflightAdapter) Preflight(ctx context.Context, target TargetEnvironment) (PreflightReport, error) {
	inst, err := a.DetectInstallation(ctx)
	if err != nil && errors.Is(err, ErrInvalidBinaryPath) {
		return PreflightReport{}, err
	}

	report := PreflightReport{
		Vendor:       a.Name(),
		ReadOnly:     true,
		Installation: inst,
		Target:       target,
		Checks:       make([]PreflightCheck, 0, 6),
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
		msg := "Licensed ionCube Encoder CLI binary is not installed or configured."
		report.Checks = append(report.Checks, PreflightCheck{Name: "binary_installation", Status: status, Message: msg})
		report.Blockers = append(report.Blockers, msg)
	} else {
		report.Checks = append(report.Checks, PreflightCheck{
			Name:    "binary_installation",
			Status:  StatusVendorStated,
			Message: fmt.Sprintf("Detected ionCube Encoder CLI (%s) in read-only mode.", inst.DetectedVersion),
		})
	}

	// 2. Target platform & ABI axes (Linux glibc/musl/ARM64 vs Windows VC17 TS/NTS).
	osLower := strings.ToLower(strings.TrimSpace(target.OS))
	archLower := strings.ToLower(strings.TrimSpace(target.Arch))
	switch {
	case osLower == "" || archLower == "":
		hasUnknown = true
		msg := "Target OS or architecture not specified; cannot match ionCube Loader v15.5.1 build."
		report.Checks = append(report.Checks, PreflightCheck{Name: "platform_abi", Status: StatusUnknown, Message: msg})
		report.Warnings = append(report.Warnings, msg)
	case osLower == "linux" && (archLower == "x86_64" || archLower == "amd64" || archLower == "aarch64" || archLower == "arm64"):
		if strings.TrimSpace(target.Libc) == "" {
			hasUnknown = true
			msg := "Linux libc (glibc vs musl) is unspecified; Alpine/musl requires separate ionCube Loader evidence."
			report.Checks = append(report.Checks, PreflightCheck{Name: "platform_abi", Status: StatusUnknown, Message: msg})
			report.Warnings = append(report.Warnings, msg)
		} else {
			report.Checks = append(report.Checks, PreflightCheck{
				Name:    "platform_abi",
				Status:  StatusVendorStated,
				Message: fmt.Sprintf("Linux %s (%s) matches vendor-stated ionCube Loader v15.5.1 category; exact runtime verification still required.", archLower, target.Libc),
			})
		}
	case osLower == "windows" && (archLower == "x86_64" || archLower == "amd64" || archLower == "x64"):
		if strings.TrimSpace(target.Compiler) == "" || strings.TrimSpace(target.ThreadSafety) == "" {
			hasUnknown = true
			msg := "Windows Visual C++ toolset (VC17/MSVC) and NTS/ZTS thread-safety axes are required to select a matching ionCube Loader DLL."
			report.Checks = append(report.Checks, PreflightCheck{Name: "platform_abi", Status: StatusUnknown, Message: msg})
			report.Warnings = append(report.Warnings, msg)
		} else {
			report.Checks = append(report.Checks, PreflightCheck{
				Name:    "platform_abi",
				Status:  StatusVendorStated,
				Message: fmt.Sprintf("Windows x64 (%s / %s) matches vendor-stated ionCube Loader v15.5.1 axis; independent Windows verification still required.", target.Compiler, target.ThreadSafety),
			})
		}
	default:
		hasUnsupported = true
		msg := fmt.Sprintf("Target %s/%s is outside WALLPHP's planned ionCube matrix.", target.OS, target.Arch)
		report.Checks = append(report.Checks, PreflightCheck{Name: "platform_abi", Status: StatusUnsupported, Message: msg})
		report.Blockers = append(report.Blockers, msg)
	}

	// 3. Target PHP version check (vendor-stated Encoder 15: PHP 8.4 syntax / PHP 8.5 runtime under Loader v15.5.1 rules).
	minor := normalizeMinorPHP(target.PHPVersion)
	switch minor {
	case "":
		hasUnknown = true
		msg := "Target PHP minor version not specified."
		report.Checks = append(report.Checks, PreflightCheck{Name: "php_version", Status: StatusUnknown, Message: msg})
		report.Warnings = append(report.Warnings, msg)
	case "8.1", "8.2", "8.3", "8.4":
		report.Checks = append(report.Checks, PreflightCheck{
			Name:    "php_version",
			Status:  StatusVendorStated,
			Message: fmt.Sprintf("PHP %s matches vendor-stated ionCube Encoder 15 syntax and Loader v15.5.1 runtime scope.", minor),
		})
	case "8.5":
		report.Checks = append(report.Checks, PreflightCheck{
			Name:    "php_version",
			Status:  StatusVendorStated,
			Message: "PHP 8.5 runtime compatibility is vendor-stated under ionCube Encoder 15 / Loader v15.5.1 rules for PHP <= 8.4 encoded syntax.",
		})
		report.Warnings = append(report.Warnings, "PHP 8.5-only syntax features are not covered by PHP 8.4 encoder syntax; verify target syntax level.")
	default:
		hasUnsupported = true
		msg := fmt.Sprintf("PHP %s is outside WALLPHP's tracked ionCube Encoder 15 range (8.1–8.5).", minor)
		report.Checks = append(report.Checks, PreflightCheck{Name: "php_version", Status: StatusUnsupported, Message: msg})
		report.Blockers = append(report.Blockers, msg)
	}

	// 4. Shared hosting & loader installation gate.
	if target.SharedHosting && !target.CanInstallLoader {
		hasBlocked = true
		msg := "Shared hosting target prohibits installing ionCube Loader if absent on host."
		report.Checks = append(report.Checks, PreflightCheck{Name: "hosting_loader_permission", Status: StatusBlocked, Message: msg})
		report.Blockers = append(report.Blockers, msg)
	}

	// 5. Debug PHP build warning.
	if target.DebugBuild {
		hasBlocked = true
		msg := "PHP debug builds are ABI-incompatible with standard release ionCube Loaders."
		report.Checks = append(report.Checks, PreflightCheck{Name: "debug_abi", Status: StatusBlocked, Message: msg})
		report.Blockers = append(report.Blockers, msg)
	}

	// 6. Web/FPM SAPI independence note.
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

type ioncubeResolvedPlan struct {
	executable     string
	args           []string
	redactedArgs   []string
	redactedCmd    string
	workspaceAbs   string
	outputAbs      string
	phpMinor       string
	protectedCount int
	secretValues   []string
	timeout        time.Duration
}

func (a *IonCubePreflightAdapter) resolveEncodePlan(req EncodeRequest) (ioncubeResolvedPlan, error) {
	binCandidate := strings.TrimSpace(req.EncoderBinaryPath)
	if binCandidate == "" {
		binCandidate = strings.TrimSpace(a.BinaryPath)
	}
	if binCandidate == "" {
		return ioncubeResolvedPlan{}, fmt.Errorf("%w: configure an official ionCube Encoder 15 CLI binary path", ErrMissingPrerequisite)
	}
	binAbs, err := validateAllowlistedBinary(binCandidate, ioncubeAllowedBinaries)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ioncubeResolvedPlan{}, fmt.Errorf("%w: ionCube Encoder CLI binary does not exist on disk", ErrMissingPrerequisite)
		}
		return ioncubeResolvedPlan{}, err
	}

	workspaceAbs, err := validateDirPath(req.WorkspaceDir, "workspace_dir", true)
	if err != nil {
		return ioncubeResolvedPlan{}, err
	}
	outputAbs, err := validateDirPath(req.OutputDir, "output_dir", false)
	if err != nil {
		return ioncubeResolvedPlan{}, err
	}

	var sourceAbs string
	if strings.TrimSpace(req.SourceDir) != "" {
		sourceAbs, err = validateDirPath(req.SourceDir, "source_dir", true)
		if err != nil {
			return ioncubeResolvedPlan{}, err
		}
	}
	// NEVER allow --allow-encoding-into-source: fail closed if OutputDir overlaps WorkspaceDir or SourceDir.
	if err := ensureIsolatedOutputDir(outputAbs, workspaceAbs, sourceAbs); err != nil {
		return ioncubeResolvedPlan{}, err
	}

	phpMinor := normalizeMinorPHP(req.PHPTarget)
	if phpMinor != "" {
		if _, ok := ioncubeAllowedPHPTargets[phpMinor]; !ok {
			return ioncubeResolvedPlan{}, fmt.Errorf("%w: ionCube Encoder 15 tracked PHP targets are 8.1–8.5, got %q", ErrInvalidEncodeRequest, req.PHPTarget)
		}
	}

	protectedRelPaths, err := validateProtectedRelPaths(req.ProtectedRelPaths)
	if err != nil {
		return ioncubeResolvedPlan{}, err
	}

	args := make([]string, 0, 16)
	args = append(args, "--into", outputAbs, "--create-target")

	// --skip <dir> for excluded directories (vendor/, .git/, node_modules/, storage/, etc.).
	seenSkip := make(map[string]struct{}, len(req.ExcludeDirs))
	for _, rawDir := range req.ExcludeDirs {
		dirTok, err := validatePatternToken(rawDir, "exclude_dirs")
		if err != nil {
			return ioncubeResolvedPlan{}, err
		}
		if _, dup := seenSkip[dirTok]; dup {
			continue
		}
		seenSkip[dirTok] = struct{}{}
		args = append(args, "--skip", dirTok)
	}

	// --ignore <pattern> for excluded file patterns.
	seenIgnore := make(map[string]struct{}, len(req.IgnorePatterns))
	for _, rawPat := range req.IgnorePatterns {
		patTok, err := validatePatternToken(rawPat, "ignore_patterns")
		if err != nil {
			return ioncubeResolvedPlan{}, err
		}
		if _, dup := seenIgnore[patTok]; dup {
			continue
		}
		seenIgnore[patTok] = struct{}{}
		args = append(args, "--ignore", patTok)
	}

	// --encode <pattern> for explicit target file patterns and validated protected relative paths.
	seenEncode := make(map[string]struct{}, len(req.EncodePatterns)+len(protectedRelPaths))
	encodeTargets := 0
	for _, rawPat := range req.EncodePatterns {
		patTok, err := validatePatternToken(rawPat, "encode_patterns")
		if err != nil {
			return ioncubeResolvedPlan{}, err
		}
		if _, dup := seenEncode[patTok]; dup {
			continue
		}
		seenEncode[patTok] = struct{}{}
		args = append(args, "--encode", patTok)
		encodeTargets++
	}
	for _, relPath := range protectedRelPaths {
		if _, dup := seenEncode[relPath]; dup {
			continue
		}
		seenEncode[relPath] = struct{}{}
		args = append(args, "--encode", relPath)
		encodeTargets++
	}

	// --with-license <licensePath> when optional customer license file is configured (reject empty/whitespace path!).
	hasLicenseFlag := false
	if req.LicenseFilePath != "" {
		licAbs, err := validateRegularFilePath(req.LicenseFilePath, "license_file_path", ErrMissingLicense, ErrMissingLicense, true)
		if err != nil {
			return ioncubeResolvedPlan{}, err
		}
		args = append(args, "--with-license", licAbs)
		hasLicenseFlag = true
	}

	hasIgnoreStrict := false
	if req.IgnoreStrictWarnings {
		args = append(args, "--ignore-strict-warnings")
		hasIgnoreStrict = true
	}

	extraArgs, extraSecrets, err := parseIonCubeExtraFlags(req.ExtraAllowlistedFlags, hasLicenseFlag, hasIgnoreStrict)
	if err != nil {
		return ioncubeResolvedPlan{}, err
	}
	args = append(args, extraArgs...)

	// Final positional argument: explicit source workspace directory.
	args = append(args, workspaceAbs)

	redactedArgs, redactedCmd := FormatRedactedCommand(binAbs, args, extraSecrets...)

	protectedCount := len(protectedRelPaths)
	if protectedCount == 0 {
		protectedCount = encodeTargets
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = defaultEncodeTimeout
	}

	return ioncubeResolvedPlan{
		executable:     binAbs,
		args:           args,
		redactedArgs:   redactedArgs,
		redactedCmd:    redactedCmd,
		workspaceAbs:   workspaceAbs,
		outputAbs:      outputAbs,
		phpMinor:       phpMinor,
		protectedCount: protectedCount,
		secretValues:   extraSecrets,
		timeout:        timeout,
	}, nil
}

func parseIonCubeExtraFlags(rawFlags []string, hasLicenseAlready, hasIgnoreStrictAlready bool) (args []string, secrets []string, err error) {
	out := make([]string, 0, len(rawFlags))
	seenLicense := hasLicenseAlready
	seenIgnoreStrict := hasIgnoreStrictAlready

	for i := 0; i < len(rawFlags); i++ {
		raw := rawFlags[i]
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil, nil, fmt.Errorf("%w: empty flag in ExtraAllowlistedFlags", ErrUnsupportedFlag)
		}
		if strings.ContainsRune(raw, '\x00') || strings.ContainsAny(raw, "\r\n") {
			return nil, nil, fmt.Errorf("%w: control characters in ExtraAllowlistedFlags", ErrUnsupportedFlag)
		}
		lower := strings.ToLower(trimmed)

		// Explicitly forbid encoding into source directory.
		if lower == "--allow-encoding-into-source" || strings.HasPrefix(lower, "--allow-encoding-into-source=") {
			return nil, nil, fmt.Errorf("%w: --allow-encoding-into-source is strictly forbidden by WALLPHP isolation policy", ErrUnsupportedFlag)
		}

		// Handle --with-license / --with-license=<path> strictly, rejecting empty paths.
		if lower == "--with-license" {
			if seenLicense {
				return nil, nil, fmt.Errorf("%w: duplicate --with-license flag", ErrInvalidEncodeRequest)
			}
			if i+1 >= len(rawFlags) {
				return nil, nil, fmt.Errorf("%w: --with-license requires a non-empty license file path", ErrMissingLicense)
			}
			i++
			licAbs, licErr := validateRegularFilePath(rawFlags[i], "license_file_path", ErrMissingLicense, ErrMissingLicense, true)
			if licErr != nil {
				return nil, nil, licErr
			}
			out = append(out, "--with-license", licAbs)
			seenLicense = true
			continue
		}
		if strings.HasPrefix(lower, "--with-license=") {
			if seenLicense {
				return nil, nil, fmt.Errorf("%w: duplicate --with-license flag", ErrInvalidEncodeRequest)
			}
			rawPath := trimmed[len("--with-license="):]
			licAbs, licErr := validateRegularFilePath(rawPath, "license_file_path", ErrMissingLicense, ErrMissingLicense, true)
			if licErr != nil {
				return nil, nil, licErr
			}
			out = append(out, "--with-license", licAbs)
			seenLicense = true
			continue
		}

		// Allowlisted boolean flags.
		if _, ok := ioncubeAllowedBoolFlags[lower]; ok {
			if lower == "--ignore-strict-warnings" {
				if seenIgnoreStrict {
					continue
				}
				seenIgnoreStrict = true
			}
			out = append(out, lower)
			continue
		}

		// Allowlisted secret-carrying flags (e.g. --passphrase, --dynamic-key, --external-key).
		if _, isSecretFlag := ioncubeSecretValueFlags[lower]; isSecretFlag {
			if i+1 >= len(rawFlags) {
				return nil, nil, fmt.Errorf("%w: %s requires a non-empty value", ErrInvalidEncodeRequest, lower)
			}
			i++
			val := rawFlags[i]
			if err := validateSafeSecretValue(val, lower); err != nil {
				return nil, nil, err
			}
			out = append(out, lower, val)
			secrets = append(secrets, val)
			continue
		}
		if eqIdx := strings.IndexByte(lower, '='); eqIdx > 0 {
			flagName := lower[:eqIdx]
			if _, isSecretFlag := ioncubeSecretValueFlags[flagName]; isSecretFlag {
				val := trimmed[eqIdx+1:]
				if err := validateSafeSecretValue(val, flagName); err != nil {
					return nil, nil, err
				}
				out = append(out, flagName+"="+val)
				secrets = append(secrets, val)
				continue
			}
		}

		return nil, nil, fmt.Errorf("%w: flag %q is not allowlisted for ionCube Encoder 15", ErrUnsupportedFlag, trimmed)
	}

	return out, secrets, nil
}

// BuildArguments constructs the exact allowlisted ionCube Encoder 15 argument array without shell interpolation:
//
//	ioncube_encoder --into <outputDir> --create-target [--skip <dir>...] [--ignore <pattern>...]
//	                [--encode <pattern>...] [--with-license <licensePath>] [--ignore-strict-warnings]
//	                [...allowlisted flags] <workspaceDir>
//
// It strictly forbids --allow-encoding-into-source and rejects any OutputDir overlapping WorkspaceDir or SourceDir.
func (a *IonCubePreflightAdapter) BuildArguments(req EncodeRequest) (executable string, args []string, redactedCmd string, err error) {
	plan, err := a.resolveEncodePlan(req)
	if err != nil {
		return "", nil, "", err
	}
	return plan.executable, plan.args, plan.redactedCmd, nil
}

// Encode invokes the official customer-licensed ionCube Encoder 15 CLI via CommandRunner using
// explicit argument arrays, isolated output directory, clean environment, bounded redacted logs, and timeout.
func (a *IonCubePreflightAdapter) Encode(ctx context.Context, req EncodeRequest) (EncodeResult, error) {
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

	runner := a.Runner
	if runner == nil {
		runner = SafeCommandRunner{}
	}

	out, runErr := runner.Run(ctx, CommandRequest{
		Executable:     plan.executable,
		Args:           plan.args,
		WorkingDir:     plan.workspaceAbs,
		Timeout:        plan.timeout,
		MaxOutputBytes: defaultMaxOutputBytes,
	})

	var warnings []string
	if plan.phpMinor == "8.5" {
		warnings = append(warnings, "PHP 8.5 runtime compatibility relies on ionCube Loader v15.5.1+ rules for PHP <= 8.4 encoded syntax; verify target syntax level.")
	}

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
		CommandSummary: plan.redactedCmd,
		Args:           plan.redactedArgs,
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
		return res, fmt.Errorf("%w: ioncube encoder exited with code %d", ErrVendorExecutionFailed, out.ExitCode)
	}

	res.ProtectedCount = plan.protectedCount
	res.Status = StatusVendorStated
	return res, nil
}
