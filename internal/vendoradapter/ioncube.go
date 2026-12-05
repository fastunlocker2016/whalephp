package vendoradapter

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

var ioncubeAllowedBinaries = map[string]struct{}{
	"ioncube_encoder":     {},
	"ioncube_encoder.exe": {},
	"ioncube_encoder15":   {},
	"ioncube_encoder84":   {},
	"ioncube_encoder83":   {},
	"ioncube_encoder82":   {},
	"ioncube_encoder81":   {},
}

// IonCubePreflightAdapter implements strictly read-only Phase 1 detection and preflight
// checks for customer-licensed ionCube Encoder 15 installations.
type IonCubePreflightAdapter struct {
	BinaryPath string
	Probe      VersionProbe
}

// NewIonCubePreflightAdapter creates a read-only ionCube Encoder 15 preflight adapter.
func NewIonCubePreflightAdapter(binaryPath string) *IonCubePreflightAdapter {
	return &IonCubePreflightAdapter{
		BinaryPath: binaryPath,
		Probe:      SafeExecProbe{},
	}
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
		SupportedPlatforms:  []string{"linux/x86_64 (glibc)", "linux/x86_64 (musl)", "linux/aarch64", "windows/x64 (MSVC)"},
		Claims: []CapabilityClaim{
			{
				Feature:     "Compiled Bytecode & PHP 8.4 Syntax / 8.5 Runtime",
				Description: "Encoder 15 documents PHP syntax encoding through PHP 8.4 and runtime Loader compatibility through PHP 8.5 under stated loader rules.",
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
				Feature:     "Platform-Specific Loaders",
				Description: "Publishes separate loaders for Linux glibc, Linux musl, ARM variants, and Windows builds differentiated by Visual C++ toolset and NTS/ZTS.",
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
		"Official binary detected via read-only version probe; encoding and license validation remain disabled in Phase 1.",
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

	// 2. Target platform & ABI axes (Linux glibc/musl vs Windows MSVC + NTS/ZTS).
	osLower := strings.ToLower(strings.TrimSpace(target.OS))
	archLower := strings.ToLower(strings.TrimSpace(target.Arch))
	switch {
	case osLower == "" || archLower == "":
		hasUnknown = true
		msg := "Target OS or architecture not specified; cannot match ionCube Loader build."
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
				Message: fmt.Sprintf("Linux %s (%s) matches vendor-stated ionCube Loader category; exact runtime verification still required.", archLower, target.Libc),
			})
		}
	case osLower == "windows" && (archLower == "x86_64" || archLower == "amd64" || archLower == "x64"):
		if strings.TrimSpace(target.Compiler) == "" || strings.TrimSpace(target.ThreadSafety) == "" {
			hasUnknown = true
			msg := "Windows Visual C++ toolset (MSVC) and NTS/ZTS thread-safety axes are required to select a matching ionCube Loader DLL."
			report.Checks = append(report.Checks, PreflightCheck{Name: "platform_abi", Status: StatusUnknown, Message: msg})
			report.Warnings = append(report.Warnings, msg)
		} else {
			report.Checks = append(report.Checks, PreflightCheck{
				Name:    "platform_abi",
				Status:  StatusVendorStated,
				Message: fmt.Sprintf("Windows x64 (%s / %s) matches vendor-stated ionCube Loader axis; independent Windows verification still required.", target.Compiler, target.ThreadSafety),
			})
		}
	default:
		hasUnsupported = true
		msg := fmt.Sprintf("Target %s/%s is outside WALLPHP's planned ionCube matrix.", target.OS, target.Arch)
		report.Checks = append(report.Checks, PreflightCheck{Name: "platform_abi", Status: StatusUnsupported, Message: msg})
		report.Blockers = append(report.Blockers, msg)
	}

	// 3. Target PHP version check (vendor-stated Encoder 15: PHP 8.4 syntax / PHP 8.5 runtime under stated loader rules).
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
			Message: fmt.Sprintf("PHP %s matches vendor-stated ionCube Encoder 15 syntax and runtime scope.", minor),
		})
	case "8.5":
		report.Checks = append(report.Checks, PreflightCheck{
			Name:    "php_version",
			Status:  StatusVendorStated,
			Message: "PHP 8.5 runtime compatibility is vendor-stated under ionCube Encoder 15 loader rules for PHP <= 8.4 encoded syntax.",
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

	// Never fabricate StatusVerified in Phase 1 read-only preflight!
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
