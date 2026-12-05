package vendoradapter

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

var phpcubeAllowedBinaries = map[string]struct{}{
	"phpcube":     {},
	"phpcube-cli": {},
	"phpcube.exe": {},
}

// PHPcubePreflightAdapter implements strictly read-only Phase 1 detection and preflight
// checks for customer-licensed PHPcube V2 installations.
type PHPcubePreflightAdapter struct {
	BinaryPath string
	Probe      VersionProbe
}

// NewPHPcubePreflightAdapter creates a read-only PHPcube V2 preflight adapter.
func NewPHPcubePreflightAdapter(binaryPath string) *PHPcubePreflightAdapter {
	return &PHPcubePreflightAdapter{
		BinaryPath: binaryPath,
		Probe:      SafeExecProbe{},
	}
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
				Description: "Binary format PHPCUBE\\x02 combining AES-256 encryption, HMAC-SHA256 integrity verification, and Ed25519 signatures.",
				Status:      StatusVendorStated,
				SourceURL:   "https://phpcube.dev/security",
			},
			{
				Feature:     "Native Zend Loader (phpcube.so)",
				Description: "Native C Zend extension executing decrypted Zend opcodes in RAM for Linux x86_64 PHP 8.3, 8.4, and 8.5 with anti-debug and explicit_bzero hardening.",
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
		"Official binary detected via read-only version probe; encoding and license verification remain disabled in Phase 1.",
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
