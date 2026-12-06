package codegen

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
	"github.com/fastunlocker2016/whalephp/internal/clock"
)

// TargetLanguage enumerates the four proprietary Code Studio target languages (ADR-0004).
type TargetLanguage string

const (
	LangLaravel TargetLanguage = "laravel"
	LangPHP     TargetLanguage = "php"
	LangGo      TargetLanguage = "go"
	LangRust    TargetLanguage = "rust"
)

var (
	reGoModulePath = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]{1,119}$`)
	reAllowedGo    = regexp.MustCompile(`(?i)^go(\.exe)?$`)
	reAllowedCargo = regexp.MustCompile(`(?i)^cargo(\.exe)?$`)
)

// IsValidTargetLanguage reports whether lang is one of the 4 supported Code Studio languages.
func IsValidTargetLanguage(lang TargetLanguage) bool {
	switch lang {
	case LangLaravel, LangPHP, LangGo, LangRust:
		return true
	default:
		return false
	}
}

// MultiLangSpec configures dry-run planning and generation for Laravel 13, Pure Modern PHP, Go, or Rust.
type MultiLangSpec struct {
	Language            TargetLanguage `json:"language"`
	ProjectName         string         `json:"project_name"`
	VendorName          string         `json:"vendor_name"`
	PackageSlug         string         `json:"package_slug"`
	ModulePath          string         `json:"module_path"`
	DomainEntity        string         `json:"domain_entity"`
	LayerProfile        LayerProfile   `json:"layer_profile"`
	OutputDir           string         `json:"output_dir"`
	IncludeDocker       bool           `json:"include_docker"`
	IncludeCI           bool           `json:"include_ci"`
	IncludeAIDirectives bool           `json:"include_ai_directives"`
	RunNativeGates      bool           `json:"run_native_gates"`
	AutoProtectBytecode bool           `json:"auto_protect_bytecode"`
	PHPBinary           string         `json:"php_binary,omitempty"`
	GoBinary            string         `json:"go_binary,omitempty"`
	CargoBinary         string         `json:"cargo_binary,omitempty"`
}

// DefaultMultiLangSpec returns a clean, air-gap-safe default specification for any supported language.
func DefaultMultiLangSpec(lang TargetLanguage, outputDir string) MultiLangSpec {
	if !IsValidTargetLanguage(lang) {
		lang = LangPHP
	}
	spec := MultiLangSpec{
		Language:            lang,
		ProjectName:         "WALLPHP Commerce Vault",
		VendorName:          "wallphp",
		PackageSlug:         "commerce-vault",
		ModulePath:          "github.com/wallphp/commerce-vault",
		DomainEntity:        "LicenseOrder",
		LayerProfile:        LayerProfileStandard,
		OutputDir:           outputDir,
		IncludeDocker:       true,
		IncludeCI:           true,
		IncludeAIDirectives: true,
		RunNativeGates:      true,
		AutoProtectBytecode: lang == LangPHP || lang == LangLaravel,
	}
	if lang == LangLaravel {
		spec.LayerProfile = LayerProfileEnterprise
	}
	return spec
}

// Normalize fills safe defaults without relaxing validation.
func (s MultiLangSpec) Normalize() MultiLangSpec {
	out := s
	out.Language = TargetLanguage(strings.ToLower(strings.TrimSpace(string(out.Language))))
	if out.Language == "" {
		out.Language = LangPHP
	}
	out.ProjectName = strings.TrimSpace(out.ProjectName)
	if out.ProjectName == "" {
		out.ProjectName = "WALLPHP Service"
	}
	out.VendorName = strings.ToLower(strings.TrimSpace(out.VendorName))
	if out.VendorName == "" {
		out.VendorName = "wallphp"
	}
	out.PackageSlug = strings.ToLower(strings.TrimSpace(out.PackageSlug))
	if out.PackageSlug == "" {
		out.PackageSlug = slugifyName(out.ProjectName)
	}
	out.ModulePath = strings.TrimSpace(out.ModulePath)
	if out.ModulePath == "" {
		out.ModulePath = fmt.Sprintf("github.com/%s/%s", out.VendorName, out.PackageSlug)
	}
	out.DomainEntity = strings.TrimSpace(out.DomainEntity)
	if out.DomainEntity == "" {
		out.DomainEntity = "LicenseOrder"
	}
	if out.LayerProfile == "" {
		out.LayerProfile = LayerProfileStandard
	}
	out.OutputDir = strings.TrimSpace(out.OutputDir)
	out.PHPBinary = strings.TrimSpace(out.PHPBinary)
	out.GoBinary = strings.TrimSpace(out.GoBinary)
	out.CargoBinary = strings.TrimSpace(out.CargoBinary)
	return out
}

// Validate enforces strict anti-injection and anti-traversal validation across all 4 languages.
func (s MultiLangSpec) Validate() error {
	n := s.Normalize()
	if !IsValidTargetLanguage(n.Language) {
		return fmt.Errorf("%w: unsupported target language %q (supported: laravel, php, go, rust)", ErrInvalidSpec, n.Language)
	}
	if strings.ContainsRune(n.ProjectName, '\x00') || len(n.ProjectName) > 80 || strings.ContainsAny(n.ProjectName, "\r\n`$\"\\") {
		return fmt.Errorf("%w: project_name must be 1..80 safe printable characters", ErrInvalidSpec)
	}
	if !rePackageSegment.MatchString(n.VendorName) {
		return fmt.Errorf("%w: vendor_name %q must be a lowercase alphanumeric slug", ErrInvalidSpec, n.VendorName)
	}
	if !rePackageSegment.MatchString(n.PackageSlug) {
		return fmt.Errorf("%w: package_slug %q must be a lowercase alphanumeric slug", ErrInvalidSpec, n.PackageSlug)
	}
	if !reEntityName.MatchString(n.DomainEntity) || isReservedPHPClassName(n.DomainEntity) {
		return fmt.Errorf("%w: domain_entity %q must be a non-reserved PascalCase identifier", ErrInvalidSpec, n.DomainEntity)
	}
	if !IsValidLayerProfile(n.LayerProfile) {
		return fmt.Errorf("%w: unsupported layer_profile %q", ErrInvalidSpec, n.LayerProfile)
	}
	if n.Language == LangGo {
		if !reGoModulePath.MatchString(n.ModulePath) || strings.Contains(n.ModulePath, "..") {
			return fmt.Errorf("%w: invalid Go module_path %q", ErrInvalidSpec, n.ModulePath)
		}
	}
	if n.OutputDir != "" {
		if err := validateSafePathInput(n.OutputDir); err != nil {
			return fmt.Errorf("%w: output_dir: %v", ErrInvalidSpec, err)
		}
	}
	return nil
}

// MultiLangPlan captures a strictly read-only dry-run plan for any of the 4 languages.
type MultiLangPlan struct {
	PlannedAt                time.Time      `json:"planned_at"`
	Spec                     MultiLangSpec  `json:"spec"`
	Language                 TargetLanguage `json:"language"`
	RuntimeTarget            string         `json:"runtime_target"`
	ToolchainName            string         `json:"toolchain_name"`
	ToolchainReady           bool           `json:"toolchain_ready"`
	ToolchainVersion         string         `json:"toolchain_version"`
	SupportsNativeBytecode   bool           `json:"supports_native_bytecode"`
	PlannedFiles             []PlannedFile  `json:"planned_files"`
	ProtectedTargetCount     int            `json:"protected_target_count"`
	ReadableTargetCount      int            `json:"readable_target_count"`
	QualityLabel             QualityLabel   `json:"quality_label"`
	Warnings                 []string       `json:"warnings"`
	HonestQualityNotice      string         `json:"honest_quality_notice"`
	HonestProtectionBoundary string         `json:"honest_protection_boundary"`
}

// NativeGateCheck captures one executed language-native compiler, linter, test, or security check.
type NativeGateCheck struct {
	Name       string `json:"name"`
	Command    string `json:"command"`
	Passed     bool   `json:"passed"`
	Skipped    bool   `json:"skipped"`
	DurationMs int64  `json:"duration_ms"`
	Detail     string `json:"detail"`
}

// MultiLangVerifyResult records reproducible native compiler/test/security gate results.
type MultiLangVerifyResult struct {
	VerifiedAt          time.Time            `json:"verified_at"`
	Language            TargetLanguage       `json:"language"`
	OutputDir           string               `json:"output_dir"`
	QualityLabel        QualityLabel         `json:"quality_label"`
	AllPassed           bool                 `json:"all_passed"`
	PassedCount         int                  `json:"passed_count"`
	TotalCount          int                  `json:"total_count"`
	Gates               []NativeGateCheck    `json:"gates"`
	AntiNullingFindings []aipolicy.Finding   `json:"anti_nulling_findings"`
	LaravelAudit        *SecurityAuditReport `json:"laravel_audit,omitempty"`
	HonestQualityNotice string               `json:"honest_quality_notice"`
}

// MultiLangGenerateResult captures the complete output of generating (and optionally verifying) a project.
type MultiLangGenerateResult struct {
	GeneratedAt              time.Time              `json:"generated_at"`
	Language                 TargetLanguage         `json:"language"`
	OutputDir                string                 `json:"output_dir"`
	Plan                     MultiLangPlan          `json:"plan"`
	FilesWritten             []string               `json:"files_written"`
	FilesWrittenCount        int                    `json:"files_written_count"`
	QualityLabel             QualityLabel           `json:"quality_label"`
	Verification             *MultiLangVerifyResult `json:"verification,omitempty"`
	HonestQualityNotice      string                 `json:"honest_quality_notice"`
	HonestProtectionBoundary string                 `json:"honest_protection_boundary"`
}

// PlanMultiLangProject produces a read-only dry-run generation plan across Laravel 13, Pure PHP, Go, or Rust.
func PlanMultiLangProject(ctx context.Context, spec MultiLangSpec) (MultiLangPlan, error) {
	return PlanMultiLangProjectWithClock(ctx, spec, clock.SystemClock{})
}

// PlanMultiLangProjectWithClock enables deterministic timestamps in tests.
func PlanMultiLangProjectWithClock(ctx context.Context, spec MultiLangSpec, clk clock.Clock) (MultiLangPlan, error) {
	if clk == nil {
		clk = clock.SystemClock{}
	}
	norm := spec.Normalize()
	if err := norm.Validate(); err != nil {
		return MultiLangPlan{}, err
	}

	plan := MultiLangPlan{
		PlannedAt:                clk.Now().UTC(),
		Spec:                     norm,
		Language:                 norm.Language,
		SupportsNativeBytecode:   norm.Language == LangLaravel || norm.Language == LangPHP,
		QualityLabel:             QualityPlanned,
		HonestQualityNotice:      HonestQualityNotice,
		HonestProtectionBoundary: HonestProtectionBoundaryNotice,
	}

	switch norm.Language {
	case LangLaravel:
		lPlan, err := PlanLaravelProjectWithClock(ctx, toLaravelSpec(norm), clk)
		if err != nil {
			return MultiLangPlan{}, err
		}
		plan.RuntimeTarget = "PHP 8.3–8.5 · Laravel ^13.0"
		plan.ToolchainName = "php"
		plan.ToolchainReady = lPlan.PHPCompatible
		plan.ToolchainVersion = lPlan.PHPCLIVersion
		plan.PlannedFiles = lPlan.PlannedFiles
		plan.ProtectedTargetCount = lPlan.ProtectedTargetCount
		plan.ReadableTargetCount = lPlan.ReadableTargetCount
		plan.Warnings = append(plan.Warnings, lPlan.Warnings...)
	case LangPHP:
		plan.RuntimeTarget = "Pure Modern PHP 8.3–8.5 (declare(strict_types=1), PSR-4)"
		plan.ToolchainName = "php"
		if phpBin := ResolvePHPBinary(norm.PHPBinary); phpBin != "" {
			if out, err := runBoundedCommand(ctx, "", phpBin, []string{"-v"}, nil, 6*time.Second, 8*1024); err == nil && out.ExitCode == 0 {
				plan.ToolchainReady = true
				plan.ToolchainVersion = firstNonEmptyLine(string(out.Stdout))
			}
		}
		if !plan.ToolchainReady {
			plan.Warnings = append(plan.Warnings, "PHP CLI binary not detected on PATH; syntax & smoke tests require PHP 8.3+")
		}
		plan.PlannedFiles = buildPurePHPFilePlan(norm)
	case LangGo:
		plan.RuntimeTarget = "Go 1.24–1.26 (stdlib net/http + log/slog, zero external deps)"
		plan.ToolchainName = "go"
		if goBin := resolveGoBinary(norm.GoBinary); goBin != "" {
			if out, err := runBoundedCommand(ctx, "", goBin, []string{"version"}, nil, 6*time.Second, 8*1024); err == nil && out.ExitCode == 0 {
				plan.ToolchainReady = true
				plan.ToolchainVersion = firstNonEmptyLine(string(out.Stdout))
			}
		}
		if !plan.ToolchainReady {
			plan.Warnings = append(plan.Warnings, "Go compiler not detected on PATH; go vet / go test -race require Go 1.24+")
		}
		plan.PlannedFiles = buildGoFilePlan(norm)
	case LangRust:
		plan.RuntimeTarget = "Rust 2021 (#![forbid(unsafe_code)], zero external crates default)"
		plan.ToolchainName = "cargo"
		if cargoBin := resolveCargoBinary(norm.CargoBinary); cargoBin != "" {
			if out, err := runBoundedCommand(ctx, "", cargoBin, []string{"--version"}, nil, 6*time.Second, 8*1024); err == nil && out.ExitCode == 0 {
				plan.ToolchainReady = true
				plan.ToolchainVersion = firstNonEmptyLine(string(out.Stdout))
			}
		}
		if !plan.ToolchainReady {
			plan.Warnings = append(plan.Warnings, "Rust cargo toolchain not detected on PATH; clippy / cargo test require Rust")
		}
		plan.PlannedFiles = buildRustFilePlan(norm)
	}

	if norm.Language != LangLaravel {
		for _, f := range plan.PlannedFiles {
			switch f.ProtectionDisposition {
			case "protected":
				plan.ProtectedTargetCount++
			case "intentionally_readable":
				plan.ReadableTargetCount++
			}
		}
		if norm.OutputDir != "" {
			if err := CheckOutputDirSafety(norm.OutputDir); err != nil {
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("Output directory check: %v", err))
			}
		}
	}

	return plan, nil
}

// GenerateMultiLangProject writes a complete modular project into a fresh isolated directory
// and optionally executes native compiler, test, and security gates.
func GenerateMultiLangProject(ctx context.Context, spec MultiLangSpec) (MultiLangGenerateResult, error) {
	return GenerateMultiLangProjectWithClock(ctx, spec, clock.SystemClock{})
}

// GenerateMultiLangProjectWithClock supports deterministic timestamps in tests.
func GenerateMultiLangProjectWithClock(ctx context.Context, spec MultiLangSpec, clk clock.Clock) (MultiLangGenerateResult, error) {
	if clk == nil {
		clk = clock.SystemClock{}
	}
	norm := spec.Normalize()
	if err := norm.Validate(); err != nil {
		return MultiLangGenerateResult{}, err
	}
	if norm.OutputDir == "" {
		return MultiLangGenerateResult{}, fmt.Errorf("%w: output_dir is required", ErrInvalidSpec)
	}

	plan, err := PlanMultiLangProjectWithClock(ctx, norm, clk)
	if err != nil {
		return MultiLangGenerateResult{}, err
	}

	var absOut string
	var written []string

	if norm.Language == LangLaravel {
		lRes, lErr := GenerateLaravelProjectWithClock(ctx, toLaravelSpec(norm), clk)
		if lErr != nil {
			return MultiLangGenerateResult{}, lErr
		}
		absOut = lRes.OutputDir
		written = lRes.FilesWritten
	} else {
		if err := CheckOutputDirSafety(norm.OutputDir); err != nil {
			return MultiLangGenerateResult{}, err
		}
		var err error
		absOut, err = filepath.Abs(norm.OutputDir)
		if err != nil {
			return MultiLangGenerateResult{}, fmt.Errorf("resolve output_dir: %w", err)
		}
		if err := os.MkdirAll(absOut, 0o750); err != nil {
			return MultiLangGenerateResult{}, fmt.Errorf("create output_dir: %w", err)
		}

		var fileMap map[string]string
		switch norm.Language {
		case LangPHP:
			fileMap = renderPurePHPProjectFiles(norm, clk.Now().UTC())
		case LangGo:
			fileMap = renderGoProjectFiles(norm)
		case LangRust:
			fileMap = renderRustProjectFiles(norm)
		}

		written, err = writeGeneratedFileMap(absOut, fileMap)
		if err != nil {
			return MultiLangGenerateResult{}, err
		}
	}

	res := MultiLangGenerateResult{
		GeneratedAt:              clk.Now().UTC(),
		Language:                 norm.Language,
		OutputDir:                absOut,
		Plan:                     plan,
		FilesWritten:             written,
		FilesWrittenCount:        len(written),
		QualityLabel:             QualityScaffolded,
		HonestQualityNotice:      HonestQualityNotice,
		HonestProtectionBoundary: HonestProtectionBoundaryNotice,
	}

	if norm.RunNativeGates {
		verifyRes, vErr := VerifyGeneratedProjectWithClock(ctx, norm.Language, absOut, norm.PHPBinary, norm.GoBinary, norm.CargoBinary, clk)
		if vErr == nil {
			res.Verification = &verifyRes
			res.QualityLabel = verifyRes.QualityLabel
		}
	}

	return res, nil
}

// VerifyGeneratedProject runs real language-native compiler, formatting, test, and security checks
// against an isolated generated directory, advancing QualityLabel honestly based only on passed gates.
func VerifyGeneratedProject(ctx context.Context, lang TargetLanguage, dir, phpBin, goBin, cargoBin string) (MultiLangVerifyResult, error) {
	return VerifyGeneratedProjectWithClock(ctx, lang, dir, phpBin, goBin, cargoBin, clock.SystemClock{})
}

// VerifyGeneratedProjectWithClock allows deterministic timestamps in tests.
func VerifyGeneratedProjectWithClock(ctx context.Context, lang TargetLanguage, dir, phpBin, goBin, cargoBin string, clk clock.Clock) (MultiLangVerifyResult, error) {
	if clk == nil {
		clk = clock.SystemClock{}
	}
	lang = TargetLanguage(strings.ToLower(strings.TrimSpace(string(lang))))
	if !IsValidTargetLanguage(lang) {
		return MultiLangVerifyResult{}, fmt.Errorf("%w: unsupported language %q", ErrInvalidSpec, lang)
	}
	if err := validateSafePathInput(dir); err != nil {
		return MultiLangVerifyResult{}, fmt.Errorf("%w: invalid dir: %v", ErrInvalidSpec, err)
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return MultiLangVerifyResult{}, err
	}
	info, err := os.Stat(absDir)
	if err != nil || !info.IsDir() {
		return MultiLangVerifyResult{}, fmt.Errorf("verification target %q is not an accessible directory", absDir)
	}

	res := MultiLangVerifyResult{
		VerifiedAt:          clk.Now().UTC(),
		Language:            lang,
		OutputDir:           absDir,
		QualityLabel:        QualityScaffolded,
		Gates:               make([]NativeGateCheck, 0, 5),
		HonestQualityNotice: HonestQualityNotice,
	}

	addGate := func(g NativeGateCheck) {
		res.Gates = append(res.Gates, g)
	}

	buildableOK := false
	testedOK := false
	securityOK := false

	switch lang {
	case LangLaravel:
		resolvedPHP := ResolvePHPBinary(phpBin)
		if resolvedPHP != "" {
			syntaxGate := runPHPSyntaxGate(ctx, resolvedPHP, absDir)
			addGate(syntaxGate)
			buildableOK = syntaxGate.Passed

			smokePath := filepath.Join(absDir, "tests", "smoke_bootstrap.php")
			if _, statErr := os.Stat(smokePath); statErr == nil {
				smokeGate := runSingleCommandGate(ctx, absDir, "laravel_smoke_test", "php tests/smoke_bootstrap.php", resolvedPHP, []string{smokePath}, 20*time.Second)
				addGate(smokeGate)
				testedOK = buildableOK && smokeGate.Passed
			}
		} else {
			addGate(NativeGateCheck{Name: "php_syntax", Command: "php -l", Skipped: true, Detail: "php binary unavailable on PATH"})
		}

		audit, aErr := AuditLaravelProjectWithClock(ctx, absDir, clk)
		if aErr == nil {
			res.LaravelAudit = &audit
			secPassed := audit.ErrorCount == 0
			addGate(NativeGateCheck{
				Name:    "laravel_security_guard",
				Command: "LSG-001..LSG-012 + AN-001..AN-007",
				Passed:  secPassed,
				Detail:  fmt.Sprintf("errors=%d warnings=%d files=%d", audit.ErrorCount, audit.WarningCount, audit.FilesScanned),
			})
			securityOK = secPassed
		}

	case LangPHP:
		resolvedPHP := ResolvePHPBinary(phpBin)
		if resolvedPHP != "" {
			syntaxGate := runPHPSyntaxGate(ctx, resolvedPHP, absDir)
			addGate(syntaxGate)
			buildableOK = syntaxGate.Passed

			smokePath := filepath.Join(absDir, "tests", "smoke_test.php")
			if _, statErr := os.Stat(smokePath); statErr == nil {
				smokeGate := runSingleCommandGate(ctx, absDir, "php_smoke_test", "php tests/smoke_test.php", resolvedPHP, []string{smokePath}, 20*time.Second)
				addGate(smokeGate)
				testedOK = buildableOK && smokeGate.Passed
			}
		} else {
			addGate(NativeGateCheck{Name: "php_syntax", Command: "php -l", Skipped: true, Detail: "php binary unavailable on PATH"})
		}
		anFindings, anGate := runAntiNullingGate(absDir)
		res.AntiNullingFindings = anFindings
		addGate(anGate)
		securityOK = anGate.Passed

	case LangGo:
		resolvedGo := resolveGoBinary(goBin)
		if resolvedGo != "" {
			gofmtBin := resolveGofmtBinary(resolvedGo)
			fmtOK := true
			if gofmtBin != "" {
				t0 := time.Now()
				out, runErr := runBoundedCommand(ctx, absDir, gofmtBin, []string{"-l", "."}, nil, 15*time.Second, 64*1024)
				unformatted := strings.TrimSpace(string(out.Stdout))
				fmtOK = runErr == nil && out.ExitCode == 0 && unformatted == ""
				detail := "all Go files cleanly formatted"
				if !fmtOK {
					detail = fmt.Sprintf("unformatted files or error: %s %s", unformatted, strings.TrimSpace(string(out.Stderr)))
				}
				addGate(NativeGateCheck{Name: "gofmt", Command: "gofmt -l .", Passed: fmtOK, DurationMs: time.Since(t0).Milliseconds(), Detail: detail})
			}

			vetGate := runSingleCommandGate(ctx, absDir, "go_vet", "go vet ./...", resolvedGo, []string{"vet", "./..."}, 45*time.Second)
			addGate(vetGate)

			buildGate := runSingleCommandGate(ctx, absDir, "go_build", "go build ./...", resolvedGo, []string{"build", "./..."}, 60*time.Second)
			addGate(buildGate)
			buildableOK = fmtOK && vetGate.Passed && buildGate.Passed

			testArgs := []string{"test", "-race", "-count=1", "./..."}
			testCmdLabel := "go test -race -count=1 ./..."
			if runtime.GOOS == "windows" {
				// Windows without MinGW CGO cannot enable -race; run standard tests honestly.
				testArgs = []string{"test", "-count=1", "./..."}
				testCmdLabel = "go test -count=1 ./..."
			}
			testGate := runSingleCommandGate(ctx, absDir, "go_test", testCmdLabel, resolvedGo, testArgs, 60*time.Second)
			addGate(testGate)
			testedOK = buildableOK && testGate.Passed
		} else {
			addGate(NativeGateCheck{Name: "go_toolchain", Command: "go vet / go test", Skipped: true, Detail: "go binary unavailable on PATH"})
		}
		anFindings, anGate := runAntiNullingGate(absDir)
		res.AntiNullingFindings = anFindings
		addGate(anGate)
		securityOK = anGate.Passed

	case LangRust:
		resolvedCargo := resolveCargoBinary(cargoBin)
		if resolvedCargo != "" {
			fmtGate := runSingleCommandGate(ctx, absDir, "cargo_fmt", "cargo fmt --check", resolvedCargo, []string{"fmt", "--check"}, 20*time.Second)
			addGate(fmtGate)

			clippyGate := runSingleCommandGate(ctx, absDir, "cargo_clippy", "cargo clippy --all-targets -- -D warnings", resolvedCargo, []string{"clippy", "--all-targets", "--", "-D", "warnings"}, 90*time.Second)
			addGate(clippyGate)

			buildGate := runSingleCommandGate(ctx, absDir, "cargo_build", "cargo build", resolvedCargo, []string{"build"}, 90*time.Second)
			addGate(buildGate)
			buildableOK = fmtGate.Passed && clippyGate.Passed && buildGate.Passed

			testGate := runSingleCommandGate(ctx, absDir, "cargo_test", "cargo test", resolvedCargo, []string{"test"}, 90*time.Second)
			addGate(testGate)
			testedOK = buildableOK && testGate.Passed
		} else {
			addGate(NativeGateCheck{Name: "cargo_toolchain", Command: "cargo clippy / cargo test", Skipped: true, Detail: "cargo binary unavailable on PATH"})
		}
		anFindings, anGate := runAntiNullingGate(absDir)
		res.AntiNullingFindings = anFindings
		addGate(anGate)
		securityOK = anGate.Passed
	}

	// Advance QualityLabel strictly in monotonic order based on executed gates.
	if buildableOK {
		res.QualityLabel = QualityBuildable
		if testedOK {
			res.QualityLabel = QualityTested
			if securityOK {
				res.QualityLabel = QualitySecurityReviewed
			}
		}
	}

	passed := 0
	executed := 0
	for _, g := range res.Gates {
		if !g.Skipped {
			executed++
			if g.Passed {
				passed++
			}
		}
	}
	res.PassedCount = passed
	res.TotalCount = len(res.Gates)
	res.AllPassed = executed > 0 && passed == len(res.Gates)
	return res, nil
}

func runPHPSyntaxGate(ctx context.Context, phpBin, absDir string) NativeGateCheck {
	t0 := time.Now()
	phpFiles := make([]string, 0, 16)
	_ = filepath.WalkDir(absDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == "vendor" || d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(strings.ToLower(d.Name()), ".php") {
			phpFiles = append(phpFiles, path)
		}
		return nil
	})
	sort.Strings(phpFiles)
	for _, f := range phpFiles {
		out, err := runBoundedCommand(ctx, absDir, phpBin, []string{"-l", f}, nil, 10*time.Second, 32*1024)
		if err != nil || out.ExitCode != 0 {
			rel, _ := filepath.Rel(absDir, f)
			return NativeGateCheck{
				Name:       "php_syntax",
				Command:    "php -l (all .php files)",
				Passed:     false,
				DurationMs: time.Since(t0).Milliseconds(),
				Detail:     fmt.Sprintf("syntax error in %s: %s %s", rel, strings.TrimSpace(string(out.Stdout)), strings.TrimSpace(string(out.Stderr))),
			}
		}
	}
	return NativeGateCheck{
		Name:       "php_syntax",
		Command:    "php -l (all .php files)",
		Passed:     len(phpFiles) > 0,
		DurationMs: time.Since(t0).Milliseconds(),
		Detail:     fmt.Sprintf("php -l passed on %d PHP files", len(phpFiles)),
	}
}

func runSingleCommandGate(ctx context.Context, dir, name, cmdLabel, bin string, args []string, timeout time.Duration) NativeGateCheck {
	t0 := time.Now()
	out, err := runBoundedCommand(ctx, dir, bin, args, nil, timeout, 256*1024)
	passed := err == nil && out.ExitCode == 0
	detail := strings.TrimSpace(string(out.Stdout))
	if !passed {
		errTxt := strings.TrimSpace(string(out.Stderr))
		if errTxt != "" {
			detail = strings.TrimSpace(detail + "\n" + errTxt)
		}
		if detail == "" && err != nil {
			detail = err.Error()
		}
	}
	if len(detail) > 600 {
		detail = detail[:600] + "..."
	}
	if passed && detail == "" {
		detail = "passed (exit 0)"
	}
	return NativeGateCheck{
		Name:       name,
		Command:    cmdLabel,
		Passed:     passed,
		DurationMs: time.Since(t0).Milliseconds(),
		Detail:     detail,
	}
}

func runAntiNullingGate(absDir string) ([]aipolicy.Finding, NativeGateCheck) {
	t0 := time.Now()
	findings := make([]aipolicy.Finding, 0)
	walkErr := filepath.WalkDir(absDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "target", "vendor", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		info, statErr := d.Info()
		if statErr != nil || info.Size() > 1024*1024 {
			return nil
		}
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		rel, _ := filepath.Rel(absDir, path)
		findings = append(findings, aipolicy.ScanForNullingIndicators(filepath.ToSlash(rel), data)...)
		return nil
	})
	if walkErr != nil {
		return nil, NativeGateCheck{
			Name:       "anti_null_secret_scan",
			Command:    "AN-001..AN-007 static scan",
			Passed:     false,
			DurationMs: time.Since(t0).Milliseconds(),
			Detail:     walkErr.Error(),
		}
	}
	errCount := 0
	for _, f := range findings {
		if strings.EqualFold(f.Severity, "error") || strings.EqualFold(f.Severity, "high") || strings.EqualFold(f.Severity, "critical") {
			errCount++
		}
	}
	return findings, NativeGateCheck{
		Name:       "anti_null_secret_scan",
		Command:    "AN-001..AN-007 static scan",
		Passed:     errCount == 0,
		DurationMs: time.Since(t0).Milliseconds(),
		Detail:     fmt.Sprintf("findings=%d blocking=%d", len(findings), errCount),
	}
}

func writeGeneratedFileMap(absOut string, files map[string]string) ([]string, error) {
	paths := make([]string, 0, len(files))
	for rel := range files {
		paths = append(paths, rel)
	}
	sort.Strings(paths)

	for _, rel := range paths {
		if err := validateSafePathInput(rel); err != nil {
			return nil, fmt.Errorf("unsafe generated path %q: %w", rel, err)
		}
		dst := filepath.Join(absOut, filepath.FromSlash(rel))
		relCheck, err := filepath.Rel(absOut, dst)
		if err != nil || strings.HasPrefix(relCheck, "..") || filepath.IsAbs(relCheck) {
			return nil, fmt.Errorf("generated file %q escapes output root", rel)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return nil, fmt.Errorf("mkdir for %q: %w", rel, err)
		}
		if err := os.WriteFile(dst, []byte(files[rel]), 0o644); err != nil {
			return nil, fmt.Errorf("write %q: %w", rel, err)
		}
	}
	return paths, nil
}

func toLaravelSpec(spec MultiLangSpec) LaravelSpec {
	return LaravelSpec{
		AppName:             spec.ProjectName,
		VendorName:          spec.VendorName,
		PackageSlug:         spec.PackageSlug,
		DomainEntity:        spec.DomainEntity,
		PHPConstraint:       DefaultPHPConstraint,
		LaravelConstraint:   DefaultLaravelConstraint,
		ScaffoldMode:        ScaffoldModeBlueprint,
		LayerProfile:        spec.LayerProfile,
		IncludeAPI:          true,
		IncludeAuthPolicies: true,
		IncludeQueuesEvents: spec.LayerProfile != LayerProfileMinimal,
		IncludeAIDirectives: spec.IncludeAIDirectives,
		IncludeNginxConfig:  true,
		OutputDir:           spec.OutputDir,
		PHPBinary:           spec.PHPBinary,
	}
}

func slugifyName(name string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if !prevDash && b.Len() > 0 {
			b.WriteByte('-')
			prevDash = true
		}
	}
	res := strings.Trim(b.String(), "-")
	if len(res) < 2 {
		return "wallphp-app"
	}
	if len(res) > 36 {
		res = strings.TrimRight(res[:36], "-")
	}
	return res
}

func pascalNamespace(slug string) string {
	parts := strings.FieldsFunc(slug, func(r rune) bool { return r == '-' || r == '_' || r == ' ' })
	var b strings.Builder
	for _, p := range parts {
		if p == "" {
			continue
		}
		b.WriteString(strings.ToUpper(p[:1]) + strings.ToLower(p[1:]))
	}
	if b.Len() == 0 {
		return "WallphpApp"
	}
	return b.String()
}

func firstNonEmptyLine(s string) string {
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return ""
}

func resolveGoBinary(explicit string) string {
	if explicit != "" {
		base := filepath.Base(explicit)
		if !reAllowedGo.MatchString(base) {
			return ""
		}
		if info, err := os.Stat(explicit); err == nil && !info.IsDir() {
			return explicit
		}
		if p, err := exec.LookPath(explicit); err == nil {
			return p
		}
		return ""
	}
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	return ""
}

func resolveGofmtBinary(goBin string) string {
	cand := filepath.Join(filepath.Dir(goBin), "gofmt")
	if runtime.GOOS == "windows" {
		cand += ".exe"
	}
	if info, err := os.Stat(cand); err == nil && !info.IsDir() {
		return cand
	}
	if p, err := exec.LookPath("gofmt"); err == nil {
		return p
	}
	return ""
}

func resolveCargoBinary(explicit string) string {
	if explicit != "" {
		base := filepath.Base(explicit)
		if !reAllowedCargo.MatchString(base) {
			return ""
		}
		if info, err := os.Stat(explicit); err == nil && !info.IsDir() {
			return explicit
		}
		if p, err := exec.LookPath(explicit); err == nil {
			return p
		}
		return ""
	}
	if p, err := exec.LookPath("cargo"); err == nil {
		return p
	}
	return ""
}

/* ==================== 1. PURE MODERN PHP (8.3-8.5) ==================== */

func buildPurePHPFilePlan(spec MultiLangSpec) []PlannedFile {
	entity := spec.DomainEntity
	files := []PlannedFile{
		{RelPath: "composer.json", Layer: "Packaging & PSR-4", ProtectionDisposition: "intentionally_readable", Purpose: "PHP ^8.3 PSR-4 package manifest"},
		{RelPath: "public/index.php", Layer: "HTTP Entrypoint", ProtectionDisposition: "intentionally_readable", Purpose: "Front controller & PSR-4 autoloader"},
		{RelPath: "src/Config/AppConfig.php", Layer: "Configuration", ProtectionDisposition: "intentionally_readable", Purpose: "Typed readonly configuration loader"},
		{RelPath: "src/Domain/" + entity + "Policy.php", Layer: "Domain Policy", ProtectionDisposition: "protected", Purpose: "Proprietary PHP 8.3 enum & pricing rules (WPHP02 bytecode target)"},
		{RelPath: "src/Service/" + entity + "Engine.php", Layer: "Application Service", ProtectionDisposition: "protected", Purpose: "Signed quote fingerprint & engine (WPHP02 bytecode target)"},
		{RelPath: "src/Http/Router.php", Layer: "HTTP Routing & Security Headers", ProtectionDisposition: "protected", Purpose: "JSON router emitting security & AIPREF Content-Usage headers"},
		{RelPath: "tests/smoke_test.php", Layer: "Verification", ProtectionDisposition: "excluded", Purpose: "Zero-dependency PHP smoke & invariant test suite"},
		{RelPath: ".env.example", Layer: "Configuration", ProtectionDisposition: "intentionally_readable", Purpose: "Placeholder environment template (zero real secrets)"},
		{RelPath: "README.md", Layer: "Documentation", ProtectionDisposition: "intentionally_readable", Purpose: "Runbook for PHP CLI, HTTP, and WALLPHP WPHP02 bytecode protection"},
	}
	if spec.IncludeDocker {
		files = append(files, PlannedFile{RelPath: "Dockerfile", Layer: "Deployment", ProtectionDisposition: "intentionally_readable", Purpose: "Minimal non-root PHP 8.3 CLI/HTTP container"})
	}
	if spec.IncludeCI {
		files = append(files, PlannedFile{RelPath: ".github/workflows/ci.yml", Layer: "CI", ProtectionDisposition: "intentionally_readable", Purpose: "GitHub Actions php -l & smoke test workflow"})
	}
	if spec.IncludeAIDirectives {
		files = append(files,
			PlannedFile{RelPath: "public/robots.txt", Layer: "AI Opt-Out", ProtectionDisposition: "intentionally_readable", Purpose: "IETF AIPREF __usage_ai-training & crawler Disallow rules"},
			PlannedFile{RelPath: "public/.well-known/ai.txt", Layer: "AI Opt-Out", ProtectionDisposition: "intentionally_readable", Purpose: "Machine-readable AI opt-out declaration"},
			PlannedFile{RelPath: "public/.well-known/ai.json", Layer: "AI Opt-Out", ProtectionDisposition: "intentionally_readable", Purpose: "JSON AI opt-out metadata"},
			PlannedFile{RelPath: "public/.well-known/tdmrep.json", Layer: "AI Opt-Out", ProtectionDisposition: "intentionally_readable", Purpose: "W3C TDM Reservation Protocol"},
			PlannedFile{RelPath: ".aiignore", Layer: "AI Opt-Out", ProtectionDisposition: "excluded", Purpose: "IDE coding-agent ignore rules"},
		)
	}
	return files
}

func renderPurePHPProjectFiles(spec MultiLangSpec, now time.Time) map[string]string {
	ns := pascalNamespace(spec.VendorName) + `\` + pascalNamespace(spec.PackageSlug)
	nsJSON := strings.ReplaceAll(ns, `\`, `\\`) + `\\`
	entity := spec.DomainEntity
	files := map[string]string{}

	files["composer.json"] = fmt.Sprintf(`{
  "name": "%s/%s",
  "description": "%s — Pure Modern PHP 8.3+ modular service generated by WALLPHP Code Studio",
  "type": "project",
  "require": {
    "php": "^8.3"
  },
  "autoload": {
    "psr-4": {
      "%s": "src/"
    }
  },
  "scripts": {
    "test": "@php tests/smoke_test.php"
  },
  "minimum-stability": "stable",
  "prefer-stable": true
}
`, spec.VendorName, spec.PackageSlug, spec.ProjectName, nsJSON)

	files["src/Config/AppConfig.php"] = fmt.Sprintf(`<?php
declare(strict_types=1);

namespace %s\Config;

final readonly class AppConfig
{
    public function __construct(
        public string $appName,
        public string $environment,
        public string $signingSalt,
    ) {}

    public static function fromEnv(): self
    {
        return new self(
            appName: getenv('APP_NAME') ?: '%s',
            environment: getenv('APP_ENV') ?: 'production',
            signingSalt: getenv('APP_QUOTE_SALT') ?: 'demo-placeholder-salt',
        );
    }
}
`, ns, spec.ProjectName)

	files["src/Domain/"+entity+"Policy.php"] = fmt.Sprintf(`<?php
declare(strict_types=1);

namespace %s\Domain;

enum %sTier: string
{
    case Starter = 'starter';
    case Pro = 'pro';
    case Enterprise = 'enterprise';
}

final class %sPolicy
{
    public static function unitPriceCents(%sTier $tier): int
    {
        return match ($tier) {
            %sTier::Enterprise => 4900,
            %sTier::Pro => 2400,
            %sTier::Starter => 1200,
        };
    }

    public static function discountRate(int $seats): float
    {
        return match (true) {
            $seats >= 25 => 0.25,
            $seats >= 5 => 0.15,
            default => 0.0,
        };
    }
}
`, ns, entity, entity, entity, entity, entity, entity)

	files["src/Service/"+entity+"Engine.php"] = fmt.Sprintf(`<?php
declare(strict_types=1);

namespace %s\Service;

use %s\Config\AppConfig;
use %s\Domain\%sPolicy;
use %s\Domain\%sTier;

final readonly class %sEngine
{
    public function __construct(private AppConfig $config) {}

    /**
     * @return array{app: string, tier: string, seats: int, subtotal_cents: int, discount_cents: int, total_cents: int, fingerprint: string}
     */
    public function quote(string $rawTier, int $seats): array
    {
        $tier = %sTier::tryFrom(strtolower(trim($rawTier))) ?? %sTier::Pro;
        $safeSeats = max(1, min(10000, $seats));
        $subtotal = %sPolicy::unitPriceCents($tier) * $safeSeats;
        $discount = (int) round($subtotal * %sPolicy::discountRate($safeSeats));
        $total = $subtotal - $discount;

        return [
            'app' => $this->config->appName,
            'tier' => $tier->value,
            'seats' => $safeSeats,
            'subtotal_cents' => $subtotal,
            'discount_cents' => $discount,
            'total_cents' => $total,
            'fingerprint' => substr(hash('sha256', $this->config->signingSalt . ':' . $tier->value . ':' . $safeSeats . ':' . $total), 0, 16),
        ];
    }
}
`, ns, ns, ns, entity, ns, entity, entity, entity, entity, entity, entity)

	files["src/Http/Router.php"] = fmt.Sprintf(`<?php
declare(strict_types=1);

namespace %s\Http;

use %s\Config\AppConfig;
use %s\Service\%sEngine;

final readonly class Router
{
    public function __construct(
        private AppConfig $config,
        private %sEngine $engine,
    ) {}

    /**
     * @return array<string, string>
     */
    public function securityHeaders(): array
    {
        return [
            'Content-Type' => 'application/json; charset=utf-8',
            'X-Content-Type-Options' => 'nosniff',
            'X-Frame-Options' => 'DENY',
            'Referrer-Policy' => 'no-referrer',
            'Content-Usage' => 'train-ai=n, ai-use=n',
            'X-Robots-Tag' => 'noai, noimageai, noindex',
        ];
    }

    /**
     * @param array<string, mixed> $query
     * @return array{status: int, headers: array<string, string>, body: array<string, mixed>}
     */
    public function dispatch(string $path, array $query = []): array
    {
        $headers = $this->securityHeaders();
        $cleanPath = '/' . trim($path, '/');

        if ($cleanPath === '/health' || $cleanPath === '/healthz') {
            return [
                'status' => 200,
                'headers' => $headers,
                'body' => [
                    'status' => 'ok',
                    'app' => $this->config->appName,
                    'php_version' => PHP_VERSION,
                    'bytecode_loader' => extension_loaded('wallphp_loader'),
                ],
            ];
        }

        $tier = isset($query['tier']) && is_string($query['tier']) ? $query['tier'] : 'pro';
        $seats = isset($query['seats']) && is_numeric($query['seats']) ? (int) $query['seats'] : 5;

        return [
            'status' => 200,
            'headers' => $headers,
            'body' => [
                'status' => 'ok',
                'quote' => $this->engine->quote($tier, $seats),
            ],
        ];
    }
}
`, ns, ns, ns, entity, entity)

	files["public/index.php"] = fmt.Sprintf(`<?php
declare(strict_types=1);

$prefix = '%s\\';
$baseDir = dirname(__DIR__) . '/src/';
spl_autoload_register(static function (string $class) use ($prefix, $baseDir): void {
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $rel = str_replace('\\', '/', substr($class, strlen($prefix)));
    $file = $baseDir . $rel . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});

// Explicit require for backed enum co-located with policy class
require_once $baseDir . 'Domain/%sPolicy.php';

$config = \%s\Config\AppConfig::fromEnv();
$engine = new \%s\Service\%sEngine($config);
$router = new \%s\Http\Router($config, $engine);

$path = PHP_SAPI === 'cli' ? '/quote' : (parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/');
$response = $router->dispatch($path, $_GET);

if (PHP_SAPI !== 'cli') {
    http_response_code($response['status']);
    foreach ($response['headers'] as $name => $value) {
        header($name . ': ' . $value);
    }
}

echo json_encode($response['body'], JSON_THROW_ON_ERROR), "\n";
`, strings.ReplaceAll(ns, `\`, `\\`), entity, ns, ns, entity, ns)

	files["tests/smoke_test.php"] = fmt.Sprintf(`<?php
declare(strict_types=1);

$baseDir = dirname(__DIR__) . '/src/';
require_once $baseDir . 'Config/AppConfig.php';
require_once $baseDir . 'Domain/%sPolicy.php';
require_once $baseDir . 'Service/%sEngine.php';
require_once $baseDir . 'Http/Router.php';

$cfg = new \%s\Config\AppConfig('%s', 'test', 'smoke-test-salt');
$engine = new \%s\Service\%sEngine($cfg);
$router = new \%s\Http\Router($cfg, $engine);

$quote = $engine->quote('enterprise', 10);
if ($quote['total_cents'] !== 41650 || strlen($quote['fingerprint']) !== 16) {
    fwrite(STDERR, "FAIL: unexpected enterprise quote: " . json_encode($quote) . "\n");
    exit(1);
}

$health = $router->dispatch('/healthz');
if ($health['status'] !== 200 || ($health['headers']['Content-Usage'] ?? '') !== 'train-ai=n, ai-use=n') {
    fwrite(STDERR, "FAIL: unexpected health response\n");
    exit(1);
}

echo json_encode(['smoke_passed' => true, 'total_cents' => $quote['total_cents'], 'php' => PHP_VERSION]), "\n";
`, entity, entity, ns, spec.ProjectName, ns, entity, ns)

	files[".env.example"] = fmt.Sprintf("APP_NAME=\"%s\"\nAPP_ENV=production\nAPP_QUOTE_SALT=replace-with-random-secret\n", spec.ProjectName)
	files["README.md"] = fmt.Sprintf("# %s (Pure Modern PHP 8.3+)\n\nGenerated by WALLPHP Code Studio.\n\n## Verify Locally\n```bash\nphp -l public/index.php src/Domain/%sPolicy.php src/Service/%sEngine.php src/Http/Router.php\nphp tests/smoke_test.php\nphp public/index.php\n```\n\n## Protect with WALLPHP Native Bytecode (`WPHP02`)\n```bash\nwallphp-cli auto-encrypt --in . --engine auto\n```\n", spec.ProjectName, entity, entity)

	if spec.IncludeDocker {
		files["Dockerfile"] = "FROM php:8.3-cli-alpine\nWORKDIR /app\nCOPY . /app\nUSER nobody\nEXPOSE 8080\nCMD [\"php\", \"-S\", \"0.0.0.0:8080\", \"-t\", \"public\"]\n"
	}
	if spec.IncludeCI {
		files[".github/workflows/ci.yml"] = "name: PHP CI\non: [push, pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: shivammathur/setup-php@v2\n        with:\n          php-version: '8.3'\n      - run: find public src tests -name '*.php' -print0 | xargs -0 -n1 php -l\n      - run: php tests/smoke_test.php\n"
	}
	if spec.IncludeAIDirectives {
		attachStaticAIDirectives(files, spec.ProjectName, now, "public/")
	}
	return files
}

/* ==================== 2. GO (1.24-1.26, STDLIB) ==================== */

func buildGoFilePlan(spec MultiLangSpec) []PlannedFile {
	entitySnake := SnakeCase(spec.DomainEntity)
	files := []PlannedFile{
		{RelPath: "go.mod", Layer: "Module & Dependencies", ProtectionDisposition: "intentionally_readable", Purpose: "Zero-external-dependency Go 1.24+ module"},
		{RelPath: "cmd/" + spec.PackageSlug + "/main.go", Layer: "Entrypoint", ProtectionDisposition: "intentionally_readable", Purpose: "Graceful HTTP server entrypoint with structured slog JSON logs"},
		{RelPath: "internal/config/config.go", Layer: "Configuration", ProtectionDisposition: "intentionally_readable", Purpose: "Validated runtime configuration loader"},
		{RelPath: "internal/domain/" + entitySnake + ".go", Layer: "Domain Logic", ProtectionDisposition: "intentionally_readable", Purpose: "Typed pricing/policy domain engine with SHA-256 fingerprint"},
		{RelPath: "internal/service/service.go", Layer: "Application Service", ProtectionDisposition: "intentionally_readable", Purpose: "Inward service boundary"},
		{RelPath: "internal/service/service_test.go", Layer: "Unit Tests", ProtectionDisposition: "excluded", Purpose: "Race-tested domain/service unit & negative tests"},
		{RelPath: "internal/httpapi/handler.go", Layer: "HTTP API", ProtectionDisposition: "intentionally_readable", Purpose: "Hardened net/http handlers (/healthz, /api/v1/quote) with security & AIPREF headers"},
		{RelPath: "internal/httpapi/handler_test.go", Layer: "HTTP Tests", ProtectionDisposition: "excluded", Purpose: "httptest integration checks"},
		{RelPath: "Makefile", Layer: "Build & Hardening", ProtectionDisposition: "intentionally_readable", Purpose: "Hardened -trimpath -buildvcs=false -ldflags=\"-s -w\" build targets"},
		{RelPath: ".env.example", Layer: "Configuration", ProtectionDisposition: "intentionally_readable", Purpose: "Placeholder environment template"},
		{RelPath: "README.md", Layer: "Documentation", ProtectionDisposition: "intentionally_readable", Purpose: "Build, race test, and hardened binary runbook"},
	}
	if spec.IncludeDocker {
		files = append(files, PlannedFile{RelPath: "Dockerfile", Layer: "Deployment", ProtectionDisposition: "intentionally_readable", Purpose: "Multi-stage distroless static Go container"})
	}
	if spec.IncludeCI {
		files = append(files, PlannedFile{RelPath: ".github/workflows/ci.yml", Layer: "CI", ProtectionDisposition: "intentionally_readable", Purpose: "GitHub Actions gofmt, go vet, go test -race & build workflow"})
	}
	if spec.IncludeAIDirectives {
		files = append(files, PlannedFile{RelPath: ".aiignore", Layer: "AI Opt-Out", ProtectionDisposition: "excluded", Purpose: "IDE coding-agent ignore rules"})
	}
	return files
}

func renderGoProjectFiles(spec MultiLangSpec) map[string]string {
	entity := spec.DomainEntity
	entitySnake := SnakeCase(entity)
	mod := spec.ModulePath
	slug := spec.PackageSlug
	files := map[string]string{}

	files["go.mod"] = fmt.Sprintf("module %s\n\ngo 1.24\n", mod)

	files["internal/config/config.go"] = fmt.Sprintf(`package config

import (
	"os"
	"strings"
)

// Config holds validated runtime settings with safe defaults.
type Config struct {
	AppName     string
	ListenAddr  string
	SigningSalt string
}

// FromEnv loads configuration strictly from environment variables.
func FromEnv() Config {
	name := strings.TrimSpace(os.Getenv("APP_NAME"))
	if name == "" {
		name = %q
	}
	addr := strings.TrimSpace(os.Getenv("LISTEN_ADDR"))
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	salt := strings.TrimSpace(os.Getenv("APP_QUOTE_SALT"))
	if salt == "" {
		salt = "demo-placeholder-salt"
	}
	return Config{
		AppName:     name,
		ListenAddr:  addr,
		SigningSalt: salt,
	}
}
`, spec.ProjectName)

	files["internal/domain/"+entitySnake+".go"] = fmt.Sprintf(`package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
)

// Tier classifies subscription pricing tiers.
type Tier string

const (
	TierStarter    Tier = "starter"
	TierPro        Tier = "pro"
	TierEnterprise Tier = "enterprise"
)

// %sQuote represents a deterministic calculated quote.
type %sQuote struct {
	App           string `+"`json:\"app\"`"+`
	Tier          Tier   `+"`json:\"tier\"`"+`
	Seats         int    `+"`json:\"seats\"`"+`
	SubtotalCents int64  `+"`json:\"subtotal_cents\"`"+`
	DiscountCents int64  `+"`json:\"discount_cents\"`"+`
	TotalCents    int64  `+"`json:\"total_cents\"`"+`
	Fingerprint   string `+"`json:\"fingerprint\"`"+`
}

// ErrInvalidSeats indicates an out-of-range seat request.
var ErrInvalidSeats = errors.New("seats must be between 1 and 10000")

// ParseTier normalizes a tier label, defaulting safely to Pro.
func ParseTier(raw string) Tier {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case string(TierEnterprise):
		return TierEnterprise
	case string(TierStarter):
		return TierStarter
	default:
		return TierPro
	}
}

// Calculate%sQuote computes pricing and a deterministic SHA-256 fingerprint.
func Calculate%sQuote(appName, salt string, tier Tier, seats int) (%sQuote, error) {
	if seats < 1 || seats > 10000 {
		return %sQuote{}, ErrInvalidSeats
	}
	var unit int64 = 2400
	switch tier {
	case TierEnterprise:
		unit = 4900
	case TierStarter:
		unit = 1200
	}
	subtotal := unit * int64(seats)
	var rate float64
	if seats >= 25 {
		rate = 0.25
	} else if seats >= 5 {
		rate = 0.15
	}
	discount := int64(math.Round(float64(subtotal) * rate))
	total := subtotal - discount
	sum := sha256.Sum256([]byte(fmt.Sprintf("%%s:%%s:%%d:%%d", salt, tier, seats, total)))

	return %sQuote{
		App:           appName,
		Tier:          tier,
		Seats:         seats,
		SubtotalCents: subtotal,
		DiscountCents: discount,
		TotalCents:    total,
		Fingerprint:   hex.EncodeToString(sum[:8]),
	}, nil
}
`, entity, entity, entity, entity, entity, entity, entity)

	files["internal/service/service.go"] = fmt.Sprintf(`package service

import (
	"%s/internal/config"
	"%s/internal/domain"
)

// Engine executes core business use cases decoupled from HTTP transport.
type Engine struct {
	cfg config.Config
}

// New constructs a validated service engine.
func New(cfg config.Config) *Engine {
	return &Engine{cfg: cfg}
}

// Quote computes a validated %s quote.
func (e *Engine) Quote(rawTier string, seats int) (domain.%sQuote, error) {
	return domain.Calculate%sQuote(e.cfg.AppName, e.cfg.SigningSalt, domain.ParseTier(rawTier), seats)
}
`, mod, mod, entity, entity, entity)

	files["internal/service/service_test.go"] = fmt.Sprintf(`package service

import (
	"errors"
	"testing"

	"%s/internal/config"
	"%s/internal/domain"
)

func TestEngineQuoteAndNegativeSeats(t *testing.T) {
	eng := New(config.Config{
		AppName:     %q,
		SigningSalt: "test-salt",
	})

	q, err := eng.Quote("enterprise", 10)
	if err != nil {
		t.Fatalf("unexpected error: %%v", err)
	}
	if q.TotalCents != 41650 || len(q.Fingerprint) != 16 {
		t.Fatalf("unexpected quote: %%+v", q)
	}

	if _, err := eng.Quote("pro", 0); !errors.Is(err, domain.ErrInvalidSeats) {
		t.Fatalf("expected ErrInvalidSeats for 0 seats, got %%v", err)
	}
}
`, mod, mod, spec.ProjectName)

	files["internal/httpapi/handler.go"] = fmt.Sprintf(`package httpapi

import (
	"encoding/json"
	"net/http"
	"strconv"

	"%s/internal/service"
)

// NewMux wires hardened HTTP routes with security and IETF AIPREF headers.
func NewMux(appName string, eng *service.Engine) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "ok",
			"app":    appName,
		})
	})
	mux.HandleFunc("GET /api/v1/quote", func(w http.ResponseWriter, r *http.Request) {
		tier := r.URL.Query().Get("tier")
		seats := 5
		if raw := r.URL.Query().Get("seats"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid seats parameter"})
				return
			}
			seats = parsed
		}
		quote, err := eng.Quote(tier, seats)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "ok",
			"quote":  quote,
		})
	})
	return withSecurityHeaders(mux)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Usage", "train-ai=n, ai-use=n")
		h.Set("X-Robots-Tag", "noai, noimageai, noindex")
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
`, mod)

	files["internal/httpapi/handler_test.go"] = fmt.Sprintf(`package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"%s/internal/config"
	"%s/internal/service"
)

func TestHealthAndQuoteEndpoints(t *testing.T) {
	cfg := config.Config{AppName: %q, SigningSalt: "test-salt"}
	mux := NewMux(cfg.AppName, service.New(cfg))

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Usage") != "train-ai=n, ai-use=n" {
		t.Fatalf("unexpected health response: code=%%d headers=%%v", rec.Code, rec.Header())
	}

	qRec := httptest.NewRecorder()
	mux.ServeHTTP(qRec, httptest.NewRequest(http.MethodGet, "/api/v1/quote?tier=enterprise&seats=10", nil))
	if qRec.Code != http.StatusOK || !strings.Contains(qRec.Body.String(), "41650") {
		t.Fatalf("unexpected quote response: code=%%d body=%%s", qRec.Code, qRec.Body.String())
	}
}
`, mod, mod, spec.ProjectName)

	files["cmd/"+slug+"/main.go"] = fmt.Sprintf(`package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"%s/internal/config"
	"%s/internal/httpapi"
	"%s/internal/service"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg := config.FromEnv()
	eng := service.New(cfg)

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           httpapi.NewMux(cfg.AppName, eng),
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		logger.Info("service listening", "app", cfg.AppName, "addr", cfg.ListenAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server exited", "error", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}
`, mod, mod, mod)

	files["Makefile"] = fmt.Sprintf(".PHONY: test build\ntest:\n\tgofmt -l .\n\tgo vet ./...\n\tgo test -race -count=1 ./...\n\nbuild:\n\tgo build -trimpath -buildvcs=false -ldflags=\"-s -w\" -o bin/%s ./cmd/%s\n", slug, slug)
	files[".env.example"] = fmt.Sprintf("APP_NAME=\"%s\"\nLISTEN_ADDR=127.0.0.1:8080\nAPP_QUOTE_SALT=replace-with-random-secret\n", spec.ProjectName)
	files["README.md"] = fmt.Sprintf("# %s (Go 1.24+ Native Service)\n\nGenerated by WALLPHP Code Studio.\n\n## Verify & Build\n```bash\ngofmt -l .\ngo vet ./...\ngo test -race -count=1 ./...\nmake build\n```\n", spec.ProjectName)

	if spec.IncludeDocker {
		files["Dockerfile"] = fmt.Sprintf("FROM golang:1.24-alpine AS build\nWORKDIR /src\nCOPY . .\nRUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags=\"-s -w\" -o /out/app ./cmd/%s\n\nFROM scratch\nCOPY --from=build /out/app /app\nEXPOSE 8080\nENTRYPOINT [\"/app\"]\n", slug)
	}
	if spec.IncludeCI {
		files[".github/workflows/ci.yml"] = "name: Go CI\non: [push, pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-go@v5\n        with:\n          go-version: '1.24'\n      - run: test -z \"$(gofmt -l .)\"\n      - run: go vet ./...\n      - run: go test -race -count=1 ./...\n      - run: go build ./...\n"
	}
	if spec.IncludeAIDirectives {
		files[".aiignore"] = ".env\n*.key\n*.pem\nbin/\ndist/\n"
	}
	return files
}

/* ==================== 3. RUST (2021, ZERO CRATES, #![forbid(unsafe_code)]) ==================== */

func buildRustFilePlan(spec MultiLangSpec) []PlannedFile {
	files := []PlannedFile{
		{RelPath: "Cargo.toml", Layer: "Crate Manifest", ProtectionDisposition: "intentionally_readable", Purpose: "Rust 2021 air-gapped zero-dependency crate manifest"},
		{RelPath: "src/lib.rs", Layer: "Library Root", ProtectionDisposition: "intentionally_readable", Purpose: "Safe library root with #![forbid(unsafe_code)]"},
		{RelPath: "src/config.rs", Layer: "Configuration", ProtectionDisposition: "intentionally_readable", Purpose: "Typed validated configuration loader"},
		{RelPath: "src/domain.rs", Layer: "Domain Logic", ProtectionDisposition: "intentionally_readable", Purpose: "Typed Tier enum, deterministic pricing & unit tests"},
		{RelPath: "src/service.rs", Layer: "Application Service", ProtectionDisposition: "intentionally_readable", Purpose: "Domain service facade & negative tests"},
		{RelPath: "src/main.rs", Layer: "CLI / Service Entrypoint", ProtectionDisposition: "intentionally_readable", Purpose: "Zero-panic CLI entrypoint emitting JSON quote"},
		{RelPath: ".env.example", Layer: "Configuration", ProtectionDisposition: "intentionally_readable", Purpose: "Placeholder environment template"},
		{RelPath: "README.md", Layer: "Documentation", ProtectionDisposition: "intentionally_readable", Purpose: "cargo fmt, clippy -D warnings, cargo test & release build runbook"},
	}
	if spec.IncludeDocker {
		files = append(files, PlannedFile{RelPath: "Dockerfile", Layer: "Deployment", ProtectionDisposition: "intentionally_readable", Purpose: "Multi-stage stripped Rust release container"})
	}
	if spec.IncludeCI {
		files = append(files, PlannedFile{RelPath: ".github/workflows/ci.yml", Layer: "CI", ProtectionDisposition: "intentionally_readable", Purpose: "GitHub Actions cargo fmt, clippy -D warnings & cargo test workflow"})
	}
	if spec.IncludeAIDirectives {
		files = append(files, PlannedFile{RelPath: ".aiignore", Layer: "AI Opt-Out", ProtectionDisposition: "excluded", Purpose: "IDE coding-agent ignore rules"})
	}
	return files
}

func renderRustProjectFiles(spec MultiLangSpec) map[string]string {
	crateName := strings.ReplaceAll(spec.PackageSlug, "-", "_")
	entity := spec.DomainEntity
	files := map[string]string{}

	files["Cargo.toml"] = fmt.Sprintf(`[package]
name = "%s"
version = "0.1.0"
edition = "2021"
description = "%s — Memory-safe Rust service generated by WALLPHP Code Studio"

[profile.release]
opt-level = 3
strip = "symbols"
panic = "abort"
`, crateName, spec.ProjectName)

	files["src/lib.rs"] = `#![forbid(unsafe_code)]

pub mod config;
pub mod domain;
pub mod service;
`

	files["src/config.rs"] = fmt.Sprintf(`use std::env;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppConfig {
    pub app_name: String,
    pub quote_salt: String,
}

impl AppConfig {
    pub fn from_env() -> Self {
        let app_name = env::var("APP_NAME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| %q.to_string());
        let quote_salt = env::var("APP_QUOTE_SALT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "demo-placeholder-salt".to_string());
        Self {
            app_name,
            quote_salt,
        }
    }
}
`, spec.ProjectName)

	files["src/domain.rs"] = fmt.Sprintf(`#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Starter,
    Pro,
    Enterprise,
}

impl Tier {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "enterprise" => Self::Enterprise,
            "starter" => Self::Starter,
            _ => Self::Pro,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starter => "starter",
            Self::Pro => "pro",
            Self::Enterprise => "enterprise",
        }
    }

    pub fn unit_price_cents(self) -> u64 {
        match self {
            Self::Enterprise => 4900,
            Self::Pro => 2400,
            Self::Starter => 1200,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct %sQuote {
    pub app: String,
    pub tier: Tier,
    pub seats: u32,
    pub subtotal_cents: u64,
    pub discount_cents: u64,
    pub total_cents: u64,
    pub checksum_hex: String,
}

fn fnv1a_64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

pub fn calculate_quote(
    app_name: &str,
    salt: &str,
    tier: Tier,
    seats: u32,
) -> Result<%sQuote, String> {
    if seats == 0 || seats > 10_000 {
        return Err("seats must be between 1 and 10000".to_string());
    }
    let subtotal_cents = tier.unit_price_cents() * u64::from(seats);
    let discount_bps: u64 = if seats >= 25 {
        2500
    } else if seats >= 5 {
        1500
    } else {
        0
    };
    let discount_cents = (subtotal_cents * discount_bps + 5000) / 10_000;
    let total_cents = subtotal_cents - discount_cents;
    let tag_input = format!("{}:{}:{}:{}", salt, tier.as_str(), seats, total_cents);
    let checksum_hex = format!("{:016x}", fnv1a_64(tag_input.as_bytes()));

    Ok(%sQuote {
        app: app_name.to_string(),
        tier,
        seats,
        subtotal_cents,
        discount_cents,
        total_cents,
        checksum_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_enterprise_discount_calculation() {
        let q = calculate_quote("Test", "salt", Tier::Enterprise, 10).unwrap();
        assert_eq!(q.subtotal_cents, 49_000);
        assert_eq!(q.discount_cents, 7_350);
        assert_eq!(q.total_cents, 41_650);
        assert_eq!(q.checksum_hex.len(), 16);
    }

    #[test]
    fn test_rejects_invalid_seat_bounds() {
        assert!(calculate_quote("Test", "salt", Tier::Pro, 0).is_err());
        assert!(calculate_quote("Test", "salt", Tier::Pro, 10_001).is_err());
    }
}
`, entity, entity, entity)

	files["src/service.rs"] = fmt.Sprintf(`use crate::config::AppConfig;
use crate::domain::{calculate_quote, %sQuote, Tier};

#[derive(Debug, Clone)]
pub struct %sService {
    cfg: AppConfig,
}

impl %sService {
    pub fn new(cfg: AppConfig) -> Self {
        Self { cfg }
    }

    pub fn quote(&self, raw_tier: &str, seats: u32) -> Result<%sQuote, String> {
        calculate_quote(
            &self.cfg.app_name,
            &self.cfg.quote_salt,
            Tier::parse(raw_tier),
            seats,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_service_quote_roundtrip() {
        let svc = %sService::new(AppConfig {
            app_name: %q.to_string(),
            quote_salt: "unit-salt".to_string(),
        });
        let q = svc.quote("pro", 5).unwrap();
        assert_eq!(q.total_cents, 10_200);
    }
}
`, entity, entity, entity, entity, entity, spec.ProjectName)

	files["src/main.rs"] = fmt.Sprintf(`#![forbid(unsafe_code)]

use std::env;
use std::process;

use %s::config::AppConfig;
use %s::service::%sService;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let tier = args.first().map(String::as_str).unwrap_or("enterprise");
    let seats: u32 = args
        .get(1)
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(10);

    let svc = %sService::new(AppConfig::from_env());
    match svc.quote(tier, seats) {
        Ok(q) => {
            println!(
                "{{\"status\":\"ok\",\"app\":\"{}\",\"tier\":\"{}\",\"seats\":{},\"total_cents\":{},\"checksum\":\"{}\"}}",
                q.app,
                q.tier.as_str(),
                q.seats,
                q.total_cents,
                q.checksum_hex
            );
        }
        Err(err) => {
            eprintln!("error: {}", err);
            process::exit(1);
        }
    }
}
`, crateName, crateName, entity, entity)

	files[".env.example"] = fmt.Sprintf("APP_NAME=\"%s\"\nAPP_QUOTE_SALT=replace-with-random-secret\n", spec.ProjectName)
	files["README.md"] = fmt.Sprintf("# %s (Rust 2021 Memory-Safe Service)\n\nGenerated by WALLPHP Code Studio (`#![forbid(unsafe_code)]`, zero external crates by default).\n\n## Verify & Build\n```bash\ncargo fmt --check\ncargo clippy --all-targets -- -D warnings\ncargo test\ncargo build --release\n```\n", spec.ProjectName)

	if spec.IncludeDocker {
		files["Dockerfile"] = fmt.Sprintf("FROM rust:1.85-alpine AS build\nWORKDIR /src\nCOPY . .\nRUN cargo build --release\n\nFROM alpine:3.20\nCOPY --from=build /src/target/release/%s /usr/local/bin/app\nUSER nobody\nENTRYPOINT [\"/usr/local/bin/app\"]\n", crateName)
	}
	if spec.IncludeCI {
		files[".github/workflows/ci.yml"] = "name: Rust CI\non: [push, pull_request]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo fmt --check\n      - run: cargo clippy --all-targets -- -D warnings\n      - run: cargo test\n      - run: cargo build --release\n"
	}
	if spec.IncludeAIDirectives {
		files[".aiignore"] = ".env\n*.key\n*.pem\ntarget/\n"
	}
	return files
}

func attachStaticAIDirectives(files map[string]string, siteName string, now time.Time, publicPrefix string) {
	bundle, err := aipolicy.GenerateDirectives(aipolicy.DirectiveProfile{
		SiteName:      siteName,
		ContactEmail:  "security@example.com",
		PolicyURL:     "https://example.com/policies/ai-protection",
		EffectiveDate: now.Format("2006-01-02"),
	})
	if err != nil {
		return
	}
	for rel, content := range bundle.Files {
		switch rel {
		case "robots.txt", ".well-known/ai.txt", ".well-known/ai.json", ".well-known/tdmrep.json":
			files[publicPrefix+rel] = content
		case ".aiignore":
			files[".aiignore"] = content
		}
	}
}
