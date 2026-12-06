package codegen

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/protection"
	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
)

// ScaffoldMode chooses between official Composer Laravel 13 scaffolding and offline blueprint generation.
type ScaffoldMode string

const (
	// ScaffoldModeOfficialComposer invokes allowlisted `composer create-project laravel/laravel`
	// via explicit argument arrays and overlays WALLPHP's modular domain layers and tests.
	ScaffoldModeOfficialComposer ScaffoldMode = "official_composer"

	// ScaffoldModeBlueprint generates a deterministic, zero-network Laravel 13 directory layout
	// suitable for air-gapped workstations, fast unit tests, and offline verification.
	ScaffoldModeBlueprint ScaffoldMode = "blueprint"
)

// IsValidScaffoldMode reports whether m is a supported Laravel scaffold mode.
func IsValidScaffoldMode(m ScaffoldMode) bool {
	return m == ScaffoldModeOfficialComposer || m == ScaffoldModeBlueprint
}

// LayerProfile selects the architecture depth (minimal, standard, or 14-layer enterprise).
type LayerProfile string

const (
	LayerProfileMinimal    LayerProfile = "minimal"
	LayerProfileStandard   LayerProfile = "standard"
	LayerProfileEnterprise LayerProfile = "enterprise"
)

// IsValidLayerProfile reports whether p is a supported layer profile.
func IsValidLayerProfile(p LayerProfile) bool {
	return p == LayerProfileMinimal || p == LayerProfileStandard || p == LayerProfileEnterprise
}

// QualityLabel captures the honest progressive verification stage from docs/02-code-generation/CODE-GENERATION.md.
// Generated output is never automatically labeled "100% production-ready".
type QualityLabel string

const (
	QualityPlanned             QualityLabel = "Planned"
	QualityScaffolded          QualityLabel = "Scaffolded"
	QualityBuildable           QualityLabel = "Buildable"
	QualityTested              QualityLabel = "Tested"
	QualitySecurityReviewed    QualityLabel = "Security-reviewed"
	QualityDeploymentValidated QualityLabel = "Deployment-validated"
)

const (
	// DefaultLaravelConstraint targets official Laravel 13.x (PHP 8.3–8.5, released March 17, 2026).
	DefaultLaravelConstraint = "^13.0"
	// DefaultPHPConstraint matches Laravel 13 minimum PHP 8.3 through PHP 8.5 support.
	DefaultPHPConstraint = "^8.3"

	// HonestQualityNotice is attached to every generation and validation result per AGENTS.md.
	HonestQualityNotice = "Generated code is a template output, not proof of correctness or 100% production readiness. Quality labels advance only when real Composer, PHP syntax, framework boot, migration, test, security audit, and live execution gates pass on the target platform."

	// HonestProtectionBoundaryNotice explains WALLPHP Native WPHP02 binary bytecode vs WALLPHP-ENV-V1.
	HonestProtectionBoundaryNotice = "WALLPHP Native Engine (WPHP02/WPHPBC02) precompiles PHP into encrypted, Ed25519-signed binary Zend AST-bytecode executed in RAM via wallphp_loader.so with zero PHP source text on disk or in RAM and zero third-party licenses; WALLPHP-ENV-V1 provides a zero-extension fallback for restricted shared hosts. Neither mechanism can stop a privileged root host administrator inspecting live process memory."
)

var (
	// ErrInvalidSpec indicates malformed or unsafe generation inputs.
	ErrInvalidSpec = errors.New("codegen: invalid laravel specification")
	// ErrUnsafeOutputDir indicates the destination path is unsafe, symlinked, or non-empty.
	ErrUnsafeOutputDir = errors.New("codegen: unsafe or non-empty output directory")
	// ErrToolUnavailable indicates an allowlisted external tool (composer or php) is missing or invalid.
	ErrToolUnavailable = errors.New("codegen: required toolchain binary unavailable")
	// ErrGateFailed indicates one or more native quality/security/protection gates failed.
	ErrGateFailed = errors.New("codegen: laravel verification gate failed")

	rePackageSegment = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]{0,38}[a-z0-9])?$`)
	reEntityName     = regexp.MustCompile(`^[A-Z][A-Za-z0-9]{1,39}$`)
	reVersionRange   = regexp.MustCompile(`^[0-9A-Za-z.^~>=<|*,\- ]{1,32}$`)
	reAllowedPHP     = regexp.MustCompile(`(?i)^php([0-9]+(\.[0-9]+)?)?(-cli)?(\.exe)?$`)
	reAllowedComp    = regexp.MustCompile(`(?i)^composer(\.phar|\.bat|\.cmd|\.exe)?$`)
)

// LaravelRequiredExtensions lists the 13 official Laravel 13 PHP extensions verified on laravel.com/php/docs/deployment.
var LaravelRequiredExtensions = []string{
	"ctype",
	"curl",
	"dom",
	"fileinfo",
	"filter",
	"hash",
	"mbstring",
	"openssl",
	"pcre",
	"pdo",
	"session",
	"tokenizer",
	"xml",
}

// LaravelExtraRuntimeExtensions lists extensions additionally needed for SQLite local tests and WALLPHP-ENV-V1.
var LaravelExtraRuntimeExtensions = []string{
	"pdo_sqlite",
	"sodium",
}

// LaravelSpec defines validated inputs for planning and generating a Laravel 13 project.
type LaravelSpec struct {
	AppName             string       `json:"app_name"`
	VendorName          string       `json:"vendor_name"`
	PackageSlug         string       `json:"package_slug"`
	DomainEntity        string       `json:"domain_entity"`
	PHPConstraint       string       `json:"php_constraint"`
	LaravelConstraint   string       `json:"laravel_constraint"`
	ScaffoldMode        ScaffoldMode `json:"scaffold_mode"`
	LayerProfile        LayerProfile `json:"layer_profile"`
	IncludeAPI          bool         `json:"include_api"`
	IncludeAuthPolicies bool         `json:"include_auth_policies"`
	IncludeQueuesEvents bool         `json:"include_queues_events"`
	IncludeAIDirectives bool         `json:"include_ai_directives"`
	IncludeNginxConfig  bool         `json:"include_nginx_config"`
	OutputDir           string       `json:"output_dir"`
	PHPBinary           string       `json:"php_binary,omitempty"`
	ComposerBinary      string       `json:"composer_binary,omitempty"`
}

// DefaultLaravelSpec returns a hardened default Laravel 13 enterprise-ready blueprint spec.
func DefaultLaravelSpec(outputDir string) LaravelSpec {
	return LaravelSpec{
		AppName:             "WALLPHP Commerce Vault",
		VendorName:          "wallphp",
		PackageSlug:         "commerce-vault",
		DomainEntity:        "LicenseOrder",
		PHPConstraint:       DefaultPHPConstraint,
		LaravelConstraint:   DefaultLaravelConstraint,
		ScaffoldMode:        ScaffoldModeBlueprint,
		LayerProfile:        LayerProfileEnterprise,
		IncludeAPI:          true,
		IncludeAuthPolicies: true,
		IncludeQueuesEvents: true,
		IncludeAIDirectives: true,
		IncludeNginxConfig:  true,
		OutputDir:           outputDir,
	}
}

// Normalize fills safe defaults on empty optional fields without weakening validation.
func (s LaravelSpec) Normalize() LaravelSpec {
	out := s
	out.AppName = strings.TrimSpace(out.AppName)
	if out.AppName == "" {
		out.AppName = "WALLPHP Laravel App"
	}
	out.VendorName = strings.ToLower(strings.TrimSpace(out.VendorName))
	if out.VendorName == "" {
		out.VendorName = "wallphp"
	}
	out.PackageSlug = strings.ToLower(strings.TrimSpace(out.PackageSlug))
	if out.PackageSlug == "" {
		out.PackageSlug = "laravel-app"
	}
	out.DomainEntity = strings.TrimSpace(out.DomainEntity)
	if out.DomainEntity == "" {
		out.DomainEntity = "LicenseOrder"
	}
	out.PHPConstraint = strings.TrimSpace(out.PHPConstraint)
	if out.PHPConstraint == "" {
		out.PHPConstraint = DefaultPHPConstraint
	}
	out.LaravelConstraint = strings.TrimSpace(out.LaravelConstraint)
	if out.LaravelConstraint == "" {
		out.LaravelConstraint = DefaultLaravelConstraint
	}
	if out.ScaffoldMode == "" {
		out.ScaffoldMode = ScaffoldModeBlueprint
	}
	if out.LayerProfile == "" {
		out.LayerProfile = LayerProfileStandard
	}
	out.OutputDir = strings.TrimSpace(out.OutputDir)
	out.PHPBinary = strings.TrimSpace(out.PHPBinary)
	out.ComposerBinary = strings.TrimSpace(out.ComposerBinary)
	return out
}

// Validate enforces strict input sanitization against traversal, injection, and invalid identifiers.
func (s LaravelSpec) Validate() error {
	n := s.Normalize()
	if strings.ContainsRune(n.AppName, '\x00') || len(n.AppName) > 80 {
		return fmt.Errorf("%w: app_name must be 1..80 printable characters without NUL bytes", ErrInvalidSpec)
	}
	if strings.ContainsAny(n.AppName, "\r\n`$") {
		return fmt.Errorf("%w: app_name contains forbidden control or shell-like characters", ErrInvalidSpec)
	}
	if !rePackageSegment.MatchString(n.VendorName) {
		return fmt.Errorf("%w: vendor_name %q must match composer lowercase slug rules", ErrInvalidSpec, n.VendorName)
	}
	if !rePackageSegment.MatchString(n.PackageSlug) {
		return fmt.Errorf("%w: package_slug %q must match composer lowercase slug rules", ErrInvalidSpec, n.PackageSlug)
	}
	if !reEntityName.MatchString(n.DomainEntity) {
		return fmt.Errorf("%w: domain_entity %q must be PascalCase alphanumeric (2..40 chars)", ErrInvalidSpec, n.DomainEntity)
	}
	if isReservedPHPClassName(n.DomainEntity) {
		return fmt.Errorf("%w: domain_entity %q is a reserved PHP keyword", ErrInvalidSpec, n.DomainEntity)
	}
	if !reVersionRange.MatchString(n.PHPConstraint) {
		return fmt.Errorf("%w: invalid php_constraint %q", ErrInvalidSpec, n.PHPConstraint)
	}
	if !reVersionRange.MatchString(n.LaravelConstraint) {
		return fmt.Errorf("%w: invalid laravel_constraint %q", ErrInvalidSpec, n.LaravelConstraint)
	}
	if !IsValidScaffoldMode(n.ScaffoldMode) {
		return fmt.Errorf("%w: unsupported scaffold_mode %q", ErrInvalidSpec, n.ScaffoldMode)
	}
	if !IsValidLayerProfile(n.LayerProfile) {
		return fmt.Errorf("%w: unsupported layer_profile %q", ErrInvalidSpec, n.LayerProfile)
	}
	if n.OutputDir != "" {
		if err := validateSafePathInput(n.OutputDir); err != nil {
			return fmt.Errorf("%w: output_dir: %v", ErrInvalidSpec, err)
		}
	}
	return nil
}

func validateSafePathInput(raw string) error {
	if strings.ContainsRune(raw, '\x00') {
		return errors.New("path contains NUL byte")
	}
	cleaned := filepath.ToSlash(raw)
	for _, seg := range strings.Split(cleaned, "/") {
		if seg == ".." {
			return errors.New("path traversal ('..') is forbidden")
		}
	}
	return nil
}

func isReservedPHPClassName(name string) bool {
	switch strings.ToLower(name) {
	case "abstract", "and", "array", "as", "break", "callable", "case", "catch", "class",
		"clone", "const", "continue", "declare", "default", "do", "echo", "else", "elseif",
		"empty", "enddeclare", "endfor", "endforeach", "endif", "endswitch", "endwhile",
		"enum", "eval", "exit", "extends", "false", "final", "finally", "fn", "for",
		"foreach", "function", "global", "goto", "if", "implements", "include", "instanceof",
		"insteadof", "interface", "isset", "list", "match", "namespace", "new", "null", "or",
		"print", "private", "protected", "public", "readonly", "require", "return", "self",
		"static", "switch", "throw", "trait", "true", "try", "unset", "use", "var", "while",
		"xor", "yield", "parent", "int", "float", "bool", "string", "void", "never", "mixed",
		"object", "iterable", "resource", "numeric":
		return true
	default:
		return false
	}
}

// PlannedFile describes a single file that WALLPHP will create or overlay.
type PlannedFile struct {
	RelPath               string `json:"rel_path"`
	Layer                 string `json:"layer"`
	ProtectionDisposition string `json:"protection_disposition"`
	Purpose               string `json:"purpose"`
}

// LayerSummary justifies each logical layer included in the generation plan.
type LayerSummary struct {
	Number    int    `json:"number"`
	Name      string `json:"name"`
	Included  bool   `json:"included"`
	Rationale string `json:"rationale"`
	FileCount int    `json:"file_count"`
}

// ExtensionCheck records whether a required PHP extension was detected on PHP CLI.
type ExtensionCheck struct {
	Name     string `json:"name"`
	Required bool   `json:"required"`
	Category string `json:"category"` // "laravel13" | "sqlite_tests" | "wallphp_envelope"
	Present  bool   `json:"present"`
}

// GenerationPlan is the strictly read-only dry-run plan produced before writing files.
type GenerationPlan struct {
	PlannedAt            time.Time        `json:"planned_at"`
	Spec                 LaravelSpec      `json:"spec"`
	ComposerPackageName  string           `json:"composer_package_name"`
	QualityLabel         QualityLabel     `json:"quality_label"`
	PHPCLIVersion        string           `json:"php_cli_version"`
	PHPCompatible        bool             `json:"php_compatible"`
	ComposerAvailable    bool             `json:"composer_available"`
	ComposerVersion      string           `json:"composer_version,omitempty"`
	AllLaravel13ExtsOK   bool             `json:"all_laravel13_exts_ok"`
	ExtensionChecks      []ExtensionCheck `json:"extension_checks"`
	Layers               []LayerSummary   `json:"layers"`
	PlannedFiles         []PlannedFile    `json:"planned_files"`
	ProtectedTargetCount int              `json:"protected_target_count"`
	ReadableTargetCount  int              `json:"readable_target_count"`
	Warnings             []string         `json:"warnings,omitempty"`
	HonestQualityNotice  string           `json:"honest_quality_notice"`
}

// SecurityFinding represents a single read-only finding from Laravel Security Guard (LSG-001..LSG-012)
// or WALLPHP Anti-Nulling (AN-001..AN-006).
type SecurityFinding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"` // "error" | "warning" | "info"
	Category    string `json:"category"`
	RelPath     string `json:"rel_path"`
	Line        int    `json:"line,omitempty"`
	Title       string `json:"title"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation"`
}

// SecurityAuditReport summarizes read-only Laravel Security Guard + Anti-Nulling analysis.
type SecurityAuditReport struct {
	AuditedAt           time.Time         `json:"audited_at"`
	TargetDir           string            `json:"target_dir"`
	Passed              bool              `json:"passed"`
	Score               int               `json:"score"` // 0..100 deterministic posture score
	FilesScanned        int               `json:"files_scanned"`
	ErrorCount          int               `json:"error_count"`
	WarningCount        int               `json:"warning_count"`
	RulesEvaluated      []string          `json:"rules_evaluated"`
	Findings            []SecurityFinding `json:"findings"`
	AIDirectivesPresent bool              `json:"ai_directives_present"`
	HonestLimitsNotice  string            `json:"honest_limits_notice"`
}

// GenerationResult captures the full output of GenerateLaravelProject.
type GenerationResult struct {
	GeneratedAt          time.Time           `json:"generated_at"`
	Plan                 GenerationPlan      `json:"plan"`
	OutputDir            string              `json:"output_dir"`
	ScaffoldModeUsed     ScaffoldMode        `json:"scaffold_mode_used"`
	LaravelVersion       string              `json:"laravel_version"`
	QualityLabel         QualityLabel        `json:"quality_label"`
	FilesWritten         []string            `json:"files_written"`
	ProjectTreeSHA256    string              `json:"project_tree_sha256"`
	AIDirectivesAttached bool                `json:"ai_directives_attached"`
	SecurityAudit        SecurityAuditReport `json:"security_audit"`
	Warnings             []string            `json:"warnings,omitempty"`
	HonestQualityNotice  string              `json:"honest_quality_notice"`
}

// GateStepResult records one executed verification command with exact bounded output.
type GateStepResult struct {
	Name       string `json:"name"`
	Command    string `json:"command"`
	Executed   bool   `json:"executed"`
	Passed     bool   `json:"passed"`
	Skipped    bool   `json:"skipped,omitempty"`
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
	Summary    string `json:"summary"`
	Output     string `json:"output,omitempty"`
}

// NativeGateRequest configures RunNativeLaravelGates.
type NativeGateRequest struct {
	ProjectDir         string        `json:"project_dir"`
	PHPBinary          string        `json:"php_binary,omitempty"`
	ComposerBinary     string        `json:"composer_binary,omitempty"`
	RunComposerAudit   bool          `json:"run_composer_audit"`
	RunArtisanGates    bool          `json:"run_artisan_gates"`
	CommandTimeout     time.Duration `json:"command_timeout,omitempty"`
	MaxOutputPerStepKB int           `json:"max_output_per_step_kb,omitempty"`
}

// NativeGateReport aggregates all native Laravel/PHP verification step results.
type NativeGateReport struct {
	RanAt              time.Time           `json:"ran_at"`
	ProjectDir         string              `json:"project_dir"`
	HostOS             string              `json:"host_os"`
	HostArch           string              `json:"host_arch"`
	PHPVersion         string              `json:"php_version"`
	LaravelVersion     string              `json:"laravel_version"`
	VendorInstalled    bool                `json:"vendor_installed"`
	Passed             bool                `json:"passed"`
	QualityLabel       QualityLabel        `json:"quality_label"`
	Steps              []GateStepResult    `json:"steps"`
	SecurityAudit      SecurityAuditReport `json:"security_audit"`
	Warnings           []string            `json:"warnings,omitempty"`
	HonestQualityCheck string              `json:"honest_quality_check"`
}

// LiveLaravelValidationRequest configures end-to-end protection and live execution of a generated Laravel app.
type LiveLaravelValidationRequest struct {
	ProjectDir       string        `json:"project_dir"`
	ProtectedOutDir  string        `json:"protected_out_dir"`
	ProductID        string        `json:"product_id,omitempty"`
	PHPBinary        string        `json:"php_binary,omitempty"`
	ComposerBinary   string        `json:"composer_binary,omitempty"`
	RunNativeGates   bool          `json:"run_native_gates"`
	RunComposerAudit bool          `json:"run_composer_audit"`
	TestHTTP         bool          `json:"test_http"`
	Timeout          time.Duration `json:"timeout,omitempty"`
}

// LiveLaravelHTTPProbe records a single HTTP endpoint verification against the live protected Laravel app.
type LiveLaravelHTTPProbe struct {
	Path               string            `json:"path"`
	Method             string            `json:"method"`
	Passed             bool              `json:"passed"`
	StatusCode         int               `json:"status_code"`
	BodyPreview        string            `json:"body_preview"`
	SecurityHeadersOK  bool              `json:"security_headers_ok"`
	AIDirectiveHeaders bool              `json:"ai_directive_headers"`
	Headers            map[string]string `json:"headers,omitempty"`
	DurationMS         int64             `json:"duration_ms"`
	Error              string            `json:"error,omitempty"`
}

// LiveLaravelValidationReport combines native Laravel gates, WALLPHP protection build,
// live protected Laravel CLI/Artisan & HTTP probes, and 4/4 fail-closed anti-tamper evidence.
type LiveLaravelValidationReport struct {
	ValidatedAt                 time.Time                      `json:"validated_at"`
	HostOS                      string                         `json:"host_os"`
	HostArch                    string                         `json:"host_arch"`
	PHPVersion                  string                         `json:"php_version"`
	LaravelVersion              string                         `json:"laravel_version"`
	ScaffoldMode                ScaffoldMode                   `json:"scaffold_mode"`
	VendorInstalled             bool                           `json:"vendor_installed"`
	QualityLabel                QualityLabel                   `json:"quality_label"`
	Passed                      bool                           `json:"passed"`
	NativeGates                 NativeGateReport               `json:"native_gates"`
	ProtectionBuild             *protection.BuildResult        `json:"protection_build,omitempty"`
	SourceUnchanged             bool                           `json:"source_unchanged"`
	ZeroPlaintextPass           bool                           `json:"zero_plaintext_pass"`
	ManifestVerified            bool                           `json:"manifest_verified"`
	ProtectedBusinessFiles      []string                       `json:"protected_business_files"`
	PreservedLaravelEntrypoints []string                       `json:"preserved_laravel_entrypoints"`
	ProtectedCLISteps           []GateStepResult               `json:"protected_cli_steps"`
	ProtectedHTTPProbes         []LiveLaravelHTTPProbe         `json:"protected_http_probes"`
	TamperChecks                []protection.TamperTestResult  `json:"tamper_checks"`
	AllTamperChecksPassed       bool                           `json:"all_tamper_checks_passed"`
	StrictRuntimeRejectedXdebug bool                           `json:"strict_runtime_rejected_xdebug,omitempty"`
	RuntimeFingerprint          *runtimephp.RuntimeFingerprint `json:"runtime_fingerprint,omitempty"`
	Warnings                    []string                       `json:"warnings,omitempty"`
	HonestQualityNotice         string                         `json:"honest_quality_notice"`
	HonestProtectionBoundary    string                         `json:"honest_protection_boundary"`
}
