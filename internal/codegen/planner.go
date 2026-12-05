package codegen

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
	"unicode"

	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
)

const (
	defaultToolTimeout        = 15 * time.Second
	defaultCommandMaxOutBytes = 512 * 1024 // 512 KiB bounded command output
)

// PlanLaravelProject performs a strictly read-only dry-run generation plan,
// inspecting PHP CLI compatibility (PHP 8.3–8.5), the 13 required Laravel 13 extensions,
// Composer availability, layer justifications, and Laravel-safe protection dispositions.
func PlanLaravelProject(ctx context.Context, spec LaravelSpec) (GenerationPlan, error) {
	return PlanLaravelProjectWithClock(ctx, spec, clock.SystemClock{})
}

// PlanLaravelProjectWithClock allows deterministic timestamps in tests.
func PlanLaravelProjectWithClock(ctx context.Context, spec LaravelSpec, clk clock.Clock) (GenerationPlan, error) {
	if clk == nil {
		clk = clock.SystemClock{}
	}
	norm := spec.Normalize()
	if err := norm.Validate(); err != nil {
		return GenerationPlan{}, err
	}

	plan := GenerationPlan{
		PlannedAt:           clk.Now().UTC(),
		Spec:                norm,
		ComposerPackageName: norm.VendorName + "/" + norm.PackageSlug,
		QualityLabel:        QualityPlanned,
		HonestQualityNotice: HonestQualityNotice,
	}

	// Inspect local PHP CLI read-only without mutating anything.
	loadedSet := map[string]bool{}
	phpBin := ResolvePHPBinary(norm.PHPBinary)
	if phpBin != "" {
		ins := runtimephp.NewInspector(runtimephp.WithClock(clk))
		fp, err := ins.Inspect(ctx, phpBin)
		if err != nil {
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("PHP CLI preflight could not inspect %q: %v", phpBin, err))
		} else {
			plan.PHPCLIVersion = fp.CLI.Version
			plan.PHPCompatible = fp.CLI.VersionID >= 80300
			if !plan.PHPCompatible {
				plan.Warnings = append(plan.Warnings, fmt.Sprintf("Laravel 13 requires PHP >= 8.3; detected PHP %s", fp.CLI.Version))
			}
			for _, mod := range fp.CLI.LoadedModules {
				loadedSet[strings.ToLower(strings.TrimSpace(mod))] = true
			}
			for _, w := range fp.Warnings {
				plan.Warnings = append(plan.Warnings, w)
			}
		}
	} else {
		plan.Warnings = append(plan.Warnings, "PHP CLI binary not found on PATH; runtime boot and live tests require PHP 8.3–8.5")
	}

	allLaravelOK := len(loadedSet) > 0
	for _, ext := range LaravelRequiredExtensions {
		present := loadedSet[strings.ToLower(ext)]
		if !present {
			allLaravelOK = false
		}
		plan.ExtensionChecks = append(plan.ExtensionChecks, ExtensionCheck{
			Name:     ext,
			Required: true,
			Category: "laravel13",
			Present:  present,
		})
	}
	for _, ext := range LaravelExtraRuntimeExtensions {
		cat := "sqlite_tests"
		if ext == "sodium" {
			cat = "wallphp_envelope"
		}
		plan.ExtensionChecks = append(plan.ExtensionChecks, ExtensionCheck{
			Name:     ext,
			Required: false,
			Category: cat,
			Present:  loadedSet[strings.ToLower(ext)],
		})
	}
	plan.AllLaravel13ExtsOK = allLaravelOK

	// Inspect Composer availability read-only.
	if compBin, err := ResolveComposerBinary(norm.ComposerBinary); err == nil {
		verOut, verErr := runBoundedCommand(ctx, "", compBin, []string{"--version", "--no-ansi"}, nil, 8*time.Second, 32*1024)
		if verErr == nil && verOut.ExitCode == 0 {
			firstLine := strings.TrimSpace(strings.Split(string(verOut.Stdout), "\n")[0])
			plan.ComposerAvailable = true
			plan.ComposerVersion = firstLine
		} else {
			plan.Warnings = append(plan.Warnings, "Composer binary found but version probe failed")
		}
	} else if norm.ScaffoldMode == ScaffoldModeOfficialComposer {
		plan.Warnings = append(plan.Warnings, "Composer is not available on PATH; official_composer mode requires Composer 2.x")
	}

	// Build planned file inventory and 14-layer architectural rationale.
	plannedFiles, layers := buildLaravelFilePlan(norm)
	plan.PlannedFiles = plannedFiles
	plan.Layers = layers
	for _, f := range plannedFiles {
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

	return plan, nil
}

func buildLaravelFilePlan(spec LaravelSpec) ([]PlannedFile, []LayerSummary) {
	entity := spec.DomainEntity
	table := PluralSnakeCase(entity)
	includeStandard := spec.LayerProfile == LayerProfileStandard || spec.LayerProfile == LayerProfileEnterprise
	includeEnterprise := spec.LayerProfile == LayerProfileEnterprise

	files := make([]PlannedFile, 0, 40)
	add := func(relPath, layer, disp, purpose string) {
		files = append(files, PlannedFile{
			RelPath:               relPath,
			Layer:                 layer,
			ProtectionDisposition: disp,
			Purpose:               purpose,
		})
	}

	// Core Laravel 13 skeleton & cross-cutting boot files (always intentionally_readable).
	add("composer.json", "Cross-Cutting Config & Packaging", "intentionally_readable", "Laravel 13 (^13.0) & PHP (^8.3) dependency manifest with PSR-4 autoloading")
	add("artisan", "Cross-Cutting Config & Packaging", "intentionally_readable", "Laravel CLI console entrypoint (kept readable for framework boot)")
	add("public/index.php", "Presentation & Entrypoint", "intentionally_readable", "Sole public HTTP front controller (Laravel 13 document root)")
	add("bootstrap/app.php", "Routing & Bootstrap", "intentionally_readable", "Laravel 13 slim application configuration (routing, middleware, /up health)")
	add("bootstrap/providers.php", "Cross-Cutting Config & Packaging", "intentionally_readable", "Laravel 13 service provider registry")
	add("config/app.php", "Cross-Cutting Config & Packaging", "intentionally_readable", "Application config reading env() strictly inside config/ for config:cache safety")
	add("config/security.php", "Cross-Cutting Config & Packaging", "intentionally_readable", "Security headers and AI opt-out header configuration")
	add("routes/web.php", "Routing & API", "intentionally_readable", "Web routes with CSRF/session boundary")
	add("routes/console.php", "Routing & API", "intentionally_readable", "Artisan console command and schedule definitions")
	add("resources/views/welcome.blade.php", "Presentation & Entrypoint", "intentionally_readable", "Escaped Blade landing view (zero raw unescaped sinks)")
	add(".env.example", "Cross-Cutting Config & Packaging", "intentionally_readable", "Placeholder-only environment template (never real secrets or APP_KEY)")
	add("DEPLOYMENT.md", "Cross-Cutting Config & Packaging", "intentionally_readable", "Laravel 13 deployment & WALLPHP protection runbook")
	add(".github/workflows/laravel-ci.yml", "Cross-Cutting Config & Packaging", "intentionally_readable", "CI pipeline running composer validate, php -l, artisan migrate/cache/test, and composer audit")

	if spec.IncludeAPI {
		add("routes/api.php", "Routing & API", "intentionally_readable", "Stateless versioned JSON API routes (/api/health, /api/orders/quote, CRUD)")
	}
	if spec.IncludeNginxConfig {
		add("deploy/nginx.conf", "Cross-Cutting Config & Packaging", "intentionally_readable", "Hardened Nginx vhost (public/ root, security headers, dotfile deny preserving /.well-known/)")
	}

	// Middleware layer
	add("app/Http/Middleware/SecurityHeadersMiddleware.php", "Middleware", "protected", "Enforces X-Frame-Options, nosniff, Referrer-Policy, and IETF AIPREF Content-Usage headers")

	// Controllers & Validation
	add("app/Http/Controllers/Controller.php", "Presentation & Entrypoint", "protected", "Base abstract controller")
	add("app/Http/Controllers/Api/HealthController.php", "Routing & API", "protected", "Structured health & runtime posture endpoint")
	add("app/Http/Controllers/Api/"+entity+"Controller.php", "Presentation & Entrypoint", "protected", "REST controller delegating to validated FormRequest & protected services")
	add("app/Http/Requests/Store"+entity+"Request.php", "Validation & DTO", "protected", "Strict Laravel FormRequest validation rules")

	// Application Use Cases & Proprietary Domain Logic (primary encryption targets)
	add("app/Domain/"+entity+"PolicyEngine.php", "Domain Entities & Policies", "protected", "Proprietary tier/seat eligibility & policy rules (AES-256-GCM+Ed25519 target)")
	add("app/Services/"+entity+"PricingService.php", "Application Use Cases", "protected", "Proprietary pricing calculation & signed quote fingerprint service (encryption target)")
	add("app/Providers/AppServiceProvider.php", "Cross-Cutting Config & Packaging", "protected", "IoC container bindings connecting repositories and protected services")

	// Persistence & Models
	add("app/Models/"+entity+".php", "Persistence Adapters", "protected", "Eloquent model with explicit $fillable allowlist and typed casts (zero $guarded=[])")
	add("database/migrations/2026_12_05_000001_create_"+table+"_table.php", "Persistence Adapters", "intentionally_readable", "Reversible SQLite/MySQL migration (kept readable for artisan migrate)")

	if spec.IncludeAuthPolicies && includeStandard {
		add("app/Policies/"+entity+"Policy.php", "Domain Services & Policies", "protected", "Authorization policy enforcing tenant ownership and seat caps")
	}
	if includeEnterprise {
		add("app/Repositories/"+entity+"RepositoryInterface.php", "Repository Interfaces", "protected", "Inward repository contract decoupling domain from Eloquent")
		add("app/Repositories/Eloquent"+entity+"Repository.php", "Persistence Adapters", "protected", "Parameterized Eloquent persistence adapter implementing repository contract")
	}
	if spec.IncludeQueuesEvents && includeStandard {
		add("app/Events/"+entity+"Quoted.php", "Events & Listeners", "protected", "Immutable domain event emitted when a quote is verified")
		add("app/Jobs/Audit"+entity+"Job.php", "Jobs & Queues", "protected", "Queueable audit job with bounded retry & backoff")
	}

	// Tests (excluded from protected deployment ZIP by DefaultLaravelPolicy)
	add("tests/Feature/"+entity+"ApiTest.php", "Cross-Cutting Config & Packaging", "excluded", "PHPUnit/Laravel feature tests covering health, quote, persistence, and security headers")
	if spec.ScaffoldMode == ScaffoldModeBlueprint {
		add("tests/smoke_bootstrap.php", "Cross-Cutting Config & Packaging", "excluded", "Offline PSR-4 & SQLite PDO smoke runner for air-gapped environments without vendor/")
	}

	// AI Opt-Out Static Directives
	if spec.IncludeAIDirectives {
		add("public/robots.txt", "Cross-Cutting Config & Packaging", "intentionally_readable", "Unified IETF AIPREF __usage_ai-training + named AI crawler Disallow directives")
		add("public/.well-known/ai.txt", "Cross-Cutting Config & Packaging", "intentionally_readable", "Machine-readable AI opt-out declaration (draft-car-ai-txt-wellknown-00)")
		add("public/.well-known/ai.json", "Cross-Cutting Config & Packaging", "intentionally_readable", "JSON AI usage prohibition metadata")
		add("public/.well-known/tdmrep.json", "Cross-Cutting Config & Packaging", "intentionally_readable", "W3C TDM Reservation Protocol (EU Directive 2019/790 Art. 4(3))")
		add(".aiignore", "Cross-Cutting Config & Packaging", "excluded", "Repository AI assistant ignore directive")
	}

	// Compute per-layer file counts and build the 14 logical layer summaries.
	countByLayer := map[string]int{}
	for _, f := range files {
		countByLayer[f.Layer]++
	}

	layers := []LayerSummary{
		{Number: 1, Name: "Presentation & Entrypoint", Included: true, Rationale: "public/index.php front controller, escaped Blade view, and REST controllers", FileCount: countByLayer["Presentation & Entrypoint"]},
		{Number: 2, Name: "Routing & API", Included: true, Rationale: "Slim Laravel 13 bootstrap/app.php routing plus web, console, and stateless /api routes", FileCount: countByLayer["Routing & API"] + countByLayer["Routing & Bootstrap"]},
		{Number: 3, Name: "Middleware", Included: true, Rationale: "Mandatory security headers (SAMEORIGIN, nosniff) and IETF AIPREF Content-Usage headers", FileCount: countByLayer["Middleware"]},
		{Number: 4, Name: "Validation & DTO", Included: true, Rationale: "Strict FormRequest input validation before domain or persistence execution", FileCount: countByLayer["Validation & DTO"]},
		{Number: 5, Name: "Application Use Cases", Included: true, Rationale: "Proprietary pricing/quoting service decoupled from HTTP transport and safe for encryption", FileCount: countByLayer["Application Use Cases"]},
		{Number: 6, Name: "Domain Entities & Policies", Included: true, Rationale: "Pure PHP domain policy engine with deterministic calculations and zero framework coupling", FileCount: countByLayer["Domain Entities & Policies"]},
		{Number: 7, Name: "Domain Services & Policies", Included: spec.IncludeAuthPolicies && includeStandard, Rationale: "Explicit Laravel authorization policy enforcing seat and ownership invariants", FileCount: countByLayer["Domain Services & Policies"]},
		{Number: 8, Name: "Repository Interfaces", Included: includeEnterprise, Rationale: "Enterprise inward-pointing persistence interface (omitted in minimal/standard profiles to avoid empty abstractions)", FileCount: countByLayer["Repository Interfaces"]},
		{Number: 9, Name: "Persistence Adapters", Included: true, Rationale: "Explicit-$fillable Eloquent model, reversible SQLite/MySQL migration, and optional repository adapter", FileCount: countByLayer["Persistence Adapters"]},
		{Number: 10, Name: "External Integrations", Included: false, Rationale: "Omitted until a concrete payment/webhook provider is configured (zero empty abstractions)", FileCount: 0},
		{Number: 11, Name: "Events & Listeners", Included: spec.IncludeQueuesEvents && includeStandard, Rationale: "Immutable domain event dispatched on validated quote generation", FileCount: countByLayer["Events & Listeners"]},
		{Number: 12, Name: "Jobs & Queues", Included: spec.IncludeQueuesEvents && includeStandard, Rationale: "Bounded async audit job ready for Laravel queue workers", FileCount: countByLayer["Jobs & Queues"]},
		{Number: 13, Name: "Cache, Files & Search", Included: false, Rationale: "Uses Laravel 13 default config/route/view cache without extra search infrastructure", FileCount: 0},
		{Number: 14, Name: "Cross-Cutting Config & Packaging", Included: true, Rationale: "Composer manifest, config/security.php, AI opt-out static pack, Nginx config, CI workflow, and feature tests", FileCount: countByLayer["Cross-Cutting Config & Packaging"]},
	}

	return files, layers
}

// SnakeCase converts PascalCase/camelCase identifiers into lowercase snake_case.
func SnakeCase(s string) string {
	var b strings.Builder
	runes := []rune(s)
	for i, r := range runes {
		if unicode.IsUpper(r) {
			if i > 0 && (unicode.IsLower(runes[i-1]) || (i+1 < len(runes) && unicode.IsLower(runes[i+1]))) {
				b.WriteByte('_')
			}
			b.WriteRune(unicode.ToLower(r))
		} else {
			b.WriteRune(unicode.ToLower(r))
		}
	}
	return b.String()
}

// PluralSnakeCase returns a deterministic English table plural for a PascalCase entity name.
func PluralSnakeCase(s string) string {
	snake := SnakeCase(s)
	if strings.HasSuffix(snake, "y") && len(snake) > 1 {
		prev := snake[len(snake)-2]
		if !strings.ContainsRune("aeiou", rune(prev)) {
			return snake[:len(snake)-1] + "ies"
		}
	}
	if strings.HasSuffix(snake, "s") || strings.HasSuffix(snake, "x") || strings.HasSuffix(snake, "ch") || strings.HasSuffix(snake, "sh") {
		return snake + "es"
	}
	return snake + "s"
}

// ResolvePHPBinary returns a validated allowlisted PHP CLI executable path or empty string.
func ResolvePHPBinary(configured string) string {
	candidates := make([]string, 0, 4)
	if trimmed := strings.TrimSpace(configured); trimmed != "" {
		candidates = append(candidates, trimmed)
	}
	candidates = append(candidates, "php", "php8.5", "php8.4", "php8.3")
	for _, c := range candidates {
		if err := validateSafePathInput(c); err != nil {
			continue
		}
		resolved, err := exec.LookPath(c)
		if err != nil {
			continue
		}
		base := filepath.Base(resolved)
		if !reAllowedPHP.MatchString(base) {
			continue
		}
		return resolved
	}
	return ""
}

// ResolveComposerBinary returns a validated allowlisted Composer binary path.
func ResolveComposerBinary(configured string) (string, error) {
	candidates := make([]string, 0, 3)
	if trimmed := strings.TrimSpace(configured); trimmed != "" {
		candidates = append(candidates, trimmed)
	} else {
		candidates = append(candidates, "composer", "composer.phar")
	}
	for _, c := range candidates {
		if err := validateSafePathInput(c); err != nil {
			return "", fmt.Errorf("%w: unsafe composer path %q: %v", ErrToolUnavailable, c, err)
		}
		resolved, err := exec.LookPath(c)
		if err != nil {
			continue
		}
		base := filepath.Base(resolved)
		if !reAllowedComp.MatchString(base) {
			return "", fmt.Errorf("%w: executable %q is not allowlisted as composer", ErrToolUnavailable, base)
		}
		return resolved, nil
	}
	return "", fmt.Errorf("%w: composer executable not found on PATH", ErrToolUnavailable)
}

// CheckOutputDirSafety verifies that outDir is non-empty, free of traversal/NUL bytes,
// not a symlink, and either does not exist yet or is an empty regular directory.
func CheckOutputDirSafety(outDir string) error {
	trimmed := strings.TrimSpace(outDir)
	if trimmed == "" {
		return fmt.Errorf("%w: output directory is required", ErrUnsafeOutputDir)
	}
	if err := validateSafePathInput(trimmed); err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeOutputDir, err)
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return fmt.Errorf("%w: resolve path: %v", ErrUnsafeOutputDir, err)
	}
	info, err := os.Lstat(abs)
	if errors.Is(err, os.ErrNotExist) {
		// Verify nearest existing ancestor is not a symlink pointing unexpectedly, wait:
		// OS temp dirs on macOS/Windows can have system symlinks in /tmp, so check target itself only.
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: inspect output dir: %v", ErrUnsafeOutputDir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: refusing symlinked output directory %q", ErrUnsafeOutputDir, abs)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: output path %q exists and is not a directory", ErrUnsafeOutputDir, abs)
	}
	entries, err := os.ReadDir(abs)
	if err != nil {
		return fmt.Errorf("%w: read output directory: %v", ErrUnsafeOutputDir, err)
	}
	if len(entries) > 0 {
		return fmt.Errorf("%w: refusing to overwrite non-empty directory %q (%d existing entries)", ErrUnsafeOutputDir, abs, len(entries))
	}
	return nil
}

type boundedExecResult struct {
	Stdout          []byte
	Stderr          []byte
	ExitCode        int
	StdoutTruncated bool
	StderrTruncated bool
	DurationMS      int64
}

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	if l.limit <= 0 {
		l.truncated = true
		return origLen, nil
	}
	rem := l.limit - l.buf.Len()
	if rem <= 0 {
		l.truncated = true
		return origLen, nil
	}
	if len(p) > rem {
		l.buf.Write(p[:rem])
		l.truncated = true
		return origLen, nil
	}
	l.buf.Write(p)
	return origLen, nil
}

// runBoundedCommand executes an allowlisted binary strictly with argument arrays (zero shell interpolation),
// bounded stdout/stderr, fixed working directory, explicit environment overrides, and wall-clock timeout.
func runBoundedCommand(
	ctx context.Context,
	workDir string,
	binary string,
	args []string,
	extraEnv map[string]string,
	timeout time.Duration,
	maxOutputBytes int,
) (boundedExecResult, error) {
	if timeout <= 0 {
		timeout = defaultToolTimeout
	}
	if maxOutputBytes <= 0 {
		maxOutputBytes = defaultCommandMaxOutBytes
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, binary, args...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	cmd.Stdin = nil

	// Pass clean baseline env + explicit caller overrides.
	envMap := map[string]string{}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	envMap["COMPOSER_NO_INTERACTION"] = "1"
	for k, v := range extraEnv {
		if v == "" {
			delete(envMap, k)
		} else {
			envMap[k] = v
		}
	}
	envSlice := make([]string, 0, len(envMap))
	for k, v := range envMap {
		envSlice = append(envSlice, k+"="+v)
	}
	cmd.Env = envSlice

	outBuf := &limitedBuffer{limit: maxOutputBytes}
	errBuf := &limitedBuffer{limit: maxOutputBytes}
	cmd.Stdout = io.Writer(outBuf)
	cmd.Stderr = io.Writer(errBuf)

	started := time.Now()
	err := cmd.Run()
	elapsed := time.Since(started).Milliseconds()

	res := boundedExecResult{
		Stdout:          outBuf.buf.Bytes(),
		Stderr:          errBuf.buf.Bytes(),
		StdoutTruncated: outBuf.truncated,
		StderrTruncated: errBuf.truncated,
		DurationMS:      elapsed,
	}
	if err == nil {
		res.ExitCode = 0
		return res, nil
	}

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitCode()
		return res, nil
	}
	res.ExitCode = -1
	return res, err
}
