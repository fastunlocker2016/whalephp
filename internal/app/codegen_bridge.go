package app

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/codegen"
	"github.com/fastunlocker2016/whalephp/internal/protection"
)

const (
	defaultLiveLaravelDemoAppName = "WALLPHP Commerce Vault"
	defaultLiveLaravelDemoEntity  = "LicenseOrder"
)

// PlanLaravelGeneration performs a strictly read-only dry-run plan for a modular Laravel 13 project,
// inspecting host PHP 8.3–8.5 compatibility, the 13 required Laravel 13 extensions, Composer status,
// architectural layers, and Laravel-safe protection dispositions without writing to disk.
func (a *DesktopApp) PlanLaravelGeneration(req LaravelGenerateRequest) (LaravelPlanResponse, error) {
	ctx := a.baseContext()

	outDir := strings.TrimSpace(req.OutputDir)
	if outDir != "" {
		if err := validateNoTraversalOrNUL(outDir); err != nil {
			return LaravelPlanResponse{}, fmt.Errorf("unsafe outputDir: %w", err)
		}
	}

	spec := a.buildLaravelSpec(req, outDir)
	plan, err := codegen.PlanLaravelProjectWithClock(ctx, spec, a.clk)
	if err != nil {
		return LaravelPlanResponse{}, err
	}

	return mapLaravelPlanToDTO(plan), nil
}

// GenerateLaravelApp scaffolds a hardened modular Laravel 13 project into an explicit isolated output
// directory without mutating any existing project source tree, runs the post-generation Laravel
// Security Guard audit, and optionally registers the generated project read-only in SQLite.
func (a *DesktopApp) GenerateLaravelApp(req LaravelGenerateRequest) (LaravelGenerateResponse, error) {
	ctx := a.baseContext()

	outDir := strings.TrimSpace(req.OutputDir)
	if outDir == "" {
		return LaravelGenerateResponse{}, errors.New("outputDir is required: provide an explicit isolated output directory for the generated Laravel 13 project")
	}
	if err := validateNoTraversalOrNUL(outDir); err != nil {
		return LaravelGenerateResponse{}, fmt.Errorf("unsafe outputDir: %w", err)
	}
	if err := a.ensureOutsideAllProjects(outDir); err != nil {
		return LaravelGenerateResponse{}, err
	}

	spec := a.buildLaravelSpec(req, outDir)
	genRes, err := codegen.GenerateLaravelProjectWithClock(ctx, spec, a.clk)
	if err != nil {
		return LaravelGenerateResponse{}, err
	}

	warnings := nonNilStrings(genRes.Warnings)
	var registeredProjectID string
	if req.RegisterProject {
		projName := strings.TrimSpace(req.AppName)
		if projName == "" {
			projName = strings.TrimSpace(genRes.Plan.Spec.PackageSlug)
		}
		if projName == "" {
			projName = filepath.Base(genRes.OutputDir)
		}

		added, addErr := a.AddProject(AddProjectRequest{
			Name:     projName,
			RootPath: genRes.OutputDir,
		})
		if addErr == nil {
			registeredProjectID = added.ID
		} else {
			if existingID := a.findRegisteredProjectIDByPath(genRes.OutputDir); existingID != "" {
				registeredProjectID = existingID
			} else {
				warnings = append(warnings, fmt.Sprintf("generated project could not be auto-registered: %v", addErr))
			}
		}
	}

	filesWritten := nonNilStrings(genRes.FilesWritten)

	return LaravelGenerateResponse{
		GeneratedAt:          genRes.GeneratedAt.UTC().Format(time.RFC3339),
		OutputDir:            genRes.OutputDir,
		ScaffoldModeUsed:     string(genRes.ScaffoldModeUsed),
		LaravelVersion:       genRes.LaravelVersion,
		QualityLabel:         string(genRes.QualityLabel),
		FilesWrittenCount:    len(filesWritten),
		FilesWritten:         filesWritten,
		ProjectTreeSHA256:    genRes.ProjectTreeSHA256,
		AIDirectivesAttached: genRes.AIDirectivesAttached,
		RegisteredProjectID:  registeredProjectID,
		SecurityAudit:        mapLaravelSecurityAuditToDTO(genRes.SecurityAudit),
		Plan:                 mapLaravelPlanToDTO(genRes.Plan),
		Warnings:             warnings,
		HonestQualityNotice:  genRes.HonestQualityNotice,
	}, nil
}

// AuditLaravelSecurity runs a strictly read-only Laravel Security Guard (LSG-001..LSG-012) and
// WALLPHP Anti-Nulling (AN-001..AN-006) audit over targetPath without mutating any files.
func (a *DesktopApp) AuditLaravelSecurity(req LaravelSecurityAuditRequest) (LaravelSecurityAuditResponse, error) {
	ctx := a.baseContext()

	targetPath := strings.TrimSpace(req.TargetPath)
	if targetPath == "" {
		return LaravelSecurityAuditResponse{}, errors.New("targetPath is required")
	}
	if err := validateNoTraversalOrNUL(targetPath); err != nil {
		return LaravelSecurityAuditResponse{}, fmt.Errorf("unsafe targetPath: %w", err)
	}

	rep, err := codegen.AuditLaravelProjectWithClock(ctx, targetPath, a.clk)
	if err != nil {
		return LaravelSecurityAuditResponse{}, err
	}

	return mapLaravelSecurityAuditToDTO(rep), nil
}

// RunLiveLaravelProtectionDemo generates a modular Laravel 13 project inside an isolated ephemeral
// temporary workspace, runs native Laravel/PHP gates + Laravel Security Guard, protects business
// logic with WALLPHP-ENV-V1 (AES-256-GCM + Ed25519 + signed manifest + verified ZIP), executes
// live encrypted CLI/Artisan & optional HTTP probes plus 4/4 fail-closed anti-tamper checks,
// cleans up all temporary files, and returns the exact verification evidence without leaking keys.
func (a *DesktopApp) RunLiveLaravelProtectionDemo(req LiveLaravelDemoRequest) (LiveLaravelDemoResponse, error) {
	ctx := a.baseContext()

	appName := strings.TrimSpace(req.AppName)
	if appName == "" {
		appName = defaultLiveLaravelDemoAppName
	}
	domainEntity := strings.TrimSpace(req.DomainEntity)
	if domainEntity == "" {
		domainEntity = defaultLiveLaravelDemoEntity
	}

	scaffoldMode := codegen.ScaffoldMode(strings.TrimSpace(req.ScaffoldMode))
	if scaffoldMode == "" {
		scaffoldMode = codegen.ScaffoldModeBlueprint
	}
	if !codegen.IsValidScaffoldMode(scaffoldMode) {
		return LiveLaravelDemoResponse{}, fmt.Errorf("unsupported scaffoldMode %q (expected blueprint or official_composer)", req.ScaffoldMode)
	}

	layerProfile := codegen.LayerProfile(strings.TrimSpace(req.LayerProfile))
	if layerProfile == "" {
		layerProfile = codegen.LayerProfileEnterprise
	}
	if !codegen.IsValidLayerProfile(layerProfile) {
		return LiveLaravelDemoResponse{}, fmt.Errorf("unsupported layerProfile %q (expected minimal, standard, or enterprise)", req.LayerProfile)
	}

	runHTTP := true
	if req.RunHTTPTest != nil {
		runHTTP = *req.RunHTTPTest
	}

	phpBin := a.resolveAvailableCodegenPHPBinary()

	spec := codegen.DefaultLaravelSpec("")
	spec.AppName = appName
	spec.DomainEntity = domainEntity
	spec.ScaffoldMode = scaffoldMode
	spec.LayerProfile = layerProfile
	spec.PHPBinary = phpBin
	if err := spec.Validate(); err != nil {
		return LiveLaravelDemoResponse{}, err
	}

	demoRoot, err := os.MkdirTemp("", "wallphp-live-laravel-demo-*")
	if err != nil {
		return LiveLaravelDemoResponse{}, fmt.Errorf("create isolated live laravel demo workspace: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(demoRoot)
	}()

	srcDir := filepath.Join(demoRoot, "laravel-app")
	protectedDir := filepath.Join(demoRoot, "protected-app")
	spec.OutputDir = srcDir

	genRes, err := codegen.GenerateLaravelProjectWithClock(ctx, spec, a.clk)
	if err != nil {
		return LiveLaravelDemoResponse{}, err
	}

	valRep, err := codegen.ValidateProtectedLaravelAppWithClock(ctx, codegen.LiveLaravelValidationRequest{
		ProjectDir:       genRes.OutputDir,
		ProtectedOutDir:  protectedDir,
		ProductID:        spec.VendorName + "-" + spec.PackageSlug,
		PHPBinary:        phpBin,
		RunNativeGates:   true,
		RunComposerAudit: scaffoldMode == codegen.ScaffoldModeOfficialComposer,
		TestHTTP:         runHTTP,
	}, a.clk)
	if err != nil {
		return LiveLaravelDemoResponse{}, err
	}

	return mapLiveLaravelValidationToDTO(valRep, genRes.LaravelVersion), nil
}

func (a *DesktopApp) buildLaravelSpec(req LaravelGenerateRequest, outputDir string) codegen.LaravelSpec {
	return codegen.LaravelSpec{
		AppName:             strings.TrimSpace(req.AppName),
		VendorName:          strings.ToLower(strings.TrimSpace(req.VendorName)),
		PackageSlug:         strings.ToLower(strings.TrimSpace(req.PackageSlug)),
		DomainEntity:        strings.TrimSpace(req.DomainEntity),
		PHPConstraint:       strings.TrimSpace(req.PHPConstraint),
		LaravelConstraint:   strings.TrimSpace(req.LaravelConstraint),
		ScaffoldMode:        codegen.ScaffoldMode(strings.TrimSpace(req.ScaffoldMode)),
		LayerProfile:        codegen.LayerProfile(strings.TrimSpace(req.LayerProfile)),
		IncludeAPI:          req.IncludeAPI,
		IncludeAuthPolicies: req.IncludeAuthPolicies,
		IncludeQueuesEvents: req.IncludeQueuesEvents,
		IncludeAIDirectives: req.IncludeAIDirectives,
		IncludeNginxConfig:  req.IncludeNginxConfig,
		OutputDir:           strings.TrimSpace(outputDir),
		PHPBinary:           a.resolveAvailableCodegenPHPBinary(),
	}
}

func (a *DesktopApp) resolveAvailableCodegenPHPBinary() string {
	return codegen.ResolvePHPBinary(a.defaultPHPBinary())
}

func (a *DesktopApp) findRegisteredProjectIDByPath(dir string) string {
	target := canonicalOutputKey(dir)
	projects, err := a.ListProjects()
	if err != nil {
		return ""
	}
	for _, p := range projects {
		if canonicalOutputKey(p.RootPath) == target {
			return p.ID
		}
	}
	return ""
}

func mapLaravelPlanToDTO(plan codegen.GenerationPlan) LaravelPlanResponse {
	extChecks := make([]LaravelExtensionCheckDTO, 0, len(plan.ExtensionChecks))
	for _, ec := range plan.ExtensionChecks {
		extChecks = append(extChecks, LaravelExtensionCheckDTO{
			Name:     ec.Name,
			Required: ec.Required,
			Category: ec.Category,
			Present:  ec.Present,
		})
	}

	layers := make([]LaravelLayerSummaryDTO, 0, len(plan.Layers))
	for _, l := range plan.Layers {
		layers = append(layers, LaravelLayerSummaryDTO{
			Number:    l.Number,
			Name:      l.Name,
			Included:  l.Included,
			Rationale: l.Rationale,
			FileCount: l.FileCount,
		})
	}

	plannedFiles := make([]LaravelPlannedFileDTO, 0, len(plan.PlannedFiles))
	for _, pf := range plan.PlannedFiles {
		plannedFiles = append(plannedFiles, LaravelPlannedFileDTO{
			RelPath:               pf.RelPath,
			Layer:                 pf.Layer,
			ProtectionDisposition: pf.ProtectionDisposition,
			Purpose:               pf.Purpose,
		})
	}

	return LaravelPlanResponse{
		PlannedAt:            plan.PlannedAt.UTC().Format(time.RFC3339),
		ComposerPackageName:  plan.ComposerPackageName,
		QualityLabel:         string(plan.QualityLabel),
		PHPCLIVersion:        plan.PHPCLIVersion,
		PHPCompatible:        plan.PHPCompatible,
		ComposerAvailable:    plan.ComposerAvailable,
		ComposerVersion:      plan.ComposerVersion,
		AllLaravel13ExtsOK:   plan.AllLaravel13ExtsOK,
		ExtensionChecks:      extChecks,
		Layers:               layers,
		PlannedFiles:         plannedFiles,
		ProtectedTargetCount: plan.ProtectedTargetCount,
		ReadableTargetCount:  plan.ReadableTargetCount,
		Warnings:             nonNilStrings(plan.Warnings),
		HonestQualityNotice:  plan.HonestQualityNotice,
	}
}

func mapLaravelSecurityAuditToDTO(rep codegen.SecurityAuditReport) LaravelSecurityAuditResponse {
	findings := make([]LaravelSecurityFindingDTO, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		findings = append(findings, LaravelSecurityFindingDTO{
			RuleID:      f.RuleID,
			Severity:    f.Severity,
			Category:    f.Category,
			RelPath:     f.RelPath,
			Line:        f.Line,
			Title:       f.Title,
			Detail:      f.Detail,
			Remediation: f.Remediation,
		})
	}

	return LaravelSecurityAuditResponse{
		AuditedAt:           rep.AuditedAt.UTC().Format(time.RFC3339),
		TargetPath:          rep.TargetDir,
		Passed:              rep.Passed,
		Score:               rep.Score,
		FilesScanned:        rep.FilesScanned,
		ErrorCount:          rep.ErrorCount,
		WarningCount:        rep.WarningCount,
		RulesEvaluated:      nonNilStrings(rep.RulesEvaluated),
		Findings:            findings,
		AIDirectivesPresent: rep.AIDirectivesPresent,
		HonestLimitsNotice:  rep.HonestLimitsNotice,
	}
}

func mapLaravelGateStepsToDTO(steps []codegen.GateStepResult) []LaravelGateStepDTO {
	out := make([]LaravelGateStepDTO, 0, len(steps))
	for _, st := range steps {
		out = append(out, LaravelGateStepDTO{
			Name:       st.Name,
			Command:    st.Command,
			Executed:   st.Executed,
			Passed:     st.Passed,
			Skipped:    st.Skipped,
			ExitCode:   st.ExitCode,
			DurationMS: st.DurationMS,
			Summary:    st.Summary,
			Output:     st.Output,
		})
	}
	return out
}

func mapLaravelHTTPProbesToDTO(probes []codegen.LiveLaravelHTTPProbe) []LaravelHTTPProbeDTO {
	out := make([]LaravelHTTPProbeDTO, 0, len(probes))
	for _, p := range probes {
		out = append(out, LaravelHTTPProbeDTO{
			Path:               p.Path,
			Method:             p.Method,
			Passed:             p.Passed,
			StatusCode:         p.StatusCode,
			BodyPreview:        p.BodyPreview,
			SecurityHeadersOK:  p.SecurityHeadersOK,
			AIDirectiveHeaders: p.AIDirectiveHeaders,
			DurationMS:         p.DurationMS,
			Error:              p.Error,
		})
	}
	return out
}

func mapLaravelTamperChecksToDTO(checks []protection.TamperTestResult) []TamperTestResultDTO {
	out := make([]TamperTestResultDTO, 0, len(checks))
	for _, tr := range checks {
		out = append(out, TamperTestResultDTO{
			Name:        tr.Name,
			Passed:      tr.Passed,
			ExitCode:    tr.ExitCode,
			ErrorOutput: tr.Stderr,
			Summary:     tr.Detail,
		})
	}
	return out
}

func mapLiveLaravelValidationToDTO(rep codegen.LiveLaravelValidationReport, fallbackLaravelVersion string) LiveLaravelDemoResponse {
	laravelVer := strings.TrimSpace(rep.LaravelVersion)
	if laravelVer == "" {
		laravelVer = fallbackLaravelVersion
	}

	warnings := mergeUniqueStrings(rep.NativeGates.Warnings, rep.Warnings)

	return LiveLaravelDemoResponse{
		ValidatedAt:                 rep.ValidatedAt.UTC().Format(time.RFC3339),
		HostOS:                      rep.HostOS,
		HostArch:                    rep.HostArch,
		PHPVersion:                  rep.PHPVersion,
		LaravelVersion:              laravelVer,
		ScaffoldMode:                string(rep.ScaffoldMode),
		VendorInstalled:             rep.VendorInstalled,
		QualityLabel:                string(rep.QualityLabel),
		Passed:                      rep.Passed,
		SourceUnchanged:             rep.SourceUnchanged,
		ZeroPlaintextPass:           rep.ZeroPlaintextPass,
		ManifestVerified:            rep.ManifestVerified,
		SecurityAudit:               mapLaravelSecurityAuditToDTO(rep.NativeGates.SecurityAudit),
		NativeGateSteps:             mapLaravelGateStepsToDTO(rep.NativeGates.Steps),
		ProtectedBusinessFiles:      nonNilStrings(rep.ProtectedBusinessFiles),
		PreservedLaravelEntrypoints: nonNilStrings(rep.PreservedLaravelEntrypoints),
		ProtectedCLISteps:           mapLaravelGateStepsToDTO(rep.ProtectedCLISteps),
		ProtectedHTTPProbes:         mapLaravelHTTPProbesToDTO(rep.ProtectedHTTPProbes),
		TamperChecks:                mapLaravelTamperChecksToDTO(rep.TamperChecks),
		AllTamperChecksPassed:       rep.AllTamperChecksPassed,
		StrictRuntimeRejectedXdebug: rep.StrictRuntimeRejectedXdebug,
		Warnings:                    warnings,
		HonestQualityNotice:         rep.HonestQualityNotice,
		HonestProtectionBoundary:    rep.HonestProtectionBoundary,
	}
}

func nonNilStrings(in []string) []string {
	out := make([]string, 0, len(in))
	out = append(out, in...)
	return out
}

func mergeUniqueStrings(groups ...[]string) []string {
	total := 0
	for _, g := range groups {
		total += len(g)
	}
	out := make([]string, 0, total)
	seen := make(map[string]struct{}, total)
	for _, g := range groups {
		for _, item := range g {
			trimmed := strings.TrimSpace(item)
			if trimmed == "" {
				continue
			}
			if _, dup := seen[trimmed]; dup {
				continue
			}
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	return out
}
