package app

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/codegen"
	"github.com/fastunlocker2016/whalephp/internal/licensing"
)

// PlanProjectGeneration performs a strictly read-only dry-run plan for Laravel 13, Pure Modern PHP,
// Go, or Rust without writing any files to disk.
func (a *DesktopApp) PlanProjectGeneration(req MultiLangGenerateRequest) (MultiLangPlanResponse, error) {
	ctx := a.baseContext()
	outDir := strings.TrimSpace(req.OutputDir)
	if outDir != "" {
		if err := validateNoTraversalOrNUL(outDir); err != nil {
			return MultiLangPlanResponse{}, fmt.Errorf("unsafe outputDir: %w", err)
		}
	}
	spec := a.buildMultiLangSpec(req, outDir)
	plan, err := codegen.PlanMultiLangProjectWithClock(ctx, spec, a.clk)
	if err != nil {
		return MultiLangPlanResponse{}, err
	}
	return mapMultiLangPlanToDTO(plan), nil
}

// GenerateMultiLangProject scaffolds a modular project in Laravel 13, Pure Modern PHP, Go, or Rust
// into an isolated output directory, runs language-native verification gates, optionally registers
// the project in SQLite, and for PHP/Laravel optionally triggers 1-click automated WPHP02 bytecode protection.
func (a *DesktopApp) GenerateMultiLangProject(req MultiLangGenerateRequest) (MultiLangGenerateResponse, error) {
	if err := a.RequireFeature(licensing.FeatureCodegenMultiLang); err != nil {
		return MultiLangGenerateResponse{}, err
	}
	ctx := a.baseContext()
	outDir := strings.TrimSpace(req.OutputDir)
	if outDir == "" {
		// Automatically place generated projects inside WALLPHP's managed generated/ workspace when blank
		slug := strings.TrimSpace(req.PackageSlug)
		if slug == "" {
			slug = strings.ToLower(strings.TrimSpace(req.Language)) + "-app"
		}
		idSuffix, idErr := a.ids.NewID("gen")
		if idErr != nil {
			return MultiLangGenerateResponse{}, fmt.Errorf("generate output folder id: %w", idErr)
		}
		outDir = filepath.Join(a.cfg.DataDir, "generated", sanitizeBatchID(slug+"-"+idSuffix))
	}
	if err := validateNoTraversalOrNUL(outDir); err != nil {
		return MultiLangGenerateResponse{}, fmt.Errorf("unsafe outputDir: %w", err)
	}
	if err := a.ensureOutsideAllProjects(outDir); err != nil {
		return MultiLangGenerateResponse{}, err
	}

	spec := a.buildMultiLangSpec(req, outDir)
	genRes, err := codegen.GenerateMultiLangProjectWithClock(ctx, spec, a.clk)
	if err != nil {
		return MultiLangGenerateResponse{}, err
	}

	warnings := nonNilStrings(genRes.Plan.Warnings)
	var registeredID string
	if req.RegisterProject {
		projName := strings.TrimSpace(req.ProjectName)
		if projName == "" {
			projName = filepath.Base(genRes.OutputDir)
		}
		if added, addErr := a.AddProject(AddProjectRequest{Name: projName, RootPath: genRes.OutputDir}); addErr == nil {
			registeredID = added.ID
		} else if existing := a.findRegisteredProjectIDByPath(genRes.OutputDir); existing != "" {
			registeredID = existing
		} else {
			warnings = append(warnings, fmt.Sprintf("could not auto-register generated project: %v", addErr))
		}
	}

	var verifyDTO *MultiLangVerifyResponse
	if genRes.Verification != nil {
		mapped := mapMultiLangVerifyToDTO(*genRes.Verification)
		verifyDTO = &mapped
	}

	qualityLabel := string(genRes.QualityLabel)
	var autoProt *AutoEncryptResult
	if req.AutoProtectBytecode && (genRes.Language == codegen.LangPHP || genRes.Language == codegen.LangLaravel) {
		runLive := true
		runHTTP := false
		attachAI := req.IncludeAIDirectives
		strictRT := true
		encRes, encErr := a.AutoImportAndEncrypt(AutoEncryptRequest{
			BatchLabel:         strings.TrimSpace(req.ProjectName) + " (" + string(genRes.Language) + ")",
			LocalPaths:         []string{genRes.OutputDir},
			Engine:             "auto",
			ProductID:          spec.VendorName + "-" + spec.PackageSlug,
			StrictRuntime:      &strictRT,
			AttachAIDirectives: &attachAI,
			RunLiveTest:        &runLive,
			RunHTTPTest:        &runHTTP,
		})
		if encErr != nil {
			warnings = append(warnings, fmt.Sprintf("auto bytecode protection warning: %v", encErr))
		} else {
			autoProt = &encRes
			if encRes.Execution.LiveValidation != nil && encRes.Execution.LiveValidation.AllPassed {
				qualityLabel = string(codegen.QualityDeploymentValidated)
			}
		}
	}

	filesWritten := nonNilStrings(genRes.FilesWritten)
	return MultiLangGenerateResponse{
		GeneratedAt:              genRes.GeneratedAt.UTC().Format(time.RFC3339),
		Language:                 string(genRes.Language),
		OutputDir:                genRes.OutputDir,
		QualityLabel:             qualityLabel,
		FilesWrittenCount:        len(filesWritten),
		FilesWritten:             filesWritten,
		RegisteredProjectID:      registeredID,
		Plan:                     mapMultiLangPlanToDTO(genRes.Plan),
		Verification:             verifyDTO,
		AutoProtection:           autoProt,
		Warnings:                 warnings,
		HonestQualityNotice:      genRes.HonestQualityNotice,
		HonestProtectionBoundary: genRes.HonestProtectionBoundary,
	}, nil
}

// VerifyGeneratedProject runs real native compiler, formatter, test, and security gates against
// a generated Laravel 13, Pure Modern PHP, Go, or Rust workspace.
func (a *DesktopApp) VerifyGeneratedProject(req MultiLangVerifyRequest) (MultiLangVerifyResponse, error) {
	ctx := a.baseContext()
	target := strings.TrimSpace(req.TargetDir)
	if target == "" {
		return MultiLangVerifyResponse{}, errors.New("targetDir is required")
	}
	if err := validateNoTraversalOrNUL(target); err != nil {
		return MultiLangVerifyResponse{}, fmt.Errorf("unsafe targetDir: %w", err)
	}
	lang := codegen.TargetLanguage(strings.ToLower(strings.TrimSpace(req.Language)))
	rep, err := codegen.VerifyGeneratedProjectWithClock(ctx, lang, target, a.resolveAvailableCodegenPHPBinary(), "", "", a.clk)
	if err != nil {
		return MultiLangVerifyResponse{}, err
	}
	return mapMultiLangVerifyToDTO(rep), nil
}

func (a *DesktopApp) buildMultiLangSpec(req MultiLangGenerateRequest, outDir string) codegen.MultiLangSpec {
	return codegen.MultiLangSpec{
		Language:            codegen.TargetLanguage(strings.ToLower(strings.TrimSpace(req.Language))),
		ProjectName:         strings.TrimSpace(req.ProjectName),
		VendorName:          strings.ToLower(strings.TrimSpace(req.VendorName)),
		PackageSlug:         strings.ToLower(strings.TrimSpace(req.PackageSlug)),
		ModulePath:          strings.TrimSpace(req.ModulePath),
		DomainEntity:        strings.TrimSpace(req.DomainEntity),
		LayerProfile:        codegen.LayerProfile(strings.TrimSpace(req.LayerProfile)),
		OutputDir:           strings.TrimSpace(outDir),
		IncludeDocker:       req.IncludeDocker,
		IncludeCI:           req.IncludeCI,
		IncludeAIDirectives: req.IncludeAIDirectives,
		RunNativeGates:      req.RunNativeGates,
		AutoProtectBytecode: req.AutoProtectBytecode,
		PHPBinary:           a.resolveAvailableCodegenPHPBinary(),
	}
}

func mapMultiLangPlanToDTO(p codegen.MultiLangPlan) MultiLangPlanResponse {
	files := make([]LaravelPlannedFileDTO, 0, len(p.PlannedFiles))
	for _, f := range p.PlannedFiles {
		files = append(files, LaravelPlannedFileDTO{
			RelPath:               f.RelPath,
			Layer:                 f.Layer,
			ProtectionDisposition: f.ProtectionDisposition,
			Purpose:               f.Purpose,
		})
	}
	return MultiLangPlanResponse{
		PlannedAt:                p.PlannedAt.UTC().Format(time.RFC3339),
		Language:                 string(p.Language),
		RuntimeTarget:            p.RuntimeTarget,
		ToolchainName:            p.ToolchainName,
		ToolchainReady:           p.ToolchainReady,
		ToolchainVersion:         p.ToolchainVersion,
		SupportsNativeBytecode:   p.SupportsNativeBytecode,
		PlannedFiles:             files,
		ProtectedTargetCount:     p.ProtectedTargetCount,
		ReadableTargetCount:      p.ReadableTargetCount,
		QualityLabel:             string(p.QualityLabel),
		Warnings:                 nonNilStrings(p.Warnings),
		HonestQualityNotice:      p.HonestQualityNotice,
		HonestProtectionBoundary: p.HonestProtectionBoundary,
	}
}

func mapMultiLangVerifyToDTO(v codegen.MultiLangVerifyResult) MultiLangVerifyResponse {
	gates := make([]NativeGateCheckDTO, 0, len(v.Gates))
	for _, g := range v.Gates {
		gates = append(gates, NativeGateCheckDTO{
			Name:       g.Name,
			Command:    g.Command,
			Passed:     g.Passed,
			Skipped:    g.Skipped,
			DurationMs: g.DurationMs,
			Detail:     g.Detail,
		})
	}
	var lAudit *LaravelSecurityAuditResponse
	if v.LaravelAudit != nil {
		mapped := mapLaravelSecurityAuditToDTO(*v.LaravelAudit)
		lAudit = &mapped
	}
	return MultiLangVerifyResponse{
		VerifiedAt:          v.VerifiedAt.UTC().Format(time.RFC3339),
		Language:            string(v.Language),
		OutputDir:           v.OutputDir,
		QualityLabel:        string(v.QualityLabel),
		AllPassed:           v.AllPassed,
		PassedCount:         v.PassedCount,
		TotalCount:          v.TotalCount,
		Gates:               gates,
		AntiNullingCount:    len(v.AntiNullingFindings),
		LaravelAudit:        lAudit,
		HonestQualityNotice: v.HonestQualityNotice,
	}
}
