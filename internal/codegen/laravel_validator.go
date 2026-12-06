package codegen

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
	"github.com/fastunlocker2016/whalephp/internal/archive"
	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/protection"
	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
)

const (
	defaultGateCommandTimeout      = 60 * time.Second
	defaultGateMaxOutputKB         = 256
	maxGateMaxOutputKB             = 2048
	maxStepReportOutputBytes       = 32 * 1024
	defaultLiveHTTPServerStartWait = 5 * time.Second
	defaultLiveHTTPRequestTimeout  = 3 * time.Second
	maxHTTPProbeBodyBytes          = 256 * 1024
	maxHTTPProbePreviewBytes       = 1024
	maxSandboxCopyFiles            = 120000
	maxSandboxCopySingleFileBytes  = 64 * 1024 * 1024
	maxComposerJSONReadBytes       = 2 * 1024 * 1024
	maxProtectedStubReadBytes      = 16 * 1024 * 1024
	defaultValidationProductID     = "wallphp-laravel-app"
	defaultValidationKeyID         = "wallphp-laravel-ephemeral-v1"
)

var proprietaryPlaintextMarkers = []string{
	"WALLPHP_PROPRIETARY_TIER_POLICY_V1",
	"WALLPHP_PROPRIETARY_PRICING_ENGINE_V1",
	"pro-workstation",
	"enterprise-fleet",
}

// codegenArchiveAdapter bridges internal/archive into protection.ArchiveHandler.
type codegenArchiveAdapter struct {
	limits archive.Limits
}

var _ protection.ArchiveHandler = codegenArchiveAdapter{}

func (a codegenArchiveAdapter) SafeExtract(ctx context.Context, zipPath, destDir string) error {
	_, err := archive.SafeExtract(ctx, zipPath, destDir, a.limits)
	return err
}

func (a codegenArchiveAdapter) CreateAndVerifyZIP(ctx context.Context, srcDir, destZIP string) (string, error) {
	res, err := archive.CreateAndVerifyZIP(ctx, srcDir, destZIP, a.limits)
	if err != nil {
		return "", err
	}
	if !res.Verified {
		return "", errors.New("archive reopen verification did not succeed")
	}
	return res.ArchiveSHA256, nil
}

// RunNativeLaravelGates executes read-only Composer validation, PHP syntax linting across all
// first-party PHP files + artisan, Laravel Security Guard (LSG-001..LSG-012 + AN-001..AN-006),
// and isolated scratch Artisan or offline blueprint smoke tests without ever mutating req.ProjectDir.
func RunNativeLaravelGates(ctx context.Context, req NativeGateRequest) (NativeGateReport, error) {
	return RunNativeLaravelGatesWithClock(ctx, req, clock.SystemClock{})
}

// RunNativeLaravelGatesWithClock allows deterministic timestamps in unit tests.
func RunNativeLaravelGatesWithClock(ctx context.Context, req NativeGateRequest, clk clock.Clock) (NativeGateReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if clk == nil {
		clk = clock.SystemClock{}
	}
	if err := ctx.Err(); err != nil {
		return NativeGateReport{}, err
	}

	resolvedProject, err := resolveValidatedProjectDir(req.ProjectDir)
	if err != nil {
		return NativeGateReport{}, err
	}

	phpBin, err := resolveRequestedPHPBinary(req.PHPBinary)
	if err != nil {
		return NativeGateReport{}, err
	}
	compBin, compRequestedErr := resolveRequestedComposerBinary(req.ComposerBinary)
	if compRequestedErr != nil {
		return NativeGateReport{}, compRequestedErr
	}

	cmdTimeout := req.CommandTimeout
	if cmdTimeout <= 0 {
		cmdTimeout = defaultGateCommandTimeout
	}
	maxOutKB := req.MaxOutputPerStepKB
	if maxOutKB <= 0 {
		maxOutKB = defaultGateMaxOutputKB
	}
	if maxOutKB > maxGateMaxOutputKB {
		maxOutKB = maxGateMaxOutputKB
	}
	maxOutBytes := maxOutKB * 1024
	reportOutLimit := maxStepReportOutputBytes
	if maxOutBytes < reportOutLimit {
		reportOutLimit = maxOutBytes
	}

	vendorInstalled := detectVendorInstalled(resolvedProject)
	laravelVersion := detectLaravelVersion(resolvedProject, vendorInstalled)

	report := NativeGateReport{
		RanAt:              clk.Now().UTC(),
		ProjectDir:         resolvedProject,
		HostOS:             runtime.GOOS,
		HostArch:           runtime.GOARCH,
		LaravelVersion:     laravelVersion,
		VendorInstalled:    vendorInstalled,
		QualityLabel:       QualityScaffolded,
		Steps:              make([]GateStepResult, 0, 16),
		HonestQualityCheck: HonestQualityNotice,
	}

	// Inspect PHP CLI read-only if available.
	if phpBin != "" {
		ins := runtimephp.NewInspector(runtimephp.WithClock(clk))
		fp, inspectErr := ins.Inspect(ctx, phpBin)
		if inspectErr != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("PHP CLI inspection failed for %q: %v", phpBin, inspectErr))
			phpBin = ""
		} else {
			report.PHPVersion = fp.CLI.Version
			for _, w := range fp.Warnings {
				report.Warnings = append(report.Warnings, w)
			}
		}
	} else {
		report.Warnings = append(report.Warnings, "PHP CLI binary not found on PATH; syntax lint and runtime gates could not run")
	}

	// Step 1: composer validate --strict --no-interaction --no-ansi (strictly read-only in ProjectDir).
	composerOK := true
	if compBin != "" && isRegularNonSymlinkFile(filepath.Join(resolvedProject, "composer.json")) {
		args := []string{"validate", "--strict", "--no-interaction", "--no-ansi"}
		execRes, cmdErr := runBoundedCommand(ctx, resolvedProject, compBin, args, nil, cmdTimeout, maxOutBytes)
		step := buildCommandStepResult(
			"composer_validate",
			"composer validate --strict --no-interaction --no-ansi",
			execRes,
			cmdErr,
			reportOutLimit,
			"",
		)
		if step.Passed {
			step.Summary = "composer.json passed strict schema and metadata validation"
		} else {
			composerOK = false
			step.Summary = fmt.Sprintf("composer validate --strict failed (exit %d)", step.ExitCode)
		}
		report.Steps = append(report.Steps, step)
	} else if compBin == "" {
		report.Warnings = append(report.Warnings, "Composer binary unavailable on PATH; skipped composer validate")
		report.Steps = append(report.Steps, GateStepResult{
			Name:     "composer_validate",
			Command:  "composer validate --strict --no-interaction --no-ansi",
			Executed: false,
			Passed:   true,
			Skipped:  true,
			Summary:  "Composer unavailable on PATH; skipped composer validate",
		})
	} else {
		composerOK = false
		report.Steps = append(report.Steps, GateStepResult{
			Name:     "composer_validate",
			Command:  "composer validate --strict --no-interaction --no-ansi",
			Executed: false,
			Passed:   false,
			ExitCode: 1,
			Summary:  "composer.json is missing or not a regular file",
		})
	}

	// Step 2: php -l across every first-party .php file + artisan (excluding vendor/, node_modules/, .git/, storage/).
	lintOK := false
	if phpBin != "" {
		lintStep := runPHPSyntaxLintStep(ctx, resolvedProject, phpBin, cmdTimeout, maxOutBytes, reportOutLimit)
		lintOK = lintStep.Passed
		report.Steps = append(report.Steps, lintStep)
	} else {
		report.Steps = append(report.Steps, GateStepResult{
			Name:     "php_lint",
			Command:  "php -l <first-party php files + artisan>",
			Executed: false,
			Passed:   false,
			Skipped:  true,
			ExitCode: -1,
			Summary:  "PHP CLI unavailable; skipped syntax lint",
		})
	}

	// Step 3: Laravel Security Guard (LSG-001..LSG-012 + AN-001..AN-006) read-only static audit.
	auditStart := time.Now()
	auditReport, auditErr := AuditLaravelProjectWithClock(ctx, resolvedProject, clk)
	auditDurMS := time.Since(auditStart).Milliseconds()
	if auditErr != nil {
		return NativeGateReport{}, fmt.Errorf("codegen: laravel security guard failed: %w", auditErr)
	}
	report.SecurityAudit = auditReport
	auditExit := 0
	if !auditReport.Passed {
		auditExit = 1
	}
	report.Steps = append(report.Steps, GateStepResult{
		Name:       "laravel_security_guard",
		Command:    "AuditLaravelProject (LSG-001..LSG-012 + AN-001..AN-006)",
		Executed:   true,
		Passed:     auditReport.Passed,
		ExitCode:   auditExit,
		DurationMS: auditDurMS,
		Summary: fmt.Sprintf(
			"Scanned %d files: score %d/100 (%d errors, %d warnings)",
			auditReport.FilesScanned,
			auditReport.Score,
			auditReport.ErrorCount,
			auditReport.WarningCount,
		),
	})

	// Step 4: Isolated scratch execution (Artisan gates when vendor installed, or offline blueprint smoke test).
	bootOK := false
	testsOK := false
	composerAuditOK := true

	switch {
	case vendorInstalled && req.RunArtisanGates && phpBin != "":
		artisanSteps, artisanBootOK, artisanTestsOK, auditStepOK, artisanWarnings, scratchErr := runIsolatedArtisanGates(
			ctx,
			resolvedProject,
			phpBin,
			compBin,
			req.RunComposerAudit,
			cmdTimeout,
			maxOutBytes,
			reportOutLimit,
		)
		if scratchErr != nil {
			return NativeGateReport{}, scratchErr
		}
		report.Steps = append(report.Steps, artisanSteps...)
		report.Warnings = append(report.Warnings, artisanWarnings...)
		bootOK = artisanBootOK
		testsOK = artisanTestsOK
		composerAuditOK = auditStepOK

	case !vendorInstalled && phpBin != "":
		bootOK = lintOK && composerOK
		smokePath := filepath.Join(resolvedProject, "tests", "smoke_bootstrap.php")
		if isRegularNonSymlinkFile(smokePath) {
			smokeStep, smokeErr := runIsolatedBlueprintSmokeStep(ctx, resolvedProject, phpBin, cmdTimeout, maxOutBytes, reportOutLimit)
			if smokeErr != nil {
				return NativeGateReport{}, smokeErr
			}
			testsOK = smokeStep.Passed
			report.Steps = append(report.Steps, smokeStep)
		} else {
			report.Warnings = append(report.Warnings, "vendor/autoload.php and tests/smoke_bootstrap.php not present; runtime test gate skipped")
			report.Steps = append(report.Steps, GateStepResult{
				Name:     "blueprint_smoke_bootstrap",
				Command:  "php tests/smoke_bootstrap.php",
				Executed: false,
				Passed:   false,
				Skipped:  true,
				Summary:  "tests/smoke_bootstrap.php not found in offline blueprint project",
			})
		}

	case vendorInstalled && !req.RunArtisanGates:
		bootOK = lintOK && composerOK
		report.Steps = append(report.Steps, GateStepResult{
			Name:     "artisan_gates",
			Command:  "php artisan <migrate|cache|test>",
			Executed: false,
			Passed:   true,
			Skipped:  true,
			Summary:  "Artisan runtime gates not requested (RunArtisanGates=false)",
		})
	}

	// Compute honest progressive QualityLabel.
	quality := QualityScaffolded
	if composerOK && lintOK && bootOK {
		quality = QualityBuildable
	}
	if composerOK && lintOK && bootOK && testsOK {
		quality = QualityTested
	}
	if composerOK && lintOK && bootOK && testsOK && auditReport.Passed && composerAuditOK {
		quality = QualitySecurityReviewed
	}
	report.QualityLabel = quality

	allStepsOK := true
	for _, st := range report.Steps {
		if !st.Skipped && !st.Passed {
			allStepsOK = false
			break
		}
	}
	testsRequired := (!vendorInstalled && phpBin != "") || (vendorInstalled && req.RunArtisanGates && phpBin != "")
	report.Passed = allStepsOK && composerOK && lintOK && auditReport.Passed && composerAuditOK && (!testsRequired || testsOK)

	return report, nil
}

// ValidateProtectedLaravelApp executes optional native gates, seals the Laravel project into an
// isolated ProtectedOutDir with WALLPHP-ENV-V1 (AES-256-GCM + Ed25519 + signed manifest + verified ZIP),
// verifies zero plaintext and source/output immutability, runs encrypted CLI/Artisan and live HTTP probes
// inside an ephemeral sandbox (always copying vendor/ as real files, never symlinks), and proves 4/4
// fail-closed anti-tamper checks.
func ValidateProtectedLaravelApp(ctx context.Context, req LiveLaravelValidationRequest) (LiveLaravelValidationReport, error) {
	return ValidateProtectedLaravelAppWithClock(ctx, req, clock.SystemClock{})
}

// ValidateProtectedLaravelAppWithClock allows deterministic timestamps in tests.
func ValidateProtectedLaravelAppWithClock(ctx context.Context, req LiveLaravelValidationRequest, clk clock.Clock) (LiveLaravelValidationReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if clk == nil {
		clk = clock.SystemClock{}
	}
	if err := ctx.Err(); err != nil {
		return LiveLaravelValidationReport{}, err
	}

	// 1. Validate inputs fail-closed before touching disk.
	resolvedProject, err := resolveValidatedProjectDir(req.ProjectDir)
	if err != nil {
		return LiveLaravelValidationReport{}, err
	}
	resolvedOut, absOut, err := validateProtectedOutDirIsolation(resolvedProject, req.ProtectedOutDir)
	if err != nil {
		return LiveLaravelValidationReport{}, err
	}

	phpBin, err := resolveRequestedPHPBinary(req.PHPBinary)
	if err != nil {
		return LiveLaravelValidationReport{}, err
	}
	if _, err := resolveRequestedComposerBinary(req.ComposerBinary); err != nil {
		return LiveLaravelValidationReport{}, err
	}

	productID := strings.TrimSpace(req.ProductID)
	if productID == "" {
		productID = defaultValidationProductID
	}
	if _, err := protection.BuildEnvelopeAAD("index.php", productID); err != nil {
		return LiveLaravelValidationReport{}, fmt.Errorf("%w: invalid product_id: %v", ErrInvalidSpec, err)
	}

	cmdTimeout := req.Timeout
	if cmdTimeout <= 0 {
		cmdTimeout = defaultGateCommandTimeout
	}

	vendorInstalled := detectVendorInstalled(resolvedProject)
	scaffoldMode := ScaffoldModeBlueprint
	if vendorInstalled {
		scaffoldMode = ScaffoldModeOfficialComposer
	}
	laravelVersion := detectLaravelVersion(resolvedProject, vendorInstalled)

	report := LiveLaravelValidationReport{
		ValidatedAt:                 clk.Now().UTC(),
		HostOS:                      runtime.GOOS,
		HostArch:                    runtime.GOARCH,
		LaravelVersion:              laravelVersion,
		ScaffoldMode:                scaffoldMode,
		VendorInstalled:             vendorInstalled,
		QualityLabel:                QualityScaffolded,
		ProtectedBusinessFiles:      make([]string, 0),
		PreservedLaravelEntrypoints: make([]string, 0),
		ProtectedCLISteps:           make([]GateStepResult, 0),
		ProtectedHTTPProbes:         make([]LiveLaravelHTTPProbe, 0),
		TamperChecks:                make([]protection.TamperTestResult, 0, 4),
		HonestQualityNotice:         HonestQualityNotice,
		HonestProtectionBoundary:    HonestProtectionBoundaryNotice,
	}

	// Capture pre-validation source tree digest so we independently verify 100% source immutability.
	preSourceDigest, err := genComputeProjectTreeSHA256(ctx, resolvedProject)
	if err != nil {
		return LiveLaravelValidationReport{}, fmt.Errorf("codegen: compute pre-validation source digest: %w", err)
	}

	// 2. Run native Laravel gates (or standalone read-only security audit if RunNativeGates is false).
	var securityAudit SecurityAuditReport
	if req.RunNativeGates {
		gateRep, gateErr := RunNativeLaravelGatesWithClock(ctx, NativeGateRequest{
			ProjectDir:       resolvedProject,
			PHPBinary:        req.PHPBinary,
			ComposerBinary:   req.ComposerBinary,
			RunComposerAudit: req.RunComposerAudit,
			RunArtisanGates:  vendorInstalled,
			CommandTimeout:   cmdTimeout,
		}, clk)
		if gateErr != nil {
			return LiveLaravelValidationReport{}, fmt.Errorf("codegen: native laravel gates failed: %w", gateErr)
		}
		report.NativeGates = gateRep
		report.PHPVersion = gateRep.PHPVersion
		report.QualityLabel = gateRep.QualityLabel
		securityAudit = gateRep.SecurityAudit
	} else {
		auditRep, auditErr := AuditLaravelProjectWithClock(ctx, resolvedProject, clk)
		if auditErr != nil {
			return LiveLaravelValidationReport{}, fmt.Errorf("codegen: laravel security audit failed: %w", auditErr)
		}
		securityAudit = auditRep
		report.NativeGates = NativeGateReport{
			RanAt:              clk.Now().UTC(),
			ProjectDir:         resolvedProject,
			HostOS:             runtime.GOOS,
			HostArch:           runtime.GOARCH,
			LaravelVersion:     laravelVersion,
			VendorInstalled:    vendorInstalled,
			Passed:             auditRep.Passed,
			QualityLabel:       QualityScaffolded,
			SecurityAudit:      auditRep,
			HonestQualityCheck: HonestQualityNotice,
		}
	}

	// Inspect PHP CLI runtime fingerprint.
	var runtimeFP *runtimephp.RuntimeFingerprint
	if phpBin != "" {
		ins := runtimephp.NewInspector(runtimephp.WithClock(clk))
		fp, fpErr := ins.Inspect(ctx, phpBin)
		if fpErr != nil {
			report.Warnings = append(report.Warnings, fmt.Sprintf("PHP CLI inspection failed for %q: %v", phpBin, fpErr))
			phpBin = ""
		} else {
			runtimeFP = &fp
			report.RuntimeFingerprint = runtimeFP
			report.PHPVersion = fp.CLI.Version
		}
	} else {
		report.Warnings = append(report.Warnings, "PHP CLI unavailable; live protected execution and anti-tamper checks could not run")
	}

	// 3. Build protected Laravel application into req.ProtectedOutDir with ephemeral AES-256 + Ed25519 keys.
	aesKey, err := protection.GenerateEnvelopeKey()
	if err != nil {
		return LiveLaravelValidationReport{}, fmt.Errorf("codegen: generate ephemeral AES-256 key: %w", err)
	}
	defer clear(aesKey)

	pubKey, signPriv, err := protection.GenerateSigningKeyPair()
	if err != nil {
		return LiveLaravelValidationReport{}, fmt.Errorf("codegen: generate ephemeral Ed25519 key pair: %w", err)
	}
	defer clear(signPriv)

	keyHex, err := protection.EncodeEnvelopeKeyHex(aesKey)
	if err != nil {
		return LiveLaravelValidationReport{}, fmt.Errorf("codegen: encode ephemeral AES-256 key: %w", err)
	}

	zipPath, zipCleanup, err := resolveAuxiliaryZIPPath(resolvedProject, resolvedOut, absOut)
	if err != nil {
		return LiveLaravelValidationReport{}, err
	}
	if zipCleanup != nil {
		defer zipCleanup()
	}

	aiProfile := aipolicy.DefaultDirectiveProfile()
	aiProfile.EffectiveDate = clk.Now().UTC().Format("2006-01-02")

	pipeline := protection.NewPipeline(
		protection.WithPipelineClock(clk),
		protection.WithArchiveHandler(codegenArchiveAdapter{limits: archive.DefaultLimits()}),
	)

	buildRes, err := pipeline.Execute(ctx, protection.BuildRequest{
		ProductID:           productID,
		KeyID:               defaultValidationKeyID,
		InputMode:           protection.InputModeDirectory,
		SourcePath:          resolvedProject,
		OutputDir:           absOut,
		OutputZIPPath:       zipPath,
		Engine:              protection.EngineSealedEnvelope,
		Policy:              protection.DefaultLaravelPolicy(),
		EnvelopeKey:         aesKey,
		SigningPrivateKey:   signPriv,
		IncludeAIDirectives: true,
		AIProfile:           aiProfile,
	})
	if err != nil {
		return LiveLaravelValidationReport{}, fmt.Errorf("codegen: protection pipeline failed: %w", err)
	}
	buildResCopy := buildRes
	report.ProtectionBuild = &buildResCopy

	// Capture post-build digest of ProtectedOutDir to guarantee live validation never mutates signed output.
	preProtectedDigest, err := genComputeProjectTreeSHA256(ctx, buildRes.OutputDir)
	if err != nil {
		return LiveLaravelValidationReport{}, fmt.Errorf("codegen: compute protected output digest: %w", err)
	}

	// 4. Verify Ed25519 manifest, classify protected/preserved files, and verify zero plaintext.
	verifyRep, verifyErr := aipolicy.VerifyManifest(buildRes.OutputDir, buildRes.SignedManifest, pubKey)
	report.ManifestVerified = buildRes.IntegrityReport.Valid && verifyErr == nil && verifyRep.Valid
	if !report.ManifestVerified {
		report.Warnings = append(report.Warnings, fmt.Sprintf("Ed25519 manifest verification failed: %v", verifyErr))
	}

	allProtectedFiles := make([]string, 0, len(buildRes.Files))
	businessFiles := make([]string, 0, len(buildRes.Files))
	preservedEntrypoints := make([]string, 0, len(buildRes.Files))

	for _, rec := range buildRes.Files {
		switch rec.Disposition {
		case protection.DispositionProtected:
			allProtectedFiles = append(allProtectedFiles, rec.RelPath)
			if strings.HasPrefix(rec.RelPath, "app/") && strings.HasSuffix(strings.ToLower(rec.RelPath), ".php") {
				businessFiles = append(businessFiles, rec.RelPath)
			}
		case protection.DispositionIntentionallyReadable:
			if isPreservedLaravelEntrypoint(rec.RelPath) {
				preservedEntrypoints = append(preservedEntrypoints, rec.RelPath)
			}
		}
	}
	sort.Strings(allProtectedFiles)
	sort.Strings(businessFiles)
	sort.Strings(preservedEntrypoints)
	if len(businessFiles) == 0 {
		for _, rel := range allProtectedFiles {
			if strings.HasSuffix(strings.ToLower(rel), ".php") {
				businessFiles = append(businessFiles, rel)
			}
		}
	}
	report.ProtectedBusinessFiles = businessFiles
	report.PreservedLaravelEntrypoints = preservedEntrypoints

	zeroPlainOK, zeroPlainViolations := verifyZeroPlaintextInProtectedOutput(buildRes.OutputDir, allProtectedFiles)
	report.ZeroPlaintextPass = zeroPlainOK
	for _, v := range zeroPlainViolations {
		report.Warnings = append(report.Warnings, "zero-plaintext violation: "+v)
	}

	// 5. Live Protected Laravel Sandbox Execution (CLI, Artisan/smoke, HTTP probes, 4/4 tamper checks).
	hostHasBlockedIntrospection := false
	canRunLivePHP := phpBin != "" && runtimeFP != nil &&
		hasLoadedPHPModule(runtimeFP.CLI.LoadedModules, "openssl") &&
		hasLoadedPHPModule(runtimeFP.CLI.LoadedModules, "sodium")

	if phpBin != "" && !canRunLivePHP {
		report.Warnings = append(report.Warnings, "PHP CLI is missing openssl or sodium extension required for live WALLPHP-ENV-V1 execution")
	}

	if canRunLivePHP {
		sandboxDir, sbErr := os.MkdirTemp("", "wallphp-laravel-live-*")
		if sbErr != nil {
			return LiveLaravelValidationReport{}, fmt.Errorf("codegen: create isolated live sandbox: %w", sbErr)
		}
		defer func() {
			_ = os.RemoveAll(sandboxDir)
		}()

		// Copy signed ProtectedOutDir into isolated ephemeral sandbox (never mutating ProtectedOutDir).
		if err := copyTreeSafe(ctx, buildRes.OutputDir, sandboxDir, nil); err != nil {
			return LiveLaravelValidationReport{}, fmt.Errorf("codegen: copy protected app to live sandbox: %w", err)
		}

		// Ensure writable Laravel runtime directories exist inside ephemeral sandbox.
		if err := ensureLaravelRuntimeDirs(sandboxDir); err != nil {
			return LiveLaravelValidationReport{}, fmt.Errorf("codegen: prepare sandbox runtime dirs: %w", err)
		}

		// Stage vendor/ (ALWAYS as real files — NEVER symlinks!), tests/, phpunit.xml, and ephemeral .env + SQLite DB.
		if vendorInstalled {
			srcVendor := filepath.Join(resolvedProject, "vendor")
			dstVendor := filepath.Join(sandboxDir, "vendor")
			if err := copyTreeSafe(ctx, srcVendor, dstVendor, nil); err != nil {
				return LiveLaravelValidationReport{}, fmt.Errorf("codegen: copy vendor/ as real files into sandbox: %w", err)
			}
			srcTests := filepath.Join(resolvedProject, "tests")
			if isRegularNonSymlinkDir(srcTests) {
				if err := copyTreeSafe(ctx, srcTests, filepath.Join(sandboxDir, "tests"), nil); err != nil {
					return LiveLaravelValidationReport{}, fmt.Errorf("codegen: copy tests/ into sandbox: %w", err)
				}
			}
			srcPHPUnit := filepath.Join(resolvedProject, "phpunit.xml")
			if isRegularNonSymlinkFile(srcPHPUnit) {
				if err := copySingleRegularFileSafe(srcPHPUnit, filepath.Join(sandboxDir, "phpunit.xml")); err != nil {
					return LiveLaravelValidationReport{}, fmt.Errorf("codegen: copy phpunit.xml into sandbox: %w", err)
				}
			}
			if err := prepareEphemeralLaravelEnvAndSQLite(sandboxDir); err != nil {
				return LiveLaravelValidationReport{}, fmt.Errorf("codegen: prepare sandbox .env and sqlite: %w", err)
			}
		} else {
			srcSmoke := filepath.Join(resolvedProject, "tests", "smoke_bootstrap.php")
			if isRegularNonSymlinkFile(srcSmoke) {
				if err := copySingleRegularFileSafe(srcSmoke, filepath.Join(sandboxDir, "tests", "smoke_bootstrap.php")); err != nil {
					return LiveLaravelValidationReport{}, fmt.Errorf("codegen: copy smoke_bootstrap.php into sandbox: %w", err)
				}
			}
		}

		// Discover protected PricingService + PolicyEngine (or fallback protected targets) and write ephemeral probe script.
		probeInfo := discoverLaravelProbeTargets(allProtectedFiles)
		probePath := filepath.Join(sandboxDir, ".wallphp_probe.php")
		probeCode := renderSandboxProbeScript(probeInfo, vendorInstalled)
		if err := os.WriteFile(probePath, []byte(probeCode), 0o600); err != nil {
			return LiveLaravelValidationReport{}, fmt.Errorf("codegen: write ephemeral probe script: %w", err)
		}

		// Check host introspection modules (e.g., xdebug on GitHub Actions runners).
		introspectionMods := runtimephp.DetectIntrospectionModules(runtimeFP.CLI.LoadedModules, runtimeFP.CLI.ZendModules)
		hostHasBlockedIntrospection = hasBlockedStrictRuntimeModule(introspectionMods)
		strictVal := "1"

		if len(introspectionMods) > 0 {
			strictEnv := map[string]string{
				protection.EnvEnvelopeKey:   keyHex,
				protection.EnvStrictRuntime: "1",
			}
			strictRes, strictErr := runBoundedCommand(ctx, sandboxDir, phpBin, []string{probePath}, strictEnv, cmdTimeout, defaultGateMaxOutputKB*1024)
			combinedStrict := redactSecret(strings.ToLower(string(strictRes.Stderr)+"\n"+string(strictRes.Stdout)), keyHex)
			if strictErr == nil && strictRes.ExitCode != 0 && strings.Contains(combinedStrict, "introspection extension") {
				report.StrictRuntimeRejectedXdebug = true
				strictVal = "0"
				report.Warnings = append(report.Warnings, fmt.Sprintf(
					"Host PHP CLI has introspection module(s) loaded (%s); verified WALLPHP_STRICT_RUNTIME=1 failed closed, then ran live validation with WALLPHP_STRICT_RUNTIME=0",
					strings.Join(introspectionMods, ", "),
				))
			} else if hostHasBlockedIntrospection {
				report.Warnings = append(report.Warnings, fmt.Sprintf(
					"Expected WALLPHP_STRICT_RUNTIME=1 to reject introspection module(s) (%s), but exit=%d",
					strings.Join(introspectionMods, ", "), strictRes.ExitCode,
				))
			}
		}

		liveEnv := map[string]string{
			protection.EnvEnvelopeKey:   keyHex,
			protection.EnvStrictRuntime: strictVal,
		}

		// Execute protected CLI probe directly invoking encrypted PricingService.
		probeStep := runProtectedPricingProbeStep(ctx, sandboxDir, phpBin, probePath, probeInfo, liveEnv, keyHex, cmdTimeout)
		report.ProtectedCLISteps = append(report.ProtectedCLISteps, probeStep)

		if vendorInstalled {
			// Generate APP_KEY, boot Artisan, run migrations, and execute PHPUnit feature tests against ENCRYPTED app!
			artisanCmds := []struct {
				name    string
				cmdDesc string
				args    []string
			}{
				{"protected_artisan_key_generate", "php artisan key:generate --force --no-interaction", []string{"artisan", "key:generate", "--force", "--no-interaction"}},
				{"protected_artisan_version", "php artisan --version", []string{"artisan", "--version"}},
				{"protected_artisan_migrate", "php artisan migrate --force --no-interaction", []string{"artisan", "migrate", "--force", "--no-interaction"}},
				{"protected_artisan_test", "php artisan test", []string{"artisan", "test"}},
			}
			for _, ac := range artisanCmds {
				execRes, cmdErr := runBoundedCommand(ctx, sandboxDir, phpBin, ac.args, liveEnv, cmdTimeout, defaultGateMaxOutputKB*1024)
				step := buildCommandStepResult(ac.name, ac.cmdDesc, execRes, cmdErr, maxStepReportOutputBytes, keyHex)
				if step.Passed {
					step.Summary = ac.cmdDesc + " succeeded against encrypted WALLPHP-ENV-V1 app"
				} else {
					step.Summary = fmt.Sprintf("%s failed against encrypted app (exit %d)", ac.cmdDesc, step.ExitCode)
				}
				report.ProtectedCLISteps = append(report.ProtectedCLISteps, step)
			}
		} else {
			smokePath := filepath.Join(sandboxDir, "tests", "smoke_bootstrap.php")
			if isRegularNonSymlinkFile(smokePath) {
				execRes, cmdErr := runBoundedCommand(ctx, sandboxDir, phpBin, []string{"tests/smoke_bootstrap.php"}, liveEnv, cmdTimeout, defaultGateMaxOutputKB*1024)
				step := buildCommandStepResult("protected_blueprint_smoke", "php tests/smoke_bootstrap.php", execRes, cmdErr, maxStepReportOutputBytes, keyHex)
				if step.Passed && !verifySmokeStatusOK(execRes.Stdout) {
					step.Passed = false
					step.Summary = "protected smoke_bootstrap.php exited 0 but did not emit JSON status=ok"
				} else if step.Passed {
					step.Summary = "protected offline blueprint smoke_bootstrap.php passed with status=ok"
				} else {
					step.Summary = fmt.Sprintf("protected smoke_bootstrap.php failed (exit %d)", step.ExitCode)
				}
				report.ProtectedCLISteps = append(report.ProtectedCLISteps, step)
			}
		}

		// Execute live HTTP probes against encrypted Laravel app when req.TestHTTP is true.
		if req.TestHTTP {
			probes := runProtectedLaravelHTTPProbes(ctx, phpBin, sandboxDir, keyHex, strictVal, cmdTimeout)
			report.ProtectedHTTPProbes = probes
		}

		// Execute 4/4 fail-closed live anti-tamper checks inside ephemeral sandbox (saving/restoring mutated stub cleanly).
		tamperResults := runProtectedLaravelTamperChecks(
			ctx,
			phpBin,
			sandboxDir,
			probePath,
			probeInfo,
			aesKey,
			keyHex,
			strictVal,
			cmdTimeout,
		)
		report.TamperChecks = tamperResults
		allTamperOK := len(tamperResults) == 4
		for _, tr := range tamperResults {
			if !tr.Passed {
				allTamperOK = false
			}
		}
		report.AllTamperChecksPassed = allTamperOK
	}

	// 6. Independently verify 100% source immutability AND 100% signed ProtectedOutDir immutability.
	postSourceDigest, err := genComputeProjectTreeSHA256(ctx, resolvedProject)
	if err != nil {
		return LiveLaravelValidationReport{}, fmt.Errorf("codegen: compute post-validation source digest: %w", err)
	}
	postProtectedDigest, err := genComputeProjectTreeSHA256(ctx, buildRes.OutputDir)
	if err != nil {
		return LiveLaravelValidationReport{}, fmt.Errorf("codegen: compute post-validation protected digest: %w", err)
	}

	report.SourceUnchanged = buildRes.SourceUnchanged && (postSourceDigest == preSourceDigest)
	if !report.SourceUnchanged {
		report.Warnings = append(report.Warnings, "source immutability verification failed: ProjectDir digest changed")
	}
	protectedUnchanged := (postProtectedDigest == preProtectedDigest)
	if !protectedUnchanged {
		report.Warnings = append(report.Warnings, "protected output immutability verification failed: ProtectedOutDir digest changed during validation")
	}

	// 7. Compute overall Passed and honest QualityLabel progression.
	nativeOK := !req.RunNativeGates || report.NativeGates.Passed
	securityOK := securityAudit.Passed

	protectedCLIOK := len(report.ProtectedCLISteps) > 0
	for _, st := range report.ProtectedCLISteps {
		if !st.Executed || !st.Passed {
			protectedCLIOK = false
			break
		}
	}

	protectedHTTPOK := true
	if req.TestHTTP {
		protectedHTTPOK = len(report.ProtectedHTTPProbes) == 3
		for _, p := range report.ProtectedHTTPProbes {
			if !p.Passed {
				protectedHTTPOK = false
				break
			}
		}
	}

	strictGuardOK := !hostHasBlockedIntrospection || report.StrictRuntimeRejectedXdebug

	if nativeOK &&
		securityOK &&
		report.SourceUnchanged &&
		protectedUnchanged &&
		report.ZeroPlaintextPass &&
		report.ManifestVerified &&
		protectedCLIOK &&
		protectedHTTPOK &&
		report.AllTamperChecksPassed &&
		strictGuardOK {
		report.Passed = true
		report.QualityLabel = QualityDeploymentValidated
	} else {
		report.Passed = false
	}

	return report, nil
}

// --- Input validation and filesystem containment helpers ---

func checkCrossPlatformTraversal(raw string) error {
	if strings.ContainsRune(raw, '\x00') {
		return errors.New("path contains NUL byte")
	}
	normalized := strings.ReplaceAll(raw, "\\", "/")
	for _, seg := range strings.Split(normalized, "/") {
		if seg == ".." {
			return errors.New("path traversal ('..') is forbidden")
		}
	}
	return nil
}

func resolveValidatedProjectDir(rawDir string) (string, error) {
	trimmed := strings.TrimSpace(rawDir)
	if trimmed == "" {
		return "", fmt.Errorf("%w: invalid project_dir: target directory is required", ErrInvalidSpec)
	}
	if err := checkCrossPlatformTraversal(trimmed); err != nil {
		return "", fmt.Errorf("%w: invalid project_dir: %v", ErrInvalidSpec, err)
	}
	resolved, err := resolveAuditRootDir(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: invalid project_dir: %v", ErrInvalidSpec, err)
	}
	return resolved, nil
}

func validateProtectedOutDirIsolation(resolvedProject, rawOutDir string) (resolvedOut string, absOut string, err error) {
	trimmed := strings.TrimSpace(rawOutDir)
	if trimmed == "" {
		return "", "", fmt.Errorf("%w: protected_out_dir is required", ErrUnsafeOutputDir)
	}
	if err := checkCrossPlatformTraversal(trimmed); err != nil {
		return "", "", fmt.Errorf("%w: protected_out_dir: %v", ErrUnsafeOutputDir, err)
	}
	if err := validateSafePathInput(trimmed); err != nil {
		return "", "", fmt.Errorf("%w: protected_out_dir: %v", ErrUnsafeOutputDir, err)
	}
	cleaned := filepath.Clean(trimmed)
	if cleaned == "." || cleaned == string(filepath.Separator) {
		return "", "", fmt.Errorf("%w: refusing root or current directory as protected_out_dir %q", ErrUnsafeOutputDir, rawOutDir)
	}
	if err := CheckOutputDirSafety(cleaned); err != nil {
		return "", "", err
	}
	absOut, err = filepath.Abs(cleaned)
	if err != nil {
		return "", "", fmt.Errorf("%w: resolve protected_out_dir: %v", ErrUnsafeOutputDir, err)
	}
	resolvedOut, err = resolvePathThroughExistingAncestor(absOut)
	if err != nil {
		return "", "", fmt.Errorf("%w: canonicalize protected_out_dir: %v", ErrUnsafeOutputDir, err)
	}
	if pathsOverlapStrict(resolvedProject, resolvedOut) {
		return "", "", fmt.Errorf("%w: protected_out_dir %q must not overlap project_dir %q", ErrUnsafeOutputDir, resolvedOut, resolvedProject)
	}
	return resolvedOut, absOut, nil
}

func resolvePathThroughExistingAncestor(absPath string) (string, error) {
	cur := absPath
	var tail []string
	for {
		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 && cur == absPath {
				return "", errors.New("target path must not be a symlink")
			}
			resolvedBase, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				return "", evalErr
			}
			res := resolvedBase
			for i := len(tail) - 1; i >= 0; i-- {
				res = filepath.Join(res, tail[i])
			}
			return filepath.Clean(res), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(absPath), nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func pathsOverlapStrict(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		if strings.EqualFold(ca, cb) {
			return true
		}
	} else if ca == cb {
		return true
	}
	return isSameOrSubpath(ca, cb) || isSameOrSubpath(cb, ca)
}

func isSameOrSubpath(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || strings.HasPrefix(rel, "../") || strings.HasPrefix(rel, "..\\") {
		return false
	}
	return true
}

func resolveAuxiliaryZIPPath(resolvedProject, resolvedOut, absOut string) (string, func(), error) {
	parentDir := filepath.Dir(absOut)
	candidate := filepath.Join(parentDir, filepath.Base(absOut)+".zip")
	if resolvedCand, err := resolvePathThroughExistingAncestor(candidate); err == nil {
		if !pathsOverlapStrict(resolvedProject, resolvedCand) && !pathsOverlapStrict(resolvedOut, resolvedCand) {
			if info, statErr := os.Lstat(candidate); errors.Is(statErr, os.ErrNotExist) || (statErr == nil && info.Mode().IsRegular() && info.Mode()&os.ModeSymlink == 0) {
				return candidate, nil, nil
			}
		}
	}

	tmpDir, err := os.MkdirTemp("", "wallphp-laravel-zip-*")
	if err != nil {
		return "", nil, fmt.Errorf("codegen: create auxiliary zip dir: %w", err)
	}
	cleanup := func() {
		_ = os.RemoveAll(tmpDir)
	}
	return filepath.Join(tmpDir, filepath.Base(absOut)+".zip"), cleanup, nil
}

func resolveRequestedPHPBinary(configured string) (string, error) {
	trimmed := strings.TrimSpace(configured)
	if trimmed != "" {
		resolved, err := runtimephp.ValidateBinary(trimmed)
		if err != nil {
			return "", fmt.Errorf("%w: invalid php_binary %q: %v", ErrToolUnavailable, trimmed, err)
		}
		return resolved, nil
	}
	return ResolvePHPBinary(""), nil
}

func resolveRequestedComposerBinary(configured string) (string, error) {
	trimmed := strings.TrimSpace(configured)
	if trimmed != "" {
		resolved, err := ResolveComposerBinary(trimmed)
		if err != nil {
			return "", err
		}
		return resolved, nil
	}
	resolved, err := ResolveComposerBinary("")
	if err != nil {
		return "", nil
	}
	return resolved, nil
}

func isRegularNonSymlinkFile(fullPath string) bool {
	info, err := os.Lstat(fullPath)
	return err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular()
}

func isRegularNonSymlinkDir(fullPath string) bool {
	info, err := os.Lstat(fullPath)
	return err == nil && info.Mode()&os.ModeSymlink == 0 && info.IsDir()
}

func detectVendorInstalled(resolvedProject string) bool {
	vendorDir := filepath.Join(resolvedProject, "vendor")
	if !isRegularNonSymlinkDir(vendorDir) {
		return false
	}
	return isRegularNonSymlinkFile(filepath.Join(vendorDir, "autoload.php"))
}

func detectLaravelVersion(resolvedProject string, vendorInstalled bool) string {
	if ver, ok := genReadLaravelVersionFromLock(filepath.Join(resolvedProject, "composer.lock")); ok {
		return ver
	}
	composerPath := filepath.Join(resolvedProject, "composer.json")
	info, err := os.Lstat(composerPath)
	if err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
		data, oversized, readErr := readRegularFileBounded(composerPath, info, maxComposerJSONReadBytes)
		if readErr == nil && !oversized && len(data) > 0 {
			var doc struct {
				Require map[string]string `json:"require"`
			}
			if json.Unmarshal(data, &doc) == nil {
				if constraint := strings.TrimSpace(doc.Require["laravel/framework"]); constraint != "" {
					if !vendorInstalled {
						return constraint + " (blueprint)"
					}
					return constraint
				}
			}
		}
	}
	if !vendorInstalled {
		return DefaultLaravelConstraint + " (blueprint)"
	}
	return "unknown"
}

// --- Native gate steps (PHP lint, isolated Artisan gates, offline blueprint smoke) ---

func runPHPSyntaxLintStep(
	ctx context.Context,
	resolvedProject, phpBin string,
	timeout time.Duration,
	maxOutBytes, reportOutLimit int,
) GateStepResult {
	started := time.Now()
	files, walkErr := collectFirstPartyPHPFiles(ctx, resolvedProject)
	if walkErr != nil {
		return GateStepResult{
			Name:       "php_lint",
			Command:    "php -l <first-party php files + artisan>",
			Executed:   true,
			Passed:     false,
			ExitCode:   -1,
			DurationMS: time.Since(started).Milliseconds(),
			Summary:    fmt.Sprintf("failed to enumerate PHP files: %v", walkErr),
		}
	}
	if len(files) == 0 {
		return GateStepResult{
			Name:       "php_lint",
			Command:    "php -l <first-party php files + artisan>",
			Executed:   true,
			Passed:     false,
			ExitCode:   1,
			DurationMS: time.Since(started).Milliseconds(),
			Summary:    "no first-party PHP files found to lint",
		}
	}

	lintFailed := 0
	var failDetails strings.Builder
	for _, relPath := range files {
		if err := ctx.Err(); err != nil {
			return GateStepResult{
				Name:       "php_lint",
				Command:    "php -l <first-party php files + artisan>",
				Executed:   true,
				Passed:     false,
				ExitCode:   -1,
				DurationMS: time.Since(started).Milliseconds(),
				Summary:    fmt.Sprintf("php lint cancelled: %v", err),
			}
		}
		execRes, cmdErr := runBoundedCommand(ctx, resolvedProject, phpBin, []string{"-l", filepath.FromSlash(relPath)}, nil, timeout, maxOutBytes)
		if cmdErr != nil || execRes.ExitCode != 0 {
			lintFailed++
			if failDetails.Len() < reportOutLimit {
				msg := genBoundedErrorSnippet(execRes.Stderr, execRes.Stdout)
				if cmdErr != nil {
					msg = cmdErr.Error()
				}
				fmt.Fprintf(&failDetails, "%s: %s\n", relPath, msg)
			}
		}
	}

	exitCode := 0
	if lintFailed > 0 {
		exitCode = 1
	}
	return GateStepResult{
		Name:       "php_lint",
		Command:    "php -l <first-party php files + artisan>",
		Executed:   true,
		Passed:     lintFailed == 0,
		ExitCode:   exitCode,
		DurationMS: time.Since(started).Milliseconds(),
		Summary:    fmt.Sprintf("Linted %d first-party PHP files (%d failed)", len(files), lintFailed),
		Output:     truncateText(failDetails.String(), reportOutLimit),
	}
}

func collectFirstPartyPHPFiles(ctx context.Context, resolvedProject string) ([]string, error) {
	files := make([]string, 0, 32)
	var walk func(absDir, relDir string) error
	walk = func(absDir, relDir string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := os.ReadDir(absDir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			name := entry.Name()
			if name == "" || name == "." || name == ".." {
				continue
			}
			relPath := name
			if relDir != "" {
				relPath = relDir + "/" + name
			}
			fullPath := filepath.Join(absDir, name)
			if !isPathWithinAuditRoot(resolvedProject, fullPath) {
				continue
			}
			info, lErr := os.Lstat(fullPath)
			if lErr != nil || info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			if info.IsDir() {
				switch strings.ToLower(relPath) {
				case "vendor", "node_modules", ".git", "storage":
					continue
				}
				if strings.EqualFold(name, "node_modules") {
					continue
				}
				if err := walk(fullPath, relPath); err != nil {
					return err
				}
				continue
			}
			if !info.Mode().IsRegular() {
				continue
			}
			lowerRel := strings.ToLower(relPath)
			if relPath == "artisan" || strings.HasSuffix(lowerRel, ".php") {
				files = append(files, relPath)
			}
		}
		return nil
	}

	if err := walk(resolvedProject, ""); err != nil {
		return nil, err
	}
	sort.Strings(files)
	return files, nil
}

func runIsolatedArtisanGates(
	ctx context.Context,
	resolvedProject, phpBin, compBin string,
	runComposerAudit bool,
	timeout time.Duration,
	maxOutBytes, reportOutLimit int,
) (steps []GateStepResult, bootOK bool, testsOK bool, composerAuditOK bool, warnings []string, err error) {
	gateScratch, err := os.MkdirTemp("", "wallphp-laravel-gate-*")
	if err != nil {
		return nil, false, false, false, nil, fmt.Errorf("codegen: create isolated gate scratch dir: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(gateScratch)
	}()

	skipTop := map[string]bool{".git": true, "node_modules": true}
	if err := copyTreeSafe(ctx, resolvedProject, gateScratch, skipTop); err != nil {
		return nil, false, false, false, nil, fmt.Errorf("codegen: copy project into isolated gate scratch: %w", err)
	}
	if err := ensureLaravelRuntimeDirs(gateScratch); err != nil {
		return nil, false, false, false, nil, fmt.Errorf("codegen: prepare gate scratch runtime dirs: %w", err)
	}
	if err := prepareEphemeralLaravelEnvAndSQLite(gateScratch); err != nil {
		return nil, false, false, false, nil, fmt.Errorf("codegen: prepare gate scratch .env and sqlite: %w", err)
	}

	steps = make([]GateStepResult, 0, 12)
	bootOK = true
	composerAuditOK = true

	bootSpecs := []struct {
		name    string
		cmdDesc string
		args    []string
	}{
		{"artisan_key_generate", "php artisan key:generate --force --no-interaction", []string{"artisan", "key:generate", "--force", "--no-interaction"}},
		{"artisan_version", "php artisan --version", []string{"artisan", "--version"}},
		{"artisan_about", "php artisan about --json", []string{"artisan", "about", "--json"}},
		{"artisan_migrate_up", "php artisan migrate --force --no-interaction", []string{"artisan", "migrate", "--force", "--no-interaction"}},
		{"artisan_migrate_rollback", "php artisan migrate:rollback --force --no-interaction", []string{"artisan", "migrate:rollback", "--force", "--no-interaction"}},
		{"artisan_migrate_reapply", "php artisan migrate --force --no-interaction", []string{"artisan", "migrate", "--force", "--no-interaction"}},
		{"artisan_config_cache", "php artisan config:cache --no-interaction", []string{"artisan", "config:cache", "--no-interaction"}},
		{"artisan_route_cache", "php artisan route:cache --no-interaction", []string{"artisan", "route:cache", "--no-interaction"}},
		{"artisan_view_cache", "php artisan view:cache --no-interaction", []string{"artisan", "view:cache", "--no-interaction"}},
		{"artisan_optimize_clear", "php artisan optimize:clear --no-interaction", []string{"artisan", "optimize:clear", "--no-interaction"}},
	}

	for _, sp := range bootSpecs {
		execRes, cmdErr := runBoundedCommand(ctx, gateScratch, phpBin, sp.args, nil, timeout, maxOutBytes)
		step := buildCommandStepResult(sp.name, sp.cmdDesc, execRes, cmdErr, reportOutLimit, "")
		if sp.name == "artisan_about" && step.Passed {
			var aboutPayload map[string]any
			if jErr := json.Unmarshal(bytes.TrimSpace(execRes.Stdout), &aboutPayload); jErr != nil || len(aboutPayload) == 0 {
				step.Passed = false
				step.Summary = "php artisan about --json did not return valid JSON metadata"
			}
		}
		if step.Passed {
			step.Summary = sp.cmdDesc + " passed"
		} else {
			bootOK = false
			if step.Summary == "" {
				step.Summary = fmt.Sprintf("%s failed (exit %d)", sp.cmdDesc, step.ExitCode)
			}
		}
		steps = append(steps, step)
	}

	// Execute real PHPUnit feature tests inside isolated gateScratch.
	testExec, testErr := runBoundedCommand(ctx, gateScratch, phpBin, []string{"artisan", "test"}, nil, timeout, maxOutBytes)
	testStep := buildCommandStepResult("artisan_test", "php artisan test", testExec, testErr, reportOutLimit, "")
	if testStep.Passed {
		testStep.Summary = "Laravel PHPUnit feature test suite passed"
		testsOK = true
	} else {
		testStep.Summary = fmt.Sprintf("php artisan test failed (exit %d)", testStep.ExitCode)
	}
	steps = append(steps, testStep)

	// Optional Composer vulnerability audit.
	if runComposerAudit {
		if compBin == "" {
			warnings = append(warnings, "Composer binary unavailable; skipped composer audit")
			steps = append(steps, GateStepResult{
				Name:     "composer_audit",
				Command:  "composer audit --format=json --no-interaction --no-ansi",
				Executed: false,
				Passed:   true,
				Skipped:  true,
				Summary:  "Composer unavailable; skipped composer audit",
			})
		} else {
			auditStep, auditOK, auditWarn := runComposerAuditStep(ctx, gateScratch, compBin, timeout, maxOutBytes, reportOutLimit)
			steps = append(steps, auditStep)
			composerAuditOK = auditOK
			if auditWarn != "" {
				warnings = append(warnings, auditWarn)
			}
		}
	}

	return steps, bootOK, testsOK, composerAuditOK, warnings, nil
}

func runComposerAuditStep(
	ctx context.Context,
	workDir, compBin string,
	timeout time.Duration,
	maxOutBytes, reportOutLimit int,
) (step GateStepResult, passed bool, warning string) {
	args := []string{"audit", "--format=json", "--no-interaction", "--no-ansi"}
	execRes, cmdErr := runBoundedCommand(ctx, workDir, compBin, args, nil, timeout, maxOutBytes)
	step = buildCommandStepResult("composer_audit", "composer audit --format=json --no-interaction --no-ansi", execRes, cmdErr, reportOutLimit, "")

	if cmdErr == nil && execRes.ExitCode == 0 {
		step.Summary = "composer audit reported 0 security advisories"
		return step, true, ""
	}

	combinedLower := strings.ToLower(string(execRes.Stderr) + "\n" + string(execRes.Stdout))
	if isComposerOfflineError(combinedLower) {
		step.Skipped = true
		step.Passed = true
		step.Summary = "composer audit skipped (advisory API unreachable offline)"
		return step, true, "composer audit skipped due to network/offline unavailability"
	}

	// Parse Composer audit JSON to distinguish security advisories vs abandoned-only notices.
	var auditDoc struct {
		Advisories map[string]any `json:"advisories"`
		Abandoned  map[string]any `json:"abandoned"`
	}
	if jErr := json.Unmarshal(bytes.TrimSpace(execRes.Stdout), &auditDoc); jErr == nil {
		advCount := len(auditDoc.Advisories)
		abandonedCount := len(auditDoc.Abandoned)
		if advCount == 0 && abandonedCount > 0 {
			step.Passed = true
			step.Summary = fmt.Sprintf("composer audit reported 0 security advisories (%d abandoned package notices)", abandonedCount)
			return step, true, fmt.Sprintf("composer audit noted %d abandoned package(s)", abandonedCount)
		}
		if advCount > 0 {
			step.Passed = false
			step.Summary = fmt.Sprintf("composer audit reported security advisories in %d package(s)", advCount)
			return step, false, ""
		}
	}

	step.Passed = false
	step.Summary = fmt.Sprintf("composer audit failed (exit %d)", step.ExitCode)
	return step, false, ""
}

func isComposerOfflineError(lowerOutput string) bool {
	markers := []string{
		"could not resolve host",
		"curl error",
		"network is unreachable",
		"connection timed out",
		"failed to download",
		"temporary failure in name resolution",
		"could not fetch",
		"connection refused",
		"offline",
	}
	for _, m := range markers {
		if strings.Contains(lowerOutput, m) {
			return true
		}
	}
	return false
}

func runIsolatedBlueprintSmokeStep(
	ctx context.Context,
	resolvedProject, phpBin string,
	timeout time.Duration,
	maxOutBytes, reportOutLimit int,
) (GateStepResult, error) {
	gateScratch, err := os.MkdirTemp("", "wallphp-laravel-gate-*")
	if err != nil {
		return GateStepResult{}, fmt.Errorf("codegen: create isolated blueprint smoke scratch: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(gateScratch)
	}()

	skipTop := map[string]bool{".git": true, "node_modules": true, "vendor": true}
	if err := copyTreeSafe(ctx, resolvedProject, gateScratch, skipTop); err != nil {
		return GateStepResult{}, fmt.Errorf("codegen: copy blueprint into isolated scratch: %w", err)
	}

	execRes, cmdErr := runBoundedCommand(ctx, gateScratch, phpBin, []string{"tests/smoke_bootstrap.php"}, nil, timeout, maxOutBytes)
	step := buildCommandStepResult("blueprint_smoke_bootstrap", "php tests/smoke_bootstrap.php", execRes, cmdErr, reportOutLimit, "")
	if step.Passed && !verifySmokeStatusOK(execRes.Stdout) {
		step.Passed = false
		step.Summary = "tests/smoke_bootstrap.php exited 0 without JSON status=\"ok\""
	} else if step.Passed {
		step.Summary = "Offline blueprint smoke_bootstrap.php passed with JSON status=\"ok\""
	} else {
		step.Summary = fmt.Sprintf("tests/smoke_bootstrap.php failed (exit %d)", step.ExitCode)
	}
	return step, nil
}

func verifySmokeStatusOK(stdout []byte) bool {
	trimmed := bytes.TrimSpace(stdout)
	if len(trimmed) == 0 {
		return false
	}
	var payload map[string]any
	if err := json.Unmarshal(trimmed, &payload); err == nil {
		if status, ok := payload["status"].(string); ok && status == "ok" {
			return true
		}
	}
	return bytes.Contains(trimmed, []byte(`"status":"ok"`))
}

// --- Protected Laravel validation helpers (zero-plaintext, probes, HTTP, 4/4 tamper checks) ---

func isPreservedLaravelEntrypoint(relPath string) bool {
	switch relPath {
	case "public/index.php", "artisan", "bootstrap/app.php", "bootstrap/providers.php",
		"composer.json", "composer.lock", ".env.example":
		return true
	}
	prefixes := []string{
		"config/",
		"routes/",
		"database/migrations/",
		"database/seeders/",
		"resources/views/",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(relPath, p) {
			return true
		}
	}
	return false
}

func verifyZeroPlaintextInProtectedOutput(protectedRoot string, protectedRelPaths []string) (bool, []string) {
	if len(protectedRelPaths) == 0 {
		return false, []string{"no protected files found in protection build output"}
	}
	var violations []string
	for _, rel := range protectedRelPaths {
		fullPath := filepath.Join(protectedRoot, filepath.FromSlash(rel))
		info, err := os.Lstat(fullPath)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			violations = append(violations, fmt.Sprintf("%s: missing or non-regular protected artifact", rel))
			continue
		}
		data, oversized, readErr := readRegularFileBounded(fullPath, info, maxProtectedStubReadBytes)
		if readErr != nil || oversized {
			violations = append(violations, fmt.Sprintf("%s: unable to read protected artifact (%v)", rel, readErr))
			continue
		}
		if _, parseErr := protection.ParseProtectedPHPStub(data); parseErr != nil {
			violations = append(violations, fmt.Sprintf("%s: not a valid WALLPHP-ENV-V1 sealed stub (%v)", rel, parseErr))
			continue
		}
		text := string(data)
		for _, marker := range proprietaryPlaintextMarkers {
			if strings.Contains(text, marker) {
				violations = append(violations, fmt.Sprintf("%s: proprietary plaintext marker %q leaked into protected output", rel, marker))
			}
		}
	}
	return len(violations) == 0, violations
}

type laravelProbeTargets struct {
	EntityName       string
	PricingRelPath   string
	PolicyRelPath    string
	HasPricingDomain bool
	FallbackFiles    []string
}

func discoverLaravelProbeTargets(protectedFiles []string) laravelProbeTargets {
	res := laravelProbeTargets{
		FallbackFiles: make([]string, 0, len(protectedFiles)),
	}
	for _, rel := range protectedFiles {
		if strings.HasSuffix(strings.ToLower(rel), ".php") {
			res.FallbackFiles = append(res.FallbackFiles, rel)
		}
		if strings.HasPrefix(rel, "app/Services/") && strings.HasSuffix(rel, "PricingService.php") {
			candidate := strings.TrimSuffix(strings.TrimPrefix(rel, "app/Services/"), "PricingService.php")
			if reEntityName.MatchString(candidate) && res.PricingRelPath == "" {
				res.EntityName = candidate
				res.PricingRelPath = rel
			}
		}
		if strings.HasPrefix(rel, "app/Domain/") && strings.HasSuffix(rel, "PolicyEngine.php") {
			if res.PolicyRelPath == "" {
				res.PolicyRelPath = rel
			}
		}
	}

	// Prefer matching PolicyEngine for discovered EntityName if multiple exist.
	if res.EntityName != "" {
		exactPolicy := "app/Domain/" + res.EntityName + "PolicyEngine.php"
		for _, rel := range protectedFiles {
			if rel == exactPolicy {
				res.PolicyRelPath = exactPolicy
				break
			}
		}
	}
	if res.EntityName != "" && res.PricingRelPath != "" && res.PolicyRelPath != "" {
		res.HasPricingDomain = true
	}
	return res
}

func renderSandboxProbeScript(info laravelProbeTargets, vendorInstalled bool) string {
	var b strings.Builder
	b.WriteString("<?php\n")
	b.WriteString("declare(strict_types=1);\n\n")

	if info.HasPricingDomain {
		if vendorInstalled {
			b.WriteString("require_once __DIR__ . '/vendor/autoload.php';\n")
		} else {
			fmt.Fprintf(&b, "require_once __DIR__ . '/%s';\n", info.PolicyRelPath)
			fmt.Fprintf(&b, "require_once __DIR__ . '/%s';\n", info.PricingRelPath)
		}
		fmt.Fprintf(&b, "$policy = new \\App\\Domain\\%sPolicyEngine();\n", info.EntityName)
		fmt.Fprintf(&b, "$service = new \\App\\Services\\%sPricingService($policy);\n", info.EntityName)
		b.WriteString("$quote = method_exists($service, 'calculateQuote') ? $service->calculateQuote('pro-workstation', 5) : $service->quote('pro-workstation', 5);\n")
		b.WriteString("echo json_encode($quote, JSON_THROW_ON_ERROR) . \"\\n\";\n")
		return b.String()
	}

	if vendorInstalled {
		b.WriteString("require_once __DIR__ . '/vendor/autoload.php';\n")
	}
	for i := 0; i < len(info.FallbackFiles) && i < 2; i++ {
		fmt.Fprintf(&b, "require_once __DIR__ . '/%s';\n", info.FallbackFiles[i])
	}
	b.WriteString("echo json_encode(['status' => 'ok', 'protected_loaded' => true], JSON_THROW_ON_ERROR) . \"\\n\";\n")
	return b.String()
}

func runProtectedPricingProbeStep(
	ctx context.Context,
	sandboxDir, phpBin, probePath string,
	info laravelProbeTargets,
	liveEnv map[string]string,
	keyHex string,
	timeout time.Duration,
) GateStepResult {
	execRes, cmdErr := runBoundedCommand(ctx, sandboxDir, phpBin, []string{probePath}, liveEnv, timeout, defaultGateMaxOutputKB*1024)
	step := buildCommandStepResult("protected_pricing_probe", "php .wallphp_probe.php (encrypted PricingService)", execRes, cmdErr, maxStepReportOutputBytes, keyHex)
	if !step.Passed {
		step.Summary = fmt.Sprintf("encrypted PricingService CLI probe failed (exit %d)", step.ExitCode)
		return step
	}

	if info.HasPricingDomain {
		ok, detail := verifyQuoteJSON(execRes.Stdout)
		if !ok {
			step.Passed = false
			step.Summary = "encrypted PricingService probe output invalid: " + detail
			return step
		}
		step.Summary = "encrypted PricingService::calculateQuote('pro-workstation', 5) returned valid signed quote"
		return step
	}

	step.Summary = "encrypted protected artifacts loaded cleanly via WALLPHP-ENV-V1"
	return step
}

func verifyQuoteJSON(raw []byte) (bool, string) {
	trimmed := bytes.TrimSpace(raw)
	var doc map[string]any
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		return false, "response is not valid JSON"
	}
	allowed, ok := doc["policy_allowed"].(bool)
	if !ok || !allowed {
		return false, `expected "policy_allowed":true`
	}
	totalVal, ok := doc["total_cents"].(float64)
	if !ok || totalVal <= 0 {
		return false, `expected positive "total_cents"`
	}
	fp, ok := doc["quote_fingerprint"].(string)
	if !ok || strings.TrimSpace(fp) == "" {
		return false, `expected non-empty "quote_fingerprint"`
	}
	return true, ""
}

func runProtectedLaravelHTTPProbes(
	ctx context.Context,
	phpBin, sandboxDir, keyHex, strictVal string,
	timeout time.Duration,
) []LiveLaravelHTTPProbe {
	endpoints := []struct {
		path              string
		requireSecHeaders bool
		requireAIHeaders  bool
		requireQuoteJSON  bool
	}{
		{"/up", false, false, false},
		{"/api/health", true, true, false},
		{"/api/orders/quote?tier=pro-workstation&seats=5", true, true, true},
	}

	failAll := func(errMsg string) []LiveLaravelHTTPProbe {
		out := make([]LiveLaravelHTTPProbe, 0, len(endpoints))
		for _, ep := range endpoints {
			out = append(out, LiveLaravelHTTPProbe{
				Path:   ep.path,
				Method: http.MethodGet,
				Passed: false,
				Error:  redactSecret(errMsg, keyHex),
			})
		}
		return out
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return failAll(fmt.Sprintf("allocate ephemeral loopback port: %v", err))
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	listenAddr := fmt.Sprintf("127.0.0.1:%d", port)
	publicDir := filepath.Join(sandboxDir, "public")
	if !isRegularNonSymlinkDir(publicDir) {
		return failAll("sandbox public/ directory is missing")
	}

	serverTimeout := timeout
	if serverTimeout < 15*time.Second {
		serverTimeout = 15 * time.Second
	}
	serverCtx, cancelServer := context.WithTimeout(ctx, serverTimeout)
	defer cancelServer()

	cmd := exec.CommandContext(serverCtx, phpBin, "-S", listenAddr, "-t", publicDir)
	cmd.Dir = sandboxDir
	cmd.Stdin = nil
	cmd.Env = buildCommandEnv(map[string]string{
		protection.EnvEnvelopeKey:   keyHex,
		protection.EnvStrictRuntime: strictVal,
	})
	stdoutBuf := &syncLimitedBuffer{limit: 64 * 1024}
	stderrBuf := &syncLimitedBuffer{limit: 64 * 1024}
	cmd.Stdout = stdoutBuf
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		return failAll(fmt.Sprintf("start php built-in server: %v", err))
	}

	waitDone := make(chan error, 1)
	go func() {
		waitDone <- cmd.Wait()
	}()
	defer func() {
		cancelServer()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		<-waitDone
	}()

	// Wait until 127.0.0.1:<port> accepts TCP connections or process exits early.
	readyDeadline := time.Now().Add(defaultLiveHTTPServerStartWait)
	ready := false
	for time.Now().Before(readyDeadline) {
		select {
		case waitErr := <-waitDone:
			waitDone <- waitErr
			errOut := redactSecret(strings.TrimSpace(string(stderrBuf.Bytes())), keyHex)
			return failAll(fmt.Sprintf("php -S exited before listening (%v): %s", waitErr, truncateText(errOut, 300)))
		case <-serverCtx.Done():
			return failAll(fmt.Sprintf("context cancelled waiting for php -S: %v", serverCtx.Err()))
		default:
		}

		conn, dialErr := net.DialTimeout("tcp", listenAddr, 100*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			ready = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		return failAll("timed out waiting for php -S loopback listener")
	}

	transport := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Timeout:   defaultLiveHTTPRequestTimeout,
		Transport: transport,
	}

	probes := make([]LiveLaravelHTTPProbe, 0, len(endpoints))
	for _, ep := range endpoints {
		started := time.Now()
		probe := LiveLaravelHTTPProbe{
			Path:   ep.path,
			Method: http.MethodGet,
		}

		targetURL := fmt.Sprintf("http://%s%s", listenAddr, ep.path)
		req, reqErr := http.NewRequestWithContext(serverCtx, http.MethodGet, targetURL, nil)
		if reqErr != nil {
			probe.Error = fmt.Sprintf("build request: %v", reqErr)
			probe.DurationMS = time.Since(started).Milliseconds()
			probes = append(probes, probe)
			continue
		}
		req.Header.Set("Accept", "application/json")

		resp, doErr := client.Do(req)
		if doErr != nil {
			probe.Error = redactSecret(fmt.Sprintf("http GET %s: %v", ep.path, doErr), keyHex)
			probe.DurationMS = time.Since(started).Milliseconds()
			probes = append(probes, probe)
			continue
		}

		bodyBytes, readErr := io.ReadAll(io.LimitReader(resp.Body, maxHTTPProbeBodyBytes))
		_ = resp.Body.Close()
		probe.DurationMS = time.Since(started).Milliseconds()
		probe.StatusCode = resp.StatusCode

		if readErr != nil {
			probe.Error = fmt.Sprintf("read body: %v", readErr)
			probes = append(probes, probe)
			continue
		}

		hdrs := make(map[string]string, len(resp.Header))
		for k, vals := range resp.Header {
			hdrs[k] = redactSecret(strings.Join(vals, ", "), keyHex)
		}
		probe.Headers = hdrs
		probe.BodyPreview = redactSecret(truncateText(strings.TrimSpace(string(bodyBytes)), maxHTTPProbePreviewBytes), keyHex)

		xFrame := strings.TrimSpace(resp.Header.Get("X-Frame-Options"))
		xNoSniff := strings.TrimSpace(resp.Header.Get("X-Content-Type-Options"))
		contentUsage := strings.ToLower(resp.Header.Get("Content-Usage"))
		xRobots := strings.ToLower(resp.Header.Get("X-Robots-Tag"))

		probe.SecurityHeadersOK = strings.EqualFold(xFrame, "SAMEORIGIN") && strings.EqualFold(xNoSniff, "nosniff")
		probe.AIDirectiveHeaders = strings.Contains(contentUsage, "train-ai=n") && strings.Contains(xRobots, "noai")

		passed := resp.StatusCode == http.StatusOK
		if ep.requireSecHeaders && !probe.SecurityHeadersOK {
			passed = false
			probe.Error = "missing required security headers (X-Frame-Options: SAMEORIGIN and X-Content-Type-Options: nosniff)"
		}
		if ep.requireAIHeaders && !probe.AIDirectiveHeaders {
			passed = false
			if probe.Error != "" {
				probe.Error += "; "
			}
			probe.Error += "missing required AI opt-out headers (Content-Usage train-ai=n and X-Robots-Tag noai)"
		}
		if ep.requireQuoteJSON {
			if ok, detail := verifyQuoteJSON(bodyBytes); !ok {
				passed = false
				if probe.Error != "" {
					probe.Error += "; "
				}
				probe.Error += "quote body validation failed: " + detail
			}
		}
		probe.Passed = passed
		probes = append(probes, probe)
	}

	return probes
}

func runProtectedLaravelTamperChecks(
	ctx context.Context,
	phpBin, sandboxDir, probePath string,
	info laravelProbeTargets,
	validKey []byte,
	validKeyHex, strictVal string,
	timeout time.Duration,
) []protection.TamperTestResult {
	var targetA, targetB string
	if info.HasPricingDomain {
		targetA = info.PricingRelPath
		targetB = info.PolicyRelPath
	} else {
		if len(info.FallbackFiles) >= 1 {
			targetA = info.FallbackFiles[0]
		}
		if len(info.FallbackFiles) >= 2 {
			targetB = info.FallbackFiles[1]
		}
	}

	results := make([]protection.TamperTestResult, 0, 4)

	// 1. tamper_ciphertext_flip: flip 1 bit in encrypted PricingService envelope -> MUST fail closed.
	results = append(results, runLaravelTamperCiphertextFlip(ctx, phpBin, sandboxDir, probePath, targetA, validKeyHex, strictVal, timeout))

	// 2. wrong_decryption_key: supply a different 32-byte AES-256 key -> MUST fail closed.
	results = append(results, runLaravelTamperWrongKey(ctx, phpBin, sandboxDir, probePath, targetA, validKey, validKeyHex, strictVal, timeout))

	// 3. missing_runtime_key: unset WALLPHP_ENVELOPE_KEY -> MUST fail closed.
	results = append(results, runLaravelTamperMissingKey(ctx, phpBin, sandboxDir, probePath, targetA, validKeyHex, strictVal, timeout))

	// 4. cross_file_aad_swap: swap encrypted PolicyEngine payload into PricingService -> MUST fail closed on AAD path mismatch!
	results = append(results, runLaravelTamperCrossFileSwap(ctx, phpBin, sandboxDir, probePath, targetB, targetA, validKeyHex, strictVal, timeout))

	return results
}

func runLaravelTamperCiphertextFlip(
	ctx context.Context,
	phpBin, sandboxDir, probePath, targetRel, validKeyHex, strictVal string,
	timeout time.Duration,
) protection.TamperTestResult {
	res := protection.TamperTestResult{
		Name:       protection.TamperTestCiphertextFlip,
		TargetFile: targetRel,
	}
	if targetRel == "" {
		res.Detail = "no protected target file available for ciphertext bit-flip test"
		return res
	}

	targetAbs := filepath.Join(sandboxDir, filepath.FromSlash(targetRel))
	origBytes, err := os.ReadFile(targetAbs)
	if err != nil {
		res.Detail = fmt.Sprintf("read target stub: %v", err)
		return res
	}
	defer func() {
		_ = os.WriteFile(targetAbs, origBytes, 0o644)
	}()

	payloadB64, err := protection.ParseProtectedPHPStub(origBytes)
	if err != nil {
		res.Detail = fmt.Sprintf("parse target stub: %v", err)
		return res
	}
	raw, err := base64.StdEncoding.DecodeString(payloadB64)
	if err != nil || len(raw) == 0 {
		res.Detail = "decode envelope bytes for bit-flip failed"
		return res
	}
	raw[len(raw)-1] ^= 0x01
	mutatedStub, err := protection.RenderProtectedPHPStub(targetRel, base64.StdEncoding.EncodeToString(raw))
	if err != nil {
		res.Detail = fmt.Sprintf("render mutated stub: %v", err)
		return res
	}
	if err := os.WriteFile(targetAbs, mutatedStub, 0o644); err != nil {
		res.Detail = fmt.Sprintf("write mutated stub: %v", err)
		return res
	}

	execRes, cmdErr := runBoundedCommand(ctx, sandboxDir, phpBin, []string{probePath}, map[string]string{
		protection.EnvEnvelopeKey:   validKeyHex,
		protection.EnvStrictRuntime: strictVal,
	}, timeout, 64*1024)
	if cmdErr != nil {
		res.Detail = fmt.Sprintf("execution error: %v", cmdErr)
		return res
	}
	stderrStr := redactSecret(truncateText(string(execRes.Stderr), 512), validKeyHex)
	res.ExitCode = execRes.ExitCode
	res.Stderr = stderrStr
	res.Passed = execRes.ExitCode != 0 && strings.Contains(stderrStr, "WALLPHP-ENV-V1 fail-closed")
	if res.Passed {
		res.Detail = "1-bit ciphertext mutation rejected fail-closed by Ed25519/AES-GCM verification"
	} else {
		res.Detail = fmt.Sprintf("FAILURE: expected fail-closed rejection, got exit=%d", execRes.ExitCode)
	}
	return res
}

func runLaravelTamperWrongKey(
	ctx context.Context,
	phpBin, sandboxDir, probePath, targetRel string,
	validKey []byte,
	validKeyHex, strictVal string,
	timeout time.Duration,
) protection.TamperTestResult {
	res := protection.TamperTestResult{
		Name:       protection.TamperTestWrongKey,
		TargetFile: targetRel,
	}

	wrongKey, err := protection.GenerateEnvelopeKey()
	if err != nil {
		res.Detail = fmt.Sprintf("generate wrong AES-256 key: %v", err)
		return res
	}
	defer clear(wrongKey)
	if bytes.Equal(wrongKey, validKey) {
		wrongKey[0] ^= 0xFF
	}
	wrongHex, err := protection.EncodeEnvelopeKeyHex(wrongKey)
	if err != nil {
		res.Detail = fmt.Sprintf("encode wrong AES-256 key: %v", err)
		return res
	}

	execRes, cmdErr := runBoundedCommand(ctx, sandboxDir, phpBin, []string{probePath}, map[string]string{
		protection.EnvEnvelopeKey:   wrongHex,
		protection.EnvStrictRuntime: strictVal,
	}, timeout, 64*1024)
	if cmdErr != nil {
		res.Detail = fmt.Sprintf("execution error: %v", cmdErr)
		return res
	}
	stderrStr := redactSecret(redactSecret(truncateText(string(execRes.Stderr), 512), wrongHex), validKeyHex)
	res.ExitCode = execRes.ExitCode
	res.Stderr = stderrStr
	res.Passed = execRes.ExitCode != 0 && strings.Contains(stderrStr, "WALLPHP-ENV-V1 fail-closed")
	if res.Passed {
		res.Detail = "wrong 32-byte AES-256 runtime key rejected fail-closed by AES-256-GCM tag check"
	} else {
		res.Detail = fmt.Sprintf("FAILURE: expected fail-closed rejection for wrong key, got exit=%d", execRes.ExitCode)
	}
	return res
}

func runLaravelTamperMissingKey(
	ctx context.Context,
	phpBin, sandboxDir, probePath, targetRel, validKeyHex, strictVal string,
	timeout time.Duration,
) protection.TamperTestResult {
	res := protection.TamperTestResult{
		Name:       protection.TamperTestMissingKey,
		TargetFile: targetRel,
	}

	// Empty string in extraEnv explicitly unsets WALLPHP_ENVELOPE_KEY in runBoundedCommand.
	execRes, cmdErr := runBoundedCommand(ctx, sandboxDir, phpBin, []string{probePath}, map[string]string{
		protection.EnvEnvelopeKey:   "",
		protection.EnvStrictRuntime: strictVal,
	}, timeout, 64*1024)
	if cmdErr != nil {
		res.Detail = fmt.Sprintf("execution error: %v", cmdErr)
		return res
	}
	stderrStr := redactSecret(truncateText(string(execRes.Stderr), 512), validKeyHex)
	res.ExitCode = execRes.ExitCode
	res.Stderr = stderrStr
	res.Passed = execRes.ExitCode != 0 && strings.Contains(stderrStr, "WALLPHP-ENV-V1 fail-closed")
	if res.Passed {
		res.Detail = "missing WALLPHP_ENVELOPE_KEY rejected fail-closed"
	} else {
		res.Detail = fmt.Sprintf("FAILURE: expected fail-closed rejection for missing key, got exit=%d", execRes.ExitCode)
	}
	return res
}

func runLaravelTamperCrossFileSwap(
	ctx context.Context,
	phpBin, sandboxDir, probePath, sourceRel, targetRel, validKeyHex, strictVal string,
	timeout time.Duration,
) protection.TamperTestResult {
	res := protection.TamperTestResult{
		Name:       protection.TamperTestCrossFileSwap,
		TargetFile: targetRel,
	}
	if sourceRel == "" || targetRel == "" || sourceRel == targetRel {
		res.Detail = "requires two distinct protected files for cross-file AAD swap test"
		return res
	}

	sourceAbs := filepath.Join(sandboxDir, filepath.FromSlash(sourceRel))
	targetAbs := filepath.Join(sandboxDir, filepath.FromSlash(targetRel))

	sourceBytes, err := os.ReadFile(sourceAbs)
	if err != nil {
		res.Detail = fmt.Sprintf("read source stub %q: %v", sourceRel, err)
		return res
	}
	origTargetBytes, err := os.ReadFile(targetAbs)
	if err != nil {
		res.Detail = fmt.Sprintf("read target stub %q: %v", targetRel, err)
		return res
	}
	defer func() {
		_ = os.WriteFile(targetAbs, origTargetBytes, 0o644)
	}()

	sourcePayloadB64, err := protection.ParseProtectedPHPStub(sourceBytes)
	if err != nil {
		res.Detail = fmt.Sprintf("parse source stub %q: %v", sourceRel, err)
		return res
	}
	swappedStub, err := protection.RenderProtectedPHPStub(targetRel, sourcePayloadB64)
	if err != nil {
		res.Detail = fmt.Sprintf("render swapped stub for %q: %v", targetRel, err)
		return res
	}
	if err := os.WriteFile(targetAbs, swappedStub, 0o644); err != nil {
		res.Detail = fmt.Sprintf("write swapped stub %q: %v", targetRel, err)
		return res
	}

	execRes, cmdErr := runBoundedCommand(ctx, sandboxDir, phpBin, []string{probePath}, map[string]string{
		protection.EnvEnvelopeKey:   validKeyHex,
		protection.EnvStrictRuntime: strictVal,
	}, timeout, 64*1024)
	if cmdErr != nil {
		res.Detail = fmt.Sprintf("execution error: %v", cmdErr)
		return res
	}
	stderrStr := redactSecret(truncateText(string(execRes.Stderr), 512), validKeyHex)
	res.ExitCode = execRes.ExitCode
	res.Stderr = stderrStr
	res.Passed = execRes.ExitCode != 0 &&
		strings.Contains(stderrStr, "WALLPHP-ENV-V1 fail-closed") &&
		strings.Contains(strings.ToLower(stderrStr), "aad")
	if res.Passed {
		res.Detail = fmt.Sprintf("valid Ed25519 envelope from %q swapped into %q rejected fail-closed by path-bound AAD check", sourceRel, targetRel)
	} else {
		res.Detail = fmt.Sprintf("FAILURE: expected AAD fail-closed rejection, got exit=%d", execRes.ExitCode)
	}
	return res
}

// --- Safe file/directory copy and scratch environment helpers ---

// copyTreeSafe recursively copies regular files and directories from srcRoot into dstRoot.
// Security invariant: symlinks and special files are NEVER followed and NEVER created in dstRoot.
func copyTreeSafe(ctx context.Context, srcRoot, dstRoot string, skipTopDirs map[string]bool) error {
	resolvedSrc, err := resolveAuditRootDir(srcRoot)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dstRoot, 0o755); err != nil {
		return err
	}
	resolvedDst, err := filepath.EvalSymlinks(dstRoot)
	if err != nil {
		return err
	}

	copiedFiles := 0
	var walk func(absSrcDir, relDir string) error
	walk = func(absSrcDir, relDir string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		entries, err := os.ReadDir(absSrcDir)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			name := entry.Name()
			if name == "" || name == "." || name == ".." || strings.ContainsRune(name, '\x00') {
				continue
			}
			relPath := name
			if relDir != "" {
				relPath = relDir + "/" + name
			}
			if relDir == "" && skipTopDirs != nil && skipTopDirs[strings.ToLower(name)] {
				continue
			}
			fullSrc := filepath.Join(absSrcDir, name)
			if !isPathWithinAuditRoot(resolvedSrc, fullSrc) {
				continue
			}
			info, lErr := os.Lstat(fullSrc)
			if lErr != nil {
				return lErr
			}
			// Never follow or recreate symlinks.
			if info.Mode()&os.ModeSymlink != 0 {
				continue
			}
			fullDst := filepath.Join(resolvedDst, filepath.FromSlash(relPath))
			if !isPathWithinAuditRoot(resolvedDst, fullDst) {
				return fmt.Errorf("%w: destination path escapes sandbox root: %q", ErrUnsafeOutputDir, relPath)
			}

			if info.IsDir() {
				if err := os.MkdirAll(fullDst, 0o755); err != nil {
					return err
				}
				if err := walk(fullSrc, relPath); err != nil {
					return err
				}
				continue
			}
			if !info.Mode().IsRegular() {
				continue
			}

			copiedFiles++
			if copiedFiles > maxSandboxCopyFiles {
				return fmt.Errorf("codegen: sandbox copy exceeded max file limit (%d)", maxSandboxCopyFiles)
			}
			if err := copyRegularFileStream(fullSrc, info, fullDst); err != nil {
				return fmt.Errorf("copy %q: %w", relPath, err)
			}
		}
		return nil
	}

	return walk(resolvedSrc, "")
}

func copySingleRegularFileSafe(srcPath, dstPath string) error {
	info, err := os.Lstat(srcPath)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: refusing non-regular or symlink file %q", ErrUnsafeOutputDir, filepath.Base(srcPath))
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	return copyRegularFileStream(srcPath, info, dstPath)
}

func copyRegularFileStream(srcPath string, lstatInfo os.FileInfo, dstPath string) error {
	if lstatInfo.Size() > maxSandboxCopySingleFileBytes {
		return fmt.Errorf("file %q exceeds max sandbox copy size", filepath.Base(srcPath))
	}

	in, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer in.Close()

	fstat, err := in.Stat()
	if err != nil {
		return err
	}
	if !fstat.Mode().IsRegular() || !os.SameFile(lstatInfo, fstat) {
		return errors.New("source file changed during sandbox copy")
	}

	perm := lstatInfo.Mode().Perm() & 0o755
	if perm&0o600 != 0o600 {
		perm |= 0o644
	}
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	written, copyErr := io.Copy(out, io.LimitReader(in, maxSandboxCopySingleFileBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if written > maxSandboxCopySingleFileBytes {
		return fmt.Errorf("file %q exceeded max sandbox copy size while streaming", filepath.Base(srcPath))
	}
	return nil
}

func ensureLaravelRuntimeDirs(rootDir string) error {
	dirs := []string{
		"storage/app",
		"storage/framework/cache",
		"storage/framework/cache/data",
		"storage/framework/sessions",
		"storage/framework/views",
		"storage/logs",
		"bootstrap/cache",
		"database",
	}
	for _, rel := range dirs {
		if err := os.MkdirAll(filepath.Join(rootDir, filepath.FromSlash(rel)), 0o755); err != nil {
			return err
		}
	}
	return nil
}

func prepareEphemeralLaravelEnvAndSQLite(scratchDir string) error {
	sqlitePath := filepath.Join(scratchDir, "database", "database.sqlite")
	if err := os.MkdirAll(filepath.Dir(sqlitePath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(sqlitePath, []byte{}, 0o600); err != nil {
		return err
	}

	var baseLines []string
	envExamplePath := filepath.Join(scratchDir, ".env.example")
	if info, err := os.Lstat(envExamplePath); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
		if data, oversized, rErr := readRegularFileBounded(envExamplePath, info, 512*1024); rErr == nil && !oversized {
			baseLines = strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
		}
	}

	overrides := map[string]string{
		"APP_ENV":       "testing",
		"APP_DEBUG":     "false",
		"DB_CONNECTION": "sqlite",
		"DB_DATABASE":   `"` + genEscapeEnvDoubleQuoted(sqlitePath) + `"`,
	}
	overrideOrder := []string{"APP_ENV", "APP_DEBUG", "DB_CONNECTION", "DB_DATABASE"}
	seen := make(map[string]bool, len(overrides)+1)

	outLines := make([]string, 0, len(baseLines)+len(overrides)+2)
	for _, rawLine := range baseLines {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			if k, _, ok := strings.Cut(trimmed, "="); ok {
				key := strings.ToUpper(strings.TrimSpace(k))
				if key == "APP_KEY" {
					seen["APP_KEY"] = true
				}
				if val, replace := overrides[key]; replace {
					outLines = append(outLines, key+"="+val)
					seen[key] = true
					continue
				}
			}
		}
		outLines = append(outLines, rawLine)
	}

	if !seen["APP_KEY"] {
		outLines = append(outLines, "APP_KEY=")
	}
	for _, key := range overrideOrder {
		if !seen[key] {
			outLines = append(outLines, key+"="+overrides[key])
		}
	}

	envContent := strings.Join(outLines, "\n") + "\n"
	return os.WriteFile(filepath.Join(scratchDir, ".env"), []byte(envContent), 0o600)
}

// --- Miscellaneous utility helpers ---

func buildCommandStepResult(
	name, cmdDesc string,
	execRes boundedExecResult,
	cmdErr error,
	reportOutLimit int,
	secretToRedact string,
) GateStepResult {
	combined := strings.TrimSpace(string(execRes.Stdout))
	stderrText := strings.TrimSpace(string(execRes.Stderr))
	if stderrText != "" {
		if combined != "" {
			combined += "\n"
		}
		combined += stderrText
	}
	if cmdErr != nil {
		if combined != "" {
			combined += "\n"
		}
		combined += cmdErr.Error()
	}
	combined = redactSecret(truncateText(combined, reportOutLimit), secretToRedact)

	return GateStepResult{
		Name:       name,
		Command:    cmdDesc,
		Executed:   true,
		Passed:     cmdErr == nil && execRes.ExitCode == 0,
		ExitCode:   execRes.ExitCode,
		DurationMS: execRes.DurationMS,
		Output:     combined,
	}
}

func buildCommandEnv(extraEnv map[string]string) []string {
	envMap := make(map[string]string, len(os.Environ())+len(extraEnv)+1)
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
	return envSlice
}

func hasLoadedPHPModule(modules []string, target string) bool {
	for _, m := range modules {
		if strings.EqualFold(strings.TrimSpace(m), target) {
			return true
		}
	}
	return false
}

func hasBlockedStrictRuntimeModule(modules []string) bool {
	for _, m := range modules {
		switch strings.ToLower(strings.TrimSpace(m)) {
		case "xdebug", "vld", "uopz", "runkit", "runkit7":
			return true
		}
	}
	return false
}

func redactSecret(s, secret string) string {
	if secret == "" || s == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "[REDACTED]")
}

func truncateText(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes] + "...[truncated]"
}

type syncLimitedBuffer struct {
	mu        sync.Mutex
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *syncLimitedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.limit <= 0 {
		l.truncated = true
		return len(p), nil
	}
	rem := l.limit - l.buf.Len()
	if rem <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > rem {
		_, _ = l.buf.Write(p[:rem])
		l.truncated = true
		return len(p), nil
	}
	_, _ = l.buf.Write(p)
	return len(p), nil
}

func (l *syncLimitedBuffer) Bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]byte, l.buf.Len())
	copy(out, l.buf.Bytes())
	return out
}
