package app

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
	"github.com/fastunlocker2016/whalephp/internal/archive"
	"github.com/fastunlocker2016/whalephp/internal/nativeengine"
	"github.com/fastunlocker2016/whalephp/internal/protection"
	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
	"github.com/fastunlocker2016/whalephp/internal/scanner"
	"github.com/fastunlocker2016/whalephp/internal/vendoradapter"
)

const (
	defaultProtectionProductID = "wallphp-app"
	maxCachedEphemeralKeys     = 32
)

// ephemeralBuildKey holds ONLY in-process RAM runtime validation metadata for a sealed-envelope build.
// Security invariant: ephemeral AES-256 keys are NEVER persisted to SQLite, disk, logs, or JSON DTOs,
// and are explicitly zeroed via clear() on eviction or Shutdown.
type ephemeralBuildKey struct {
	aesKey    []byte
	productID string
	srcDigest string
	outDigest string
}

// archiveAdapter bridges internal/archive into protection.ArchiveHandler.
type archiveAdapter struct {
	limits archive.Limits
}

var _ protection.ArchiveHandler = (*archiveAdapter)(nil)

func newArchiveAdapter() *archiveAdapter {
	return &archiveAdapter{limits: archive.DefaultLimits()}
}

func (a *archiveAdapter) SafeExtract(ctx context.Context, zipPath, destDir string) error {
	_, err := archive.SafeExtract(ctx, zipPath, destDir, a.limits)
	return err
}

func (a *archiveAdapter) CreateAndVerifyZIP(ctx context.Context, srcDir, destZIP string) (string, error) {
	res, err := archive.CreateAndVerifyZIP(ctx, srcDir, destZIP, a.limits)
	if err != nil {
		return "", err
	}
	if !res.Verified {
		return "", errors.New("archive reopen verification did not succeed")
	}
	return res.ArchiveSHA256, nil
}

// vendorEncoderAdapter bridges internal/vendoradapter.EncoderAdapter into protection.VendorEncoder.
type vendorEncoderAdapter struct {
	engine  protection.EngineID
	adapter vendoradapter.EncoderAdapter
}

var _ protection.VendorEncoder = (*vendorEncoderAdapter)(nil)

func (v *vendorEncoderAdapter) Engine() protection.EngineID {
	return v.engine
}

func (v *vendorEncoderAdapter) Encode(ctx context.Context, req protection.VendorEncodeRequest) (protection.VendorEncodeResult, error) {
	if v.adapter == nil {
		return protection.VendorEncodeResult{Engine: v.engine}, fmt.Errorf("%w: vendor adapter not configured", protection.ErrEngineUnavailable)
	}
	vReq := vendoradapter.EncodeRequest{
		WorkspaceDir:      req.WorkInputDir,
		OutputDir:         req.WorkOutDir,
		PHPTarget:         req.TargetPHP,
		ProtectedRelPaths: append([]string(nil), req.Files...),
		EncoderBinaryPath: req.Options["encoder_binary_path"],
		LicenseFilePath:   req.Options["license_file_path"],
		PHPRuntimePath:    req.Options["php_runtime_path"],
		EncryptScriptPath: req.Options["encrypt_script_path"],
	}

	encRes, err := v.adapter.Encode(ctx, vReq)
	warnings := make([]string, 0, len(encRes.Warnings))
	warnings = append(warnings, encRes.Warnings...)
	if err != nil {
		return protection.VendorEncodeResult{
			Engine:   v.engine,
			Warnings: warnings,
		}, err
	}

	encoded := make([]string, len(req.Files))
	copy(encoded, req.Files)
	return protection.VendorEncodeResult{
		Engine:         v.engine,
		EncoderVersion: encRes.CommandSummary,
		EncodedFiles:   encoded,
		Warnings:       warnings,
	}, nil
}

func (a *DesktopApp) resolveVendorEncoder(engine protection.EngineID) protection.VendorEncoder {
	switch engine {
	case protection.EnginePHPcube:
		if enc, ok := a.phpcube.(vendoradapter.EncoderAdapter); ok {
			return &vendorEncoderAdapter{engine: engine, adapter: enc}
		}
		return &vendorEncoderAdapter{engine: engine, adapter: vendoradapter.NewPHPcubeAdapter("")}
	case protection.EngineIonCube:
		if enc, ok := a.ioncube.(vendoradapter.EncoderAdapter); ok {
			return &vendorEncoderAdapter{engine: engine, adapter: enc}
		}
		return &vendorEncoderAdapter{engine: engine, adapter: vendoradapter.NewIonCubeAdapter("")}
	default:
		return nil
	}
}

func (a *DesktopApp) newProtectionPipeline() *protection.Pipeline {
	return protection.NewPipeline(
		protection.WithPipelineClock(a.clk),
		protection.WithPipelineIDGenerator(a.ids),
		protection.WithArchiveHandler(newArchiveAdapter()),
		protection.WithVendorEncoder(nativeengine.NewAdapter(a.repoRoot)),
		protection.WithVendorEncoder(a.resolveVendorEncoder(protection.EnginePHPcube)),
		protection.WithVendorEncoder(a.resolveVendorEncoder(protection.EngineIonCube)),
	)
}

// PlanProtection performs a strictly read-only dry-run protection plan over a directory,
// single PHP file, or hardened ZIP archive without modifying any source files.
func (a *DesktopApp) PlanProtection(req ProtectionPlanRequest) (ProtectionPlanResult, error) {
	ctx := a.baseContext()

	sourcePath := strings.TrimSpace(req.SourcePath)
	if sourcePath == "" {
		return ProtectionPlanResult{}, errors.New("sourcePath is required")
	}
	if err := validateNoTraversalOrNUL(sourcePath); err != nil {
		return ProtectionPlanResult{}, fmt.Errorf("unsafe sourcePath: %w", err)
	}

	inputMode, err := parseProtectionInputMode(req.InputMode)
	if err != nil {
		return ProtectionPlanResult{}, err
	}
	engine, err := parseProtectionEngine(req.Engine)
	if err != nil {
		return ProtectionPlanResult{}, err
	}
	productID := normalizeProductID(req.ProductID)
	if _, err := protection.BuildEnvelopeAAD("index.php", productID); err != nil {
		return ProtectionPlanResult{}, fmt.Errorf("invalid productId: %w", err)
	}

	pol := protection.DefaultLaravelPolicy()
	pol.ProtectRoutes = req.ProtectRoutes

	plan, err := protection.BuildDryRunPlan(ctx, sourcePath, protection.DryRunRequest{
		InputMode: inputMode,
		Engine:    engine,
		Policy:    pol,
		Clock:     a.clk,
	})
	if err != nil {
		return ProtectionPlanResult{}, err
	}

	files := make([]ProtectionFilePlanDTO, 0, len(plan.Entries))
	for _, entry := range plan.Entries {
		files = append(files, ProtectionFilePlanDTO{
			RelPath:     entry.RelPath,
			Disposition: string(entry.Disposition),
			SizeBytes:   entry.SizeBytes,
			SHA256:      entry.SHA256,
			Reason:      entry.Reason,
		})
	}

	warnings := make([]string, 0, len(plan.Warnings))
	for _, w := range plan.Warnings {
		warnings = append(warnings, formatPlanWarning(w))
	}

	return ProtectionPlanResult{
		SourcePath:             plan.SourcePath,
		InputMode:              string(plan.InputMode),
		Engine:                 string(plan.Engine),
		ProductID:              productID,
		SourceTreeDigestSHA256: plan.SourceTreeDigestSHA256,
		ProtectedCount:         plan.Counts[protection.DispositionProtected],
		ReadableCount:          plan.Counts[protection.DispositionIntentionallyReadable],
		ExcludedCount:          plan.Counts[protection.DispositionExcluded],
		Files:                  files,
		Warnings:               warnings,
		HonestyNotice:          plan.HonestSecurityNotice,
	}, nil
}

// ExecuteProtection runs an isolated protection build without modifying source files.
// For sealed-envelope builds, ephemeral CSPRNG AES-256 and Ed25519 keys are generated strictly
// in memory, never saved to SQLite or returned in JSON, and optionally used for live PHP validation.
func (a *DesktopApp) ExecuteProtection(req ProtectionExecuteRequest) (ProtectionExecuteResult, error) {
	return a.executeProtectionInternal(req, true, nil)
}

func (a *DesktopApp) executeProtectionInternal(
	req ProtectionExecuteRequest,
	cacheKeyForSession bool,
	forbiddenPlaintext []string,
) (ProtectionExecuteResult, error) {
	ctx := a.baseContext()

	sourcePath := strings.TrimSpace(req.SourcePath)
	if sourcePath == "" {
		return ProtectionExecuteResult{}, errors.New("sourcePath is required")
	}
	if err := validateNoTraversalOrNUL(sourcePath); err != nil {
		return ProtectionExecuteResult{}, fmt.Errorf("unsafe sourcePath: %w", err)
	}

	inputMode, err := parseProtectionInputMode(req.InputMode)
	if err != nil {
		return ProtectionExecuteResult{}, err
	}
	engine, err := parseProtectionEngine(req.Engine)
	if err != nil {
		return ProtectionExecuteResult{}, err
	}
	productID := normalizeProductID(req.ProductID)

	outputDir := strings.TrimSpace(req.OutputDir)
	if outputDir == "" {
		buildDirID, idErr := a.ids.NewID("build")
		if idErr != nil {
			return ProtectionExecuteResult{}, fmt.Errorf("generate isolated output directory id: %w", idErr)
		}
		outputDir = filepath.Join(a.cfg.DataDir, "builds", buildDirID)
	} else if err := validateNoTraversalOrNUL(outputDir); err != nil {
		return ProtectionExecuteResult{}, fmt.Errorf("unsafe outputDir: %w", err)
	}

	zipOut := strings.TrimSpace(req.ZipOutputPath)
	if zipOut != "" {
		if err := validateNoTraversalOrNUL(zipOut); err != nil {
			return ProtectionExecuteResult{}, fmt.Errorf("unsafe zipOutputPath: %w", err)
		}
	}

	encoderBin := strings.TrimSpace(req.EncoderBinaryPath)
	if encoderBin != "" {
		if err := validateNoTraversalOrNUL(encoderBin); err != nil {
			return ProtectionExecuteResult{}, fmt.Errorf("unsafe encoderBinaryPath: %w", err)
		}
	}
	licensePath := strings.TrimSpace(req.LicenseFilePath)
	if licensePath != "" {
		if err := validateNoTraversalOrNUL(licensePath); err != nil {
			return ProtectionExecuteResult{}, fmt.Errorf("unsafe licenseFilePath: %w", err)
		}
	}
	phpBin := strings.TrimSpace(req.PHPBinaryPath)
	if phpBin != "" {
		if err := validatePHPBinaryInput(phpBin); err != nil {
			return ProtectionExecuteResult{}, err
		}
	}
	liveEntry := strings.TrimSpace(req.LiveEntryRelPath)
	if liveEntry != "" {
		if _, err := scanner.ValidateRelativePath(liveEntry, 512); err != nil {
			return ProtectionExecuteResult{}, fmt.Errorf("unsafe liveEntryRelPath: %w", err)
		}
	}

	// Generate ephemeral signing keypair strictly in RAM and zero private key on return.
	_, signPriv, err := protection.GenerateSigningKeyPair()
	if err != nil {
		return ProtectionExecuteResult{}, err
	}
	defer clear(signPriv)

	keyID, err := a.ids.NewID("wallphp-eph")
	if err != nil {
		return ProtectionExecuteResult{}, fmt.Errorf("generate ephemeral key id: %w", err)
	}

	var aesKey []byte
	if engine == protection.EngineSealedEnvelope || engine == protection.EngineWALLPHPNative {
		aesKey, err = protection.GenerateEnvelopeKey()
		if err != nil {
			return ProtectionExecuteResult{}, err
		}
		defer clear(aesKey)
	}

	pol := protection.DefaultLaravelPolicy()
	pol.ProtectRoutes = req.ProtectRoutes

	vendorOpts := make(map[string]string)
	if encoderBin != "" {
		vendorOpts["encoder_binary_path"] = encoderBin
	}
	if licensePath != "" {
		vendorOpts["license_file_path"] = licensePath
	}
	if phpBin != "" {
		vendorOpts["php_runtime_path"] = phpBin
	}
	if domain := strings.TrimSpace(req.AllowedDomain); domain != "" {
		vendorOpts["allowed_domain"] = domain
	}
	if req.ExpiresAtUnix > 0 {
		vendorOpts["expires_at_unix"] = strconv.FormatInt(req.ExpiresAtUnix, 10)
	}
	if req.StrictRuntime != nil && !*req.StrictRuntime {
		vendorOpts["strict_runtime"] = "false"
	} else {
		vendorOpts["strict_runtime"] = "true"
	}

	pipe := a.newProtectionPipeline()
	buildRes, err := pipe.Execute(ctx, protection.BuildRequest{
		ProductID:           productID,
		KeyID:               keyID,
		InputMode:           inputMode,
		SourcePath:          sourcePath,
		OutputDir:           outputDir,
		OutputZIPPath:       zipOut,
		Engine:              engine,
		Policy:              pol,
		EnvelopeKey:         aesKey,
		SigningPrivateKey:   signPriv,
		IncludeAIDirectives: req.AttachAIDirectives,
		AIProfile: aipolicy.DirectiveProfile{
			SiteName:      productID,
			ContactEmail:  "security@example.com",
			PolicyURL:     "https://example.com/policies/ai-protection",
			EffectiveDate: a.clk.Now().UTC().Format("2006-01-02"),
		},
		VendorOptions: vendorOpts,
	})
	if err != nil {
		return ProtectionExecuteResult{}, err
	}

	if engine == protection.EngineSealedEnvelope && cacheKeyForSession {
		a.cacheEphemeralKey(
			buildRes.OutputDir,
			aesKey,
			buildRes.ProductID,
			buildRes.SourceTreeDigestSHA256,
			buildRes.OutputTreeDigestSHA256,
		)
	}

	result := mapBuildResultToDTO(buildRes, req.AttachAIDirectives)

	if req.RunLiveTest {
		if engine == protection.EngineWALLPHPNative {
			resolvedEntry := liveEntry
			if resolvedEntry == "" {
				resolvedEntry = detectDefaultLiveEntry(buildRes.OutputDir, buildRes.Files)
			}
			protectedRels := make([]string, 0, len(buildRes.Files))
			for _, f := range buildRes.Files {
				if f.Disposition == protection.DispositionProtected {
					protectedRels = append(protectedRels, f.RelPath)
				}
			}
			effectivePHP := phpBin
			if effectivePHP == "" {
				effectivePHP = a.resolveEffectivePHPBinary(ctx)
			}
			pubKeyHex := fmt.Sprintf("%x", []byte(signPriv.Public().(ed25519.PublicKey)))
			masterKeyHex := fmt.Sprintf("%x", aesKey)
			nativeRep, nErr := nativeengine.ValidateLiveNativeBuild(ctx, nativeengine.LiveNativeValidationRequest{
				WorkspaceRoot:     a.repoRoot,
				PHPBinary:         effectivePHP,
				OutputDir:         buildRes.OutputDir,
				EntryRelPath:      resolvedEntry,
				ProtectedRelPaths: protectedRels,
				MasterKeyHex:      masterKeyHex,
				PublicKeyHex:      pubKeyHex,
				AllowedHost:       req.AllowedDomain,
				TestHTTP:          req.RunHTTPTest,
			})
			if nErr != nil {
				return ProtectionExecuteResult{}, nErr
			}
			mapped := mapNativeLiveReportToDTO(nativeRep)
			result.LiveValidation = &mapped
		} else if engine != protection.EngineSealedEnvelope {
			skipped := LivePHPValidationResult{
				Executed:      false,
				SkippedReason: fmt.Sprintf("Live ephemeral-key PHP validation is supported for first-party wallphp-native and sealed-envelope builds; external engine %q requires its own runtime loader.", engine),
				HostOS:        runtime.GOOS,
				HostArch:      runtime.GOARCH,
				WebSAPIStatus: runtimephp.WebSAPIUnknownStatus,
				TamperTests:   make([]TamperTestResultDTO, 0),
				AllPassed:     false,
			}
			result.LiveValidation = &skipped
		} else {
			resolvedEntry := liveEntry
			if resolvedEntry == "" {
				resolvedEntry = detectDefaultLiveEntry(buildRes.OutputDir, buildRes.Files)
			}
			if resolvedEntry == "" {
				skipped := LivePHPValidationResult{
					Executed:      false,
					SkippedReason: "No PHP entry file could be auto-detected in output directory; specify liveEntryRelPath to run live PHP validation.",
					HostOS:        runtime.GOOS,
					HostArch:      runtime.GOARCH,
					WebSAPIStatus: runtimephp.WebSAPIUnknownStatus,
					TamperTests:   make([]TamperTestResultDTO, 0),
					AllPassed:     false,
				}
				result.LiveValidation = &skipped
			} else {
				effectivePHP := phpBin
				if effectivePHP == "" {
					effectivePHP = a.defaultPHPBinary()
				}
				liveRes, liveErr := a.runLiveValidationWithKey(
					ctx,
					buildRes.OutputDir,
					resolvedEntry,
					effectivePHP,
					req.RunHTTPTest,
					buildRes.SourceTreeDigestSHA256,
					buildRes.OutputTreeDigestSHA256,
					aesKey,
					forbiddenPlaintext,
				)
				if liveErr != nil {
					return ProtectionExecuteResult{}, liveErr
				}
				result.LiveValidation = &liveRes
			}
		}
	}

	return result, nil
}

// RunLivePHPValidation validates an existing protected output directory using its in-memory
// session runtime key. If no runtime key is cached for outputDir, it returns a clear actionable
// skipped result without fabricating a pass.
func (a *DesktopApp) RunLivePHPValidation(req LivePHPValidationRequest) (LivePHPValidationResult, error) {
	ctx := a.baseContext()

	outDir := strings.TrimSpace(req.OutputDir)
	if outDir == "" {
		return LivePHPValidationResult{}, errors.New("outputDir is required")
	}
	if err := validateNoTraversalOrNUL(outDir); err != nil {
		return LivePHPValidationResult{}, fmt.Errorf("unsafe outputDir: %w", err)
	}

	absOut, err := filepath.Abs(outDir)
	if err != nil {
		return LivePHPValidationResult{}, fmt.Errorf("resolve outputDir: %w", err)
	}
	info, err := os.Lstat(absOut)
	if err != nil {
		return LivePHPValidationResult{}, fmt.Errorf("inspect outputDir: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return LivePHPValidationResult{}, errors.New("outputDir must be an existing regular non-symlink directory")
	}

	phpBin := strings.TrimSpace(req.PHPBinaryPath)
	if phpBin != "" {
		if err := validatePHPBinaryInput(phpBin); err != nil {
			return LivePHPValidationResult{}, err
		}
	} else {
		phpBin = a.defaultPHPBinary()
	}

	entryRel := strings.TrimSpace(req.EntryRelPath)
	if entryRel != "" {
		if _, err := scanner.ValidateRelativePath(entryRel, 512); err != nil {
			return LivePHPValidationResult{}, fmt.Errorf("unsafe entryRelPath: %w", err)
		}
	} else {
		entryRel = detectDefaultLiveEntry(absOut, nil)
		if entryRel == "" {
			return LivePHPValidationResult{
				Executed:      false,
				SkippedReason: "No PHP entry file found (checked public/index.php and index.php); provide entryRelPath explicitly.",
				HostOS:        runtime.GOOS,
				HostArch:      runtime.GOARCH,
				WebSAPIStatus: runtimephp.WebSAPIUnknownStatus,
				TamperTests:   make([]TamperTestResultDTO, 0),
				AllPassed:     false,
			}, nil
		}
	}

	keyCopy, meta, found := a.lookupEphemeralKey(absOut)
	if !found {
		return LivePHPValidationResult{
			Executed:      false,
			SkippedReason: "No ephemeral AES-256 runtime key is cached in memory for this output directory. Execute a sealed-envelope protection build in this session (or run RunLiveProtectionDemo) to validate live execution; WALLPHP never persists decryption keys to SQLite or disk.",
			HostOS:        runtime.GOOS,
			HostArch:      runtime.GOARCH,
			WebSAPIStatus: runtimephp.WebSAPIUnknownStatus,
			TamperTests:   make([]TamperTestResultDTO, 0),
			AllPassed:     false,
		}, nil
	}
	defer clear(keyCopy)

	return a.runLiveValidationWithKey(
		ctx,
		absOut,
		entryRel,
		phpBin,
		req.RunHTTPTest,
		meta.srcDigest,
		meta.outDigest,
		keyCopy,
		nil,
	)
}

// RunLiveProtectionDemo creates an isolated multi-file Laravel-style PHP demo in temporary directories,
// protects it with sealed-envelope (AES-256-GCM + Ed25519) + static AI directives + verified ZIP output,
// runs real live PHP CLI + local HTTP + 4-vector anti-tamper + zero-plaintext + source immutability checks,
// cleans up all temporary files, and returns the exact real ProtectionExecuteResult.
func (a *DesktopApp) RunLiveProtectionDemo() (ProtectionExecuteResult, error) {
	demoRoot, err := os.MkdirTemp("", "wallphp-live-demo-*")
	if err != nil {
		return ProtectionExecuteResult{}, fmt.Errorf("create isolated demo workspace: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(demoRoot)
	}()

	srcDir := filepath.Join(demoRoot, "src")
	outDir := filepath.Join(demoRoot, "protected")
	zipOut := filepath.Join(demoRoot, "wallphp-live-demo-protected.zip")

	if err := writeLiveDemoLaravelProject(srcDir); err != nil {
		return ProtectionExecuteResult{}, fmt.Errorf("stage live demo project: %w", err)
	}

	forbiddenTokens := []string{
		"WALLPHP_PROPRIETARY_PRICING_FORMULA_2026",
		"WALLPHP_PROPRIETARY_LICENSE_POLICY_2026",
		"calculateInvoiceCents",
		"evaluateEntitlement",
	}

	return a.executeProtectionInternal(ProtectionExecuteRequest{
		SourcePath:         srcDir,
		OutputDir:          outDir,
		ZipOutputPath:      zipOut,
		InputMode:          string(protection.InputModeDirectory),
		Engine:             string(protection.EngineSealedEnvelope),
		ProductID:          "wallphp-live-demo",
		ProtectRoutes:      false,
		AttachAIDirectives: true,
		RunLiveTest:        true,
		LiveEntryRelPath:   "public/index.php",
		RunHTTPTest:        true,
		PHPBinaryPath:      a.defaultPHPBinary(),
	}, false, forbiddenTokens)
}

func (a *DesktopApp) runLiveValidationWithKey(
	ctx context.Context,
	outputDir string,
	entryRelPath string,
	phpBin string,
	runHTTP bool,
	srcDigest string,
	outDigest string,
	aesKey []byte,
	forbiddenPlaintext []string,
) (LivePHPValidationResult, error) {
	rep, err := protection.ValidateLivePHP(ctx, protection.LiveValidationRequest{
		PHPBinary:                 phpBin,
		OutputDir:                 outputDir,
		EntryPoint:                entryRelPath,
		TestHTTP:                  runHTTP,
		EnvelopeKey:               aesKey,
		StrictRuntime:             false,
		ForbiddenPlaintextStrings: forbiddenPlaintext,
		Engine:                    protection.EngineSealedEnvelope,
		SourceTreeDigestSHA256:    srcDigest,
		OutputTreeDigestSHA256:    outDigest,
		Clock:                     a.clk,
	})
	if err != nil {
		// Distinguish missing host PHP / missing extension (return honest Executed=false result)
		// from invalid/malicious request paths (return error).
		if isEnvironmentSkipError(err) {
			return LivePHPValidationResult{
				Executed:      false,
				SkippedReason: err.Error(),
				HostOS:        runtime.GOOS,
				HostArch:      runtime.GOARCH,
				WebSAPIStatus: runtimephp.WebSAPIUnknownStatus,
				TamperTests:   make([]TamperTestResultDTO, 0),
				AllPassed:     false,
			}, nil
		}
		return LivePHPValidationResult{}, err
	}

	return mapLiveValidationReportToDTO(rep), nil
}

func isEnvironmentSkipError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, protection.ErrMissingPHPExtension) || errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "executable file not found") ||
		strings.Contains(msg, "no such file or directory") ||
		strings.Contains(msg, "required php extension")
}

func mapBuildResultToDTO(buildRes protection.BuildResult, aiAttached bool) ProtectionExecuteResult {
	files := make([]ProtectionFilePlanDTO, 0, len(buildRes.Files))
	for _, f := range buildRes.Files {
		sha := f.OutputSHA256
		if sha == "" {
			sha = f.OriginalSHA256
		}
		files = append(files, ProtectionFilePlanDTO{
			RelPath:     f.RelPath,
			Disposition: string(f.Disposition),
			SizeBytes:   f.SizeBytes,
			SHA256:      sha,
			Reason:      f.Reason,
		})
	}

	warnings := make([]string, 0, len(buildRes.Warnings)+len(buildRes.DryRunPlan.Warnings))
	seenWarn := make(map[string]struct{})
	for _, w := range buildRes.DryRunPlan.Warnings {
		formatted := formatPlanWarning(w)
		if _, dup := seenWarn[formatted]; !dup {
			seenWarn[formatted] = struct{}{}
			warnings = append(warnings, formatted)
		}
	}
	for _, w := range buildRes.Warnings {
		trimmed := strings.TrimSpace(w)
		if trimmed == "" {
			continue
		}
		if _, dup := seenWarn[trimmed]; !dup {
			seenWarn[trimmed] = struct{}{}
			warnings = append(warnings, trimmed)
		}
	}

	antiNullErrors := 0
	for _, finding := range buildRes.AntiNullingFindings {
		if strings.EqualFold(finding.Severity, "error") {
			antiNullErrors++
		}
	}

	generatedCount := buildRes.DispositionCounts[protection.DispositionGenerated] +
		buildRes.DispositionCounts[protection.DispositionRuntimeDependency]

	return ProtectionExecuteResult{
		Engine:                 string(buildRes.Engine),
		ProductID:              buildRes.ProductID,
		OutputDir:              buildRes.OutputDir,
		ZipOutputPath:          buildRes.OutputZIPPath,
		ZipVerified:            buildRes.OutputZIPPath != "" && buildRes.OutputZIPSHA256 != "",
		ZipSHA256:              buildRes.OutputZIPSHA256,
		SourceUnchanged:        buildRes.SourceUnchanged,
		SourceTreeDigestSHA256: buildRes.SourceTreeDigestSHA256,
		ProtectedCount:         buildRes.DispositionCounts[protection.DispositionProtected],
		ReadableCount:          buildRes.DispositionCounts[protection.DispositionIntentionallyReadable],
		ExcludedCount:          buildRes.DispositionCounts[protection.DispositionExcluded],
		GeneratedCount:         generatedCount,
		ManifestVerified:       buildRes.IntegrityReport.Valid,
		ManifestKeyID:          buildRes.KeyID,
		AntiNullErrorCount:     antiNullErrors,
		AIDirectivesAttached:   aiAttached,
		Files:                  files,
		Warnings:               warnings,
		HonestyNotice:          buildRes.HonestSecurityNotice,
	}
}

func mapLiveValidationReportToDTO(rep protection.LiveValidationReport) LivePHPValidationResult {
	tamperDTOs := make([]TamperTestResultDTO, 0, len(rep.TamperTests))
	for _, tr := range rep.TamperTests {
		tamperDTOs = append(tamperDTOs, TamperTestResultDTO{
			Name:        tr.Name,
			Passed:      tr.Passed,
			ExitCode:    tr.ExitCode,
			ErrorOutput: tr.Stderr,
			Summary:     tr.Detail,
		})
	}

	webStatus := rep.Evidence.WebSAPI.Status
	if strings.TrimSpace(webStatus) == "" {
		webStatus = runtimephp.WebSAPIUnknownStatus
	}

	allPassed := rep.CLI.Passed &&
		rep.ZeroPlaintext.Passed &&
		rep.Evidence.AllTamperChecksPassed &&
		(!rep.HTTP.Tested || rep.HTTP.Passed)

	return LivePHPValidationResult{
		Executed:          true,
		SkippedReason:     "",
		HostOS:            rep.Evidence.HostOS,
		HostArch:          rep.Evidence.HostArch,
		PHPVersion:        rep.Evidence.PHPVersion,
		ThreadSafety:      rep.Evidence.PHPThreadSafety,
		WebSAPIStatus:     webStatus,
		ZeroPlaintextPass: rep.ZeroPlaintext.Passed,
		CLISuccess:        rep.CLI.Passed,
		CLIExitCode:       rep.CLI.ExitCode,
		CLIOutput:         strings.TrimSpace(rep.CLI.Stdout),
		CLIDurationMS:     rep.CLI.DurationMS,
		HTTPTested:        rep.HTTP.Tested,
		HTTPSuccess:       rep.HTTP.Passed,
		HTTPStatus:        rep.HTTP.StatusCode,
		HTTPOutput:        strings.TrimSpace(rep.HTTP.Body),
		HTTPDurationMS:    rep.HTTP.DurationMS,
		TamperTests:       tamperDTOs,
		AllPassed:         allPassed,
	}
}

func (a *DesktopApp) cacheEphemeralKey(outputDir string, aesKey []byte, productID, srcDigest, outDigest string) {
	if len(aesKey) != protection.EnvelopeKeySize {
		return
	}
	key := canonicalOutputKey(outputDir)
	keyCopy := make([]byte, len(aesKey))
	copy(keyCopy, aesKey)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		clear(keyCopy)
		return
	}
	if a.ephemeralKeys == nil {
		a.ephemeralKeys = make(map[string]ephemeralBuildKey)
	}
	if prev, exists := a.ephemeralKeys[key]; exists {
		clear(prev.aesKey)
	} else {
		a.ephemeralOrder = append(a.ephemeralOrder, key)
	}
	a.ephemeralKeys[key] = ephemeralBuildKey{
		aesKey:    keyCopy,
		productID: productID,
		srcDigest: srcDigest,
		outDigest: outDigest,
	}
	for len(a.ephemeralOrder) > maxCachedEphemeralKeys {
		oldest := a.ephemeralOrder[0]
		a.ephemeralOrder = a.ephemeralOrder[1:]
		if oldEntry, ok := a.ephemeralKeys[oldest]; ok {
			clear(oldEntry.aesKey)
			delete(a.ephemeralKeys, oldest)
		}
	}
}

func (a *DesktopApp) lookupEphemeralKey(outputDir string) ([]byte, ephemeralBuildKey, bool) {
	key := canonicalOutputKey(outputDir)
	a.mu.RLock()
	defer a.mu.RUnlock()
	entry, ok := a.ephemeralKeys[key]
	if !ok || len(entry.aesKey) != protection.EnvelopeKeySize {
		return nil, ephemeralBuildKey{}, false
	}
	keyCopy := make([]byte, len(entry.aesKey))
	copy(keyCopy, entry.aesKey)
	meta := ephemeralBuildKey{
		productID: entry.productID,
		srcDigest: entry.srcDigest,
		outDigest: entry.outDigest,
	}
	return keyCopy, meta, true
}

func (a *DesktopApp) defaultPHPBinary() string {
	a.mu.RLock()
	def := strings.TrimSpace(a.consent.DefaultPHPBinary)
	a.mu.RUnlock()
	if def == "" {
		return "php"
	}
	return def
}

func canonicalOutputKey(dir string) string {
	abs, err := filepath.Abs(strings.TrimSpace(dir))
	if err != nil {
		return filepath.Clean(dir)
	}
	return resolveBestEffortCanonical(abs)
}

func parseProtectionInputMode(raw string) (protection.InputMode, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return protection.InputModeDirectory, nil
	}
	mode := protection.InputMode(trimmed)
	if !protection.IsValidInputMode(mode) {
		return "", fmt.Errorf("unsupported inputMode %q (expected directory, single_file, or zip)", raw)
	}
	return mode, nil
}

func parseProtectionEngine(raw string) (protection.EngineID, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return protection.EngineSealedEnvelope, nil
	}
	eng := protection.EngineID(trimmed)
	if !protection.IsValidEngine(eng) {
		return "", fmt.Errorf("unsupported engine %q (expected wallphp-native, sealed-envelope, phpcube, or ioncube)", raw)
	}
	return eng, nil
}

func normalizeProductID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return defaultProtectionProductID
	}
	return trimmed
}

func validatePHPBinaryInput(raw string) error {
	if strings.ContainsAny(raw, ";|&`$><\r\n\x00") {
		return errors.New("phpBinaryPath contains disallowed shell or control characters")
	}
	if err := validateNoTraversalOrNUL(raw); err != nil {
		return fmt.Errorf("unsafe phpBinaryPath: %w", err)
	}
	return nil
}

func detectDefaultLiveEntry(outputDir string, files []protection.OutputFileRecord) string {
	candidates := []string{"public/index.php", "index.php"}
	for _, cand := range candidates {
		full := filepath.Join(outputDir, filepath.FromSlash(cand))
		if info, err := os.Lstat(full); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
			return cand
		}
	}
	for _, f := range files {
		if f.Disposition == protection.DispositionProtected && strings.HasSuffix(strings.ToLower(f.RelPath), ".php") {
			return f.RelPath
		}
	}
	return ""
}

func formatPlanWarning(w protection.PlanWarning) string {
	if w.RelPath != "" {
		return fmt.Sprintf("[%s] %s: %s", w.Code, w.RelPath, w.Message)
	}
	if w.Code != "" {
		return fmt.Sprintf("[%s] %s", w.Code, w.Message)
	}
	return w.Message
}

func writeLiveDemoLaravelProject(srcDir string) error {
	demoFiles := map[string]string{
		"composer.json": `{
  "name": "wallphp/live-demo-shop",
  "description": "WALLPHP Phase 3 Live PHP Encryption Demo Project",
  "type": "project",
  "require": {
    "php": "^8.3",
    "laravel/framework": "^11.0"
  },
  "autoload": {
    "psr-4": {
      "App\\": "app/"
    }
  }
}
`,
		"config/app.php": `<?php
declare(strict_types=1);

return [
    'name' => 'WALLPHP Live Demo Shop',
    'env' => 'local-validation',
    'currency' => 'USD',
    'tax_bps' => 800,
];
`,
		"vendor/autoload.php": `<?php
declare(strict_types=1);
// Simulated third-party Composer autoloader (excluded by Laravel-safe protection policy).
`,
		"app/Domain/LicensePolicy.php": `<?php
declare(strict_types=1);

namespace App\Domain;

final class LicensePolicy
{
    public const PROPRIETARY_MARKER = 'WALLPHP_PROPRIETARY_LICENSE_POLICY_2026';

    /**
     * @return array{allowed:bool,tier:string,seats:int,marker_hash:string}
     */
    public function evaluateEntitlement(string $tier, int $seats): array
    {
        $maxSeats = match ($tier) {
            'enterprise-team' => 25,
            'pro-workstation' => 5,
            default => 1,
        };
        return [
            'allowed' => $seats >= 1 && $seats <= $maxSeats,
            'tier' => $tier,
            'seats' => $seats,
            'marker_hash' => substr(hash('sha256', self::PROPRIETARY_MARKER), 0, 12),
        ];
    }
}
`,
		"app/Services/PricingEngine.php": `<?php
declare(strict_types=1);

namespace App\Services;

final class PricingEngine
{
    public const PROPRIETARY_MARKER = 'WALLPHP_PROPRIETARY_PRICING_FORMULA_2026';

    public function calculateInvoiceCents(int $unitCents, int $seats, int $taxBps): int
    {
        $subtotal = $unitCents * $seats;
        $volumeDiscount = $seats >= 5 ? (int) floor($subtotal * 0.12) : 0;
        $discounted = $subtotal - $volumeDiscount;
        $tax = (int) round(($discounted * $taxBps) / 10000);
        return $discounted + $tax;
    }

    public function formulaFingerprint(): string
    {
        return substr(hash('sha256', self::PROPRIETARY_MARKER), 0, 12);
    }
}
`,
		"public/index.php": `<?php
declare(strict_types=1);

if (file_exists(__DIR__ . '/../vendor/autoload.php')) {
    require_once __DIR__ . '/../vendor/autoload.php';
}

$config = require __DIR__ . '/../config/app.php';
require_once __DIR__ . '/../app/Domain/LicensePolicy.php';
require_once __DIR__ . '/../app/Services/PricingEngine.php';

$policy = new \App\Domain\LicensePolicy();
$entitlement = $policy->evaluateEntitlement('pro-workstation', 5);

$pricing = new \App\Services\PricingEngine();
$invoiceCents = $pricing->calculateInvoiceCents(2500, $entitlement['seats'], (int) $config['tax_bps']);

$payload = [
    'app' => $config['name'],
    'status' => 'ok',
    'sapi' => PHP_SAPI,
    'php_version' => PHP_VERSION,
    'tier' => $entitlement['tier'],
    'seats' => $entitlement['seats'],
    'policy_allowed' => $entitlement['allowed'],
    'invoice_cents' => $invoiceCents,
    'currency' => $config['currency'],
    'pricing_fingerprint' => $pricing->formulaFingerprint(),
];

if (PHP_SAPI !== 'cli' && !headers_sent()) {
    header('Content-Type: application/json; charset=utf-8');
}

echo json_encode($payload, JSON_UNESCAPED_SLASHES) . "\n";
`,
	}

	for rel, content := range demoFiles {
		full := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			return err
		}
	}
	return nil
}
