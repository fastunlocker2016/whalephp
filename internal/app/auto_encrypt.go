package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
	"github.com/fastunlocker2016/whalephp/internal/archive"
	"github.com/fastunlocker2016/whalephp/internal/config"
	"github.com/fastunlocker2016/whalephp/internal/licensing"
	"github.com/fastunlocker2016/whalephp/internal/nativeengine"
	"github.com/fastunlocker2016/whalephp/internal/protection"
	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
	"github.com/fastunlocker2016/whalephp/internal/scanner"
	"github.com/fastunlocker2016/whalephp/internal/storage/sqlite"
)

const (
	prefKeyAutoEncryptHistory = "auto_encrypt_history"

	maxUploadedFilesPerBatch   = 200
	maxSingleUploadedFileBytes = 8 * 1024 * 1024  // 8 MiB per uploaded file
	maxTotalUploadedBatchBytes = 32 * 1024 * 1024 // 32 MiB per uploaded batch
	maxZipExportDownloadBytes  = 32 * 1024 * 1024 // 32 MiB download cap
	maxAutoEncryptHistoryItems = 25
)

var validBatchIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{3,79}$`)

var windowsReservedDeviceNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"COM1": {}, "COM2": {}, "COM3": {}, "COM4": {}, "COM5": {}, "COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {}, "LPT5": {}, "LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

func (a *DesktopApp) resolveEffectivePHPBinary(ctx context.Context) string {
	if a.bootstrapMgr != nil {
		if active := strings.TrimSpace(a.bootstrapMgr.ResolveActivePHPPath(ctx)); active != "" {
			return active
		}
	}
	def := strings.TrimSpace(a.defaultPHPBinary())
	if def != "" && def != "php" {
		if info, err := os.Stat(def); err == nil && !info.IsDir() {
			return def
		}
		if p, err := exec.LookPath(def); err == nil {
			return p
		}
	}
	if p, err := exec.LookPath("php"); err == nil {
		return p
	}
	if runtime.GOOS == "windows" {
		if p, err := exec.LookPath("php.exe"); err == nil {
			return p
		}
	}
	return def
}

func (a *DesktopApp) managedDirs() (importsDir, encryptedDir, exportsDir, vaultDir string) {
	base := a.cfg.DataDir
	return filepath.Join(base, "imports"),
		filepath.Join(base, "encrypted"),
		filepath.Join(base, "exports"),
		filepath.Join(base, "vault")
}

// GetAutoWorkspaceInfo returns WALLPHP's automatically managed local workspace directories,
// detected active PHP binary, native engine readiness, recommended engine, and recent history.
func (a *DesktopApp) GetAutoWorkspaceInfo() (AutoWorkspaceInfo, error) {
	ctx := a.baseContext()
	importsDir, encryptedDir, exportsDir, vaultDir := a.managedDirs()

	// Ensure managed top-level directories exist with safe owner permissions.
	for _, d := range []string{importsDir, encryptedDir, exportsDir} {
		_ = os.MkdirAll(d, 0o750)
	}
	_ = os.MkdirAll(vaultDir, 0o700)

	phpBin := a.resolveEffectivePHPBinary(ctx)
	nativeStatus := nativeengine.Discover(ctx, a.repoRoot, phpBin)

	phpVer := nativeStatus.PHPVersion
	if phpVer == "" && phpBin != "" {
		if fp, err := a.phpInspector.Inspect(ctx, phpBin); err == nil {
			phpVer = mapPHPRuntimeResponse(fp).CLI.PHPVersion
		}
	}

	recommended := string(protection.EngineSealedEnvelope)
	reason := "Portable WALLPHP-ENV-V1 (AES-256-GCM + Ed25519) works immediately on Windows and Linux PHP without installing a local .so extension."
	if nativeStatus.Ready && nativeStatus.BytecodeSupported {
		recommended = string(protection.EngineWhalePHPNative)
		reason = fmt.Sprintf("100%% first-party WhalePHP Native Bytecode Engine (WPHP03/%s · ext: whalephp for PHP %s) is ready locally — armored ASCII, zero source/docblocks/local-vars, CKL revocation, zero eval().", nativeStatus.BytecodeFormat, nativeStatus.PHPVersion)
	} else if nativeStatus.Ready {
		recommended = string(protection.EngineWhalePHPNative)
		reason = fmt.Sprintf("100%% first-party WhalePHP Native Engine (WPHP03 · ext: whalephp for PHP %s) is ready locally with zero userland eval().", nativeStatus.PHPVersion)
	} else if nativeStatus.EncoderReady {
		reason = fmt.Sprintf("Rust wallphp-encoder is ready for WPHP03/WPHP02 builds (for Linux PHP 8.1–8.5 servers with whalephp.so); Auto mode uses Portable Envelope locally so live PHP verification works immediately on %s.", runtime.GOOS)
	}

	history := a.loadAutoEncryptHistory(ctx)

	return AutoWorkspaceInfo{
		HostOS:                  runtime.GOOS,
		HostArch:                runtime.GOARCH,
		DataDir:                 a.cfg.DataDir,
		ImportsDir:              importsDir,
		EncryptedDir:            encryptedDir,
		ExportsDir:              exportsDir,
		VaultDir:                vaultDir,
		ActivePHPBinary:         phpBin,
		ActivePHPVersion:        phpVer,
		NativeEncoderReady:      nativeStatus.EncoderReady,
		NativeLoaderReady:       nativeStatus.LoaderReady,
		NativeLoaderPath:        nativeStatus.LoaderPath,
		RecommendedEngine:       recommended,
		RecommendedEngineReason: reason,
		NativeDialogsAvailable:  a.hasDesktopDialogSupport(),
		RecentBatches:           history,
	}, nil
}

func (a *DesktopApp) hasDesktopDialogSupport() bool {
	// Native OS dialogs require an attached Wails runtime context (desktop build tag).
	// In tests or headless CLI/RPC server mode, HTML5 multi-file/folder inputs handle picking.
	a.mu.RLock()
	ctx := a.ctx
	a.mu.RUnlock()
	if ctx == nil {
		return false
	}
	// Wails injects internal keys onto the startup context; plain context.Background() has none.
	return fmt.Sprintf("%T", ctx) != "*context.emptyCtx" && fmt.Sprintf("%T", ctx) != "context.backgroundCtx"
}

// PickLocalPHPFiles opens a native OS multi-file, folder, or ZIP picker when running inside Wails desktop.
func (a *DesktopApp) PickLocalPHPFiles(mode string) ([]string, error) {
	a.mu.RLock()
	ctx := a.ctx
	a.mu.RUnlock()
	if !a.hasDesktopDialogSupport() {
		return nil, errNativeDialogUnavailable
	}
	return openNativeFileDialog(ctx, mode)
}

// ListAutoEncryptHistory returns persisted secret-free summaries of recent automated encryption runs.
func (a *DesktopApp) ListAutoEncryptHistory() ([]AutoEncryptHistoryItem, error) {
	return a.loadAutoEncryptHistory(a.baseContext()), nil
}

// ExportEncryptedBatchZip safely loads a verified encrypted export ZIP from WALLPHP's managed
// exports directory for 1-click download in Desktop GUI or Local Preview RPC.
func (a *DesktopApp) ExportEncryptedBatchZip(batchID string) (BatchZipExportDTO, error) {
	id := strings.TrimSpace(batchID)
	if !validBatchIDPattern.MatchString(id) {
		return BatchZipExportDTO{}, errors.New("invalid batchId format")
	}

	_, _, exportsDir, _ := a.managedDirs()
	fileName := id + "-protected.zip"
	zipPath := filepath.Join(exportsDir, fileName)

	absExports, err := filepath.Abs(exportsDir)
	if err != nil {
		return BatchZipExportDTO{}, fmt.Errorf("resolve exports dir: %w", err)
	}
	absZip, err := filepath.Abs(zipPath)
	if err != nil {
		return BatchZipExportDTO{}, fmt.Errorf("resolve export zip: %w", err)
	}
	rel, err := filepath.Rel(absExports, absZip)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return BatchZipExportDTO{}, errors.New("export path escapes managed exports directory")
	}

	info, err := os.Lstat(absZip)
	if err != nil {
		return BatchZipExportDTO{}, fmt.Errorf("export archive not found for batch %q", id)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return BatchZipExportDTO{}, errors.New("export archive must be a regular non-symlink file")
	}
	if info.Size() <= 0 || info.Size() > maxZipExportDownloadBytes {
		return BatchZipExportDTO{}, fmt.Errorf("export archive size %d exceeds download limit (%d bytes)", info.Size(), maxZipExportDownloadBytes)
	}

	raw, err := os.ReadFile(absZip)
	if err != nil {
		return BatchZipExportDTO{}, fmt.Errorf("read export archive: %w", err)
	}
	sum := sha256.Sum256(raw)

	return BatchZipExportDTO{
		BatchID:       id,
		FileName:      fileName,
		SizeBytes:     int64(len(raw)),
		SHA256:        hex.EncodeToString(sum[:]),
		ContentBase64: base64.StdEncoding.EncodeToString(raw),
	}, nil
}

// AutoImportAndEncrypt performs the complete 1-click automated workflow:
// 1) Safely stages uploaded or local PHP files/folders/ZIPs into managed imports/<batch-id>/ (originals untouched),
// 2) Auto-detects Laravel vs Standalone PHP policy and best available first-party engine,
// 3) Captures optional plaintext baseline output for execution parity proof,
// 4) Encrypts all eligible PHP files into isolated encrypted/<batch-id>/, packages verified ZIP in exports/,
// 5) Saves runtime decryption keys to owner-only 0600 vault/<batch-id>.env (strictly outside webroot),
// 6) Executes live PHP verification & fail-closed anti-tamper tests, and saves secret-free history in SQLite.
func (a *DesktopApp) AutoImportAndEncrypt(req AutoEncryptRequest) (AutoEncryptResult, error) {
	ctx := a.baseContext()

	if req.EvaluationDemo {
		maxExp := a.clk.Now().UTC().Add(7 * 24 * time.Hour).Unix()
		if req.ExpiresAtUnix <= 0 || req.ExpiresAtUnix > maxExp {
			req.ExpiresAtUnix = maxExp
		}
	} else {
		if err := a.RequireFeature(licensing.FeatureAutoEncrypt); err != nil {
			return AutoEncryptResult{}, err
		}
	}

	if len(req.UploadedFiles) == 0 && len(req.LocalPaths) == 0 {
		return AutoEncryptResult{}, errors.New("import at least one PHP file, folder, or ZIP archive to encrypt")
	}
	if len(req.UploadedFiles) > maxUploadedFilesPerBatch {
		return AutoEncryptResult{}, fmt.Errorf("uploaded file count %d exceeds per-batch limit of %d files", len(req.UploadedFiles), maxUploadedFilesPerBatch)
	}
	if len(req.LocalPaths) > maxUploadedFilesPerBatch {
		return AutoEncryptResult{}, fmt.Errorf("local path count %d exceeds per-batch limit of %d paths", len(req.LocalPaths), maxUploadedFilesPerBatch)
	}

	importsDir, encryptedDir, exportsDir, vaultDir := a.managedDirs()
	for _, d := range []string{importsDir, encryptedDir, exportsDir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return AutoEncryptResult{}, fmt.Errorf("prepare managed workspace directory: %w", err)
		}
	}
	if err := os.MkdirAll(vaultDir, 0o700); err != nil {
		return AutoEncryptResult{}, fmt.Errorf("prepare managed key vault directory: %w", err)
	}

	batchID, err := a.ids.NewID("batch")
	if err != nil {
		return AutoEncryptResult{}, fmt.Errorf("generate batch id: %w", err)
	}
	batchID = sanitizeBatchID(batchID)
	now := a.clk.Now().UTC()

	importBatchDir := filepath.Join(importsDir, batchID)
	outputBatchDir := filepath.Join(encryptedDir, batchID)
	zipFileName := batchID + "-protected.zip"
	zipOutPath := filepath.Join(exportsDir, zipFileName)
	keyVaultPath := filepath.Join(vaultDir, batchID+".env")
	deployGuidePath := filepath.Join(vaultDir, batchID+"-DEPLOY.txt")

	if err := os.MkdirAll(importBatchDir, 0o750); err != nil {
		return AutoEncryptResult{}, fmt.Errorf("create import staging directory: %w", err)
	}

	// Step 1: Stage imported files safely into importBatchDir (never touching originals).
	stagedFiles, err := a.stageAutoImports(ctx, importBatchDir, req.UploadedFiles, req.LocalPaths)
	if err != nil {
		_ = os.RemoveAll(importBatchDir)
		return AutoEncryptResult{}, err
	}
	if len(stagedFiles) == 0 {
		_ = os.RemoveAll(importBatchDir)
		return AutoEncryptResult{}, errors.New("no regular files were found in the imported selection")
	}

	// Step 2: Resolve active PHP binary & engine ("auto" | "whalephp-native" | "wallphp-native" | "sealed-envelope").
	phpBin := a.resolveEffectivePHPBinary(ctx)
	nativeStatus := nativeengine.Discover(ctx, a.repoRoot, phpBin)

	requestedEngine := strings.ToLower(strings.TrimSpace(req.Engine))
	if requestedEngine == "" {
		requestedEngine = "auto"
	}

	var selectedEngine protection.EngineID
	var selectionReason string
	switch requestedEngine {
	case "auto":
		if nativeStatus.Ready {
			selectedEngine = protection.EngineWhalePHPNative
			selectionReason = fmt.Sprintf("Auto-selected 100%% first-party WhalePHP Native Engine (WPHP03/%s · ext: whalephp ready for PHP %s, zero eval()).", nativeStatus.BytecodeFormat, nativeStatus.PHPVersion)
		} else {
			selectedEngine = protection.EngineSealedEnvelope
			selectionReason = fmt.Sprintf("Auto-selected WhalePHP Portable Envelope (WALLPHP-ENV-V1 · AES-256-GCM + Ed25519) for immediate zero-extension execution on %s.", runtime.GOOS)
		}
	case string(protection.EngineWhalePHPNative), string(protection.EngineWALLPHPNative):
		selectedEngine = protection.EngineWhalePHPNative
		if !nativeStatus.EncoderReady {
			_ = os.RemoveAll(importBatchDir)
			return AutoEncryptResult{}, errors.New("WhalePHP Native Engine encoder (wallphp-encoder) was not found locally. Build it with `make build-native` or switch Engine to Auto / WhalePHP Portable Envelope")
		}
		if nativeStatus.LoaderReady {
			selectionReason = fmt.Sprintf("Explicitly selected WhalePHP Native Engine (WPHP03/%s · PHP %s whalephp Zend loader ready locally).", nativeStatus.BytecodeFormat, nativeStatus.PHPVersion)
		} else {
			selectionReason = "Explicitly selected WhalePHP Native Engine (WPHP03 · encrypted artifacts ready for Linux PHP 8.1–8.5 servers with whalephp.so)."
		}
	case string(protection.EngineSealedEnvelope):
		selectedEngine = protection.EngineSealedEnvelope
		selectionReason = "Explicitly selected WhalePHP Portable Envelope (WALLPHP-ENV-V1 · zero-extension AES-256-GCM + Ed25519)."
	default:
		_ = os.RemoveAll(importBatchDir)
		return AutoEncryptResult{}, fmt.Errorf("unsupported automated engine %q (supported: auto, whalephp-native, sealed-envelope)", req.Engine)
	}

	// Step 3: Auto-detect Laravel project vs Standalone / Multi-File PHP batch.
	pol, policyLabel := selectAutoProtectionPolicy(importBatchDir)
	productID := normalizeProductID(req.ProductID)
	if strings.TrimSpace(req.ProductID) == "" {
		productID = "wallphp-" + sanitizeProductSlug(req.BatchLabel, batchID)
	}
	if _, err := protection.BuildEnvelopeAAD("index.php", productID); err != nil {
		productID = defaultProtectionProductID
	}

	batchLabel := strings.TrimSpace(req.BatchLabel)
	if batchLabel == "" {
		if len(stagedFiles) == 1 {
			batchLabel = stagedFiles[0]
		} else {
			batchLabel = fmt.Sprintf("%d PHP files (%s)", len(stagedFiles), stagedFiles[0])
		}
	}

	// Step 4: Auto-detect runnable PHP entrypoint and capture plaintext baseline output (optional).
	runLive := true
	if req.RunLiveTest != nil {
		runLive = *req.RunLiveTest
	}
	runHTTP := true
	if req.RunHTTPTest != nil {
		runHTTP = *req.RunHTTPTest
	}
	attachAI := true
	if req.AttachAIDirectives != nil {
		attachAI = *req.AttachAIDirectives
	}
	strictRT := true
	if req.StrictRuntime != nil {
		strictRT = *req.StrictRuntime
	}

	entryRel := strings.TrimSpace(filepath.ToSlash(req.LiveEntryRelPath))
	if entryRel != "" {
		if _, vErr := scanner.ValidateRelativePath(entryRel, 512); vErr != nil {
			_ = os.RemoveAll(importBatchDir)
			return AutoEncryptResult{}, fmt.Errorf("unsafe liveEntryRelPath: %w", vErr)
		}
	} else {
		entryRel = autoDetectRunnableEntry(importBatchDir, stagedFiles)
	}

	baselineRan := false
	baselineOut := ""
	if runLive && entryRel != "" && phpBin != "" {
		if bOut, bCode := runPlaintextPHPBaseline(ctx, phpBin, importBatchDir, entryRel); bCode == 0 {
			baselineRan = true
			baselineOut = bOut
		}
	}

	// Step 5: Generate fresh CSPRNG runtime keys in memory (zeroed on return, saved ONLY to 0600 vault file).
	pubKey, signPriv, err := protection.GenerateSigningKeyPair()
	if err != nil {
		return AutoEncryptResult{}, err
	}
	defer clear(signPriv)

	aesKey, err := protection.GenerateEnvelopeKey()
	if err != nil {
		return AutoEncryptResult{}, err
	}
	defer clear(aesKey)

	keyID, err := a.ids.NewID("wallphp-auto")
	if err != nil {
		return AutoEncryptResult{}, fmt.Errorf("generate key id: %w", err)
	}

	vendorOpts := map[string]string{
		"strict_runtime": strconv.FormatBool(strictRT),
		"string_vault":   "true",
	}
	if req.StringVault != nil && !*req.StringVault {
		vendorOpts["string_vault"] = "false"
	}
	if req.StripPrivateSymbols {
		vendorOpts["strip_private_symbols"] = "true"
	}
	if req.RequireRuntimeLicense {
		vendorOpts["require_license"] = "true"
	}
	if domain := strings.TrimSpace(req.AllowedDomain); domain != "" {
		vendorOpts["allowed_domain"] = domain
	}
	if req.ExpiresAtUnix > 0 {
		vendorOpts["expires_at_unix"] = strconv.FormatInt(req.ExpiresAtUnix, 10)
	}

	// Step 6: Execute isolated protection pipeline (encrypts into outputBatchDir, signs manifest, verifies ZIP).
	pipe := a.newProtectionPipeline()
	buildRes, err := pipe.Execute(ctx, protection.BuildRequest{
		ProductID:           productID,
		KeyID:               keyID,
		InputMode:           protection.InputModeDirectory,
		SourcePath:          importBatchDir,
		OutputDir:           outputBatchDir,
		OutputZIPPath:       zipOutPath,
		ManifestOutPath:     filepath.Join(exportsDir, batchID+"-manifest.sig.json"),
		Engine:              selectedEngine,
		Policy:              pol,
		EnvelopeKey:         aesKey,
		SigningPrivateKey:   signPriv,
		IncludeAIDirectives: attachAI,
		AIProfile: aipolicy.DirectiveProfile{
			SiteName:      productID,
			ContactEmail:  "security@example.com",
			PolicyURL:     "https://example.com/policies/ai-protection",
			EffectiveDate: now.Format("2006-01-02"),
		},
		VendorOptions: vendorOpts,
	})
	if err != nil {
		return AutoEncryptResult{}, err
	}

	// Step 7: Save runtime credentials strictly to owner-only 0600 vault file outside webroot.
	masterKeyHex := hex.EncodeToString(aesKey)
	publicKeyHex := hex.EncodeToString(pubKey)
	runCmdHint, err := writeBatchVaultFiles(
		keyVaultPath,
		deployGuidePath,
		batchID,
		selectedEngine,
		outputBatchDir,
		zipOutPath,
		entryRel,
		nativeStatus.LoaderPath,
		req.AllowedDomain,
		masterKeyHex,
		publicKeyHex,
		strictRT,
	)
	if err != nil {
		return AutoEncryptResult{}, fmt.Errorf("write runtime key vault: %w", err)
	}

	if selectedEngine == protection.EngineSealedEnvelope {
		a.cacheEphemeralKey(
			buildRes.OutputDir,
			aesKey,
			buildRes.ProductID,
			buildRes.SourceTreeDigestSHA256,
			buildRes.OutputTreeDigestSHA256,
		)
	}

	execDTO := mapBuildResultToDTO(buildRes, attachAI)

	// Step 8: Verify zero plaintext on disk + extract encrypted ciphertext preview.
	protectedRels := make([]string, 0, len(buildRes.Files))
	for _, f := range buildRes.Files {
		if f.Disposition == protection.DispositionProtected {
			protectedRels = append(protectedRels, f.RelPath)
		}
	}
	zeroPlaintextOK, previewRel, previewSnippet := inspectEncryptedArtifacts(importBatchDir, outputBatchDir, selectedEngine, entryRel, protectedRels)

	// Step 9: Run live PHP execution + anti-tamper verification on the encrypted output!
	if runLive && entryRel != "" {
		if protection.IsNativeEngine(selectedEngine) {
			nativeRep, nErr := nativeengine.ValidateLiveNativeBuild(ctx, nativeengine.LiveNativeValidationRequest{
				WorkspaceRoot:     a.repoRoot,
				PHPBinary:         phpBin,
				OutputDir:         buildRes.OutputDir,
				EntryRelPath:      entryRel,
				ProtectedRelPaths: protectedRels,
				MasterKeyHex:      masterKeyHex,
				PublicKeyHex:      publicKeyHex,
				AllowedHost:       req.AllowedDomain,
				TestHTTP:          runHTTP,
			})
			if nErr == nil {
				mapped := mapNativeLiveReportToDTO(nativeRep)
				mapped.ZeroPlaintextPass = zeroPlaintextOK
				execDTO.LiveValidation = &mapped
			}
		} else {
			liveRes, liveErr := a.runLiveValidationWithKey(
				ctx,
				buildRes.OutputDir,
				entryRel,
				phpBin,
				runHTTP,
				buildRes.SourceTreeDigestSHA256,
				buildRes.OutputTreeDigestSHA256,
				aesKey,
				nil,
			)
			if liveErr == nil {
				liveRes.ZeroPlaintextPass = liveRes.ZeroPlaintextPass && zeroPlaintextOK
				execDTO.LiveValidation = &liveRes
			}
		}
	}

	outputParity := false
	liveTested := false
	livePassed := false
	if execDTO.LiveValidation != nil && execDTO.LiveValidation.Executed {
		liveTested = true
		livePassed = execDTO.LiveValidation.AllPassed
		if baselineRan && execDTO.LiveValidation.CLISuccess {
			outputParity = strings.TrimSpace(baselineOut) == strings.TrimSpace(execDTO.LiveValidation.CLIOutput)
		}
	}

	// Step 10: Persist secret-free batch summary into SQLite history.
	histItem := AutoEncryptHistoryItem{
		BatchID:           batchID,
		BatchLabel:        batchLabel,
		CreatedAt:         now.Format(time.RFC3339),
		Engine:            string(selectedEngine),
		PolicyApplied:     policyLabel,
		ImportedCount:     len(stagedFiles),
		ProtectedCount:    execDTO.ProtectedCount,
		ImportDir:         importBatchDir,
		OutputDir:         outputBatchDir,
		ZipOutputPath:     zipOutPath,
		ZipSHA256:         execDTO.ZipSHA256,
		KeyVaultPath:      keyVaultPath,
		LiveTested:        liveTested,
		LivePassed:        livePassed,
		OutputParityMatch: outputParity,
	}
	a.appendAutoEncryptHistory(ctx, histItem)

	return AutoEncryptResult{
		BatchID:                 batchID,
		BatchLabel:              batchLabel,
		CreatedAt:               now.Format(time.RFC3339),
		RequestedEngine:         requestedEngine,
		SelectedEngine:          string(selectedEngine),
		EngineSelectionReason:   selectionReason,
		PolicyApplied:           policyLabel,
		ImportedCount:           len(stagedFiles),
		ImportDir:               importBatchDir,
		OutputDir:               outputBatchDir,
		ZipOutputPath:           zipOutPath,
		ZipFileName:             zipFileName,
		ZipSHA256:               execDTO.ZipSHA256,
		ZipVerified:             execDTO.ZipVerified,
		KeyVaultPath:            keyVaultPath,
		DeployGuidePath:         deployGuidePath,
		RunCommandHint:          runCmdHint,
		EntryRelPath:            entryRel,
		PlaintextBaselineRan:    baselineRan,
		PlaintextBaselineOutput: baselineOut,
		OutputParityMatch:       outputParity,
		ZeroPlaintextVerified:   zeroPlaintextOK,
		EncryptedPreviewPath:    previewRel,
		EncryptedPreviewSnippet: previewSnippet,
		Execution:               execDTO,
	}, nil
}

func (a *DesktopApp) stageAutoImports(
	ctx context.Context,
	destDir string,
	uploaded []UploadedFileDTO,
	localPaths []string,
) ([]string, error) {
	seenLower := make(map[string]struct{})
	staged := make([]string, 0, len(uploaded)+len(localPaths))
	var totalBytes int64

	// Case A: Single uploaded ZIP archive -> safe extract into destDir
	if len(uploaded) == 1 && len(localPaths) == 0 && strings.HasSuffix(strings.ToLower(strings.TrimSpace(uploaded[0].RelPath)), ".zip") {
		raw, err := decodeUploadedPayload(uploaded[0].ContentBase64, maxTotalUploadedBatchBytes)
		if err != nil {
			return nil, fmt.Errorf("decode uploaded ZIP archive: %w", err)
		}
		tmpZip, err := os.CreateTemp("", "wallphp-upload-*.zip")
		if err != nil {
			return nil, fmt.Errorf("create temp upload zip: %w", err)
		}
		tmpZipPath := tmpZip.Name()
		defer func() { _ = os.Remove(tmpZipPath) }()
		if _, err := tmpZip.Write(raw); err != nil {
			_ = tmpZip.Close()
			return nil, fmt.Errorf("write temp upload zip: %w", err)
		}
		if err := tmpZip.Close(); err != nil {
			return nil, fmt.Errorf("close temp upload zip: %w", err)
		}
		if _, err := archive.SafeExtract(ctx, tmpZipPath, destDir, archive.DefaultLimits()); err != nil {
			return nil, fmt.Errorf("unsafe uploaded ZIP archive rejected: %w", err)
		}
		return listStagedRelPaths(destDir)
	}

	// Case B: Uploaded individual / multi-file / folder-tree payloads
	for _, uf := range uploaded {
		rel, err := sanitizeImportedRelPath(uf.RelPath)
		if err != nil {
			return nil, fmt.Errorf("rejected unsafe uploaded path %q: %w", uf.RelPath, err)
		}
		lower := strings.ToLower(rel)
		if _, dup := seenLower[lower]; dup {
			return nil, fmt.Errorf("duplicate imported path %q (case-insensitive collision)", rel)
		}
		seenLower[lower] = struct{}{}

		raw, err := decodeUploadedPayload(uf.ContentBase64, maxSingleUploadedFileBytes)
		if err != nil {
			return nil, fmt.Errorf("invalid payload for %q: %w", rel, err)
		}
		totalBytes += int64(len(raw))
		if totalBytes > maxTotalUploadedBatchBytes {
			return nil, fmt.Errorf("total imported payload exceeds %d MiB limit", maxTotalUploadedBatchBytes/(1024*1024))
		}

		dst := filepath.Join(destDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return nil, fmt.Errorf("prepare staging directory for %q: %w", rel, err)
		}
		if err := os.WriteFile(dst, raw, 0o640); err != nil {
			return nil, fmt.Errorf("stage uploaded file %q: %w", rel, err)
		}
		staged = append(staged, rel)
	}

	// Case C: Local filesystem paths (from Wails native picker or CLI auto-encrypt)
	if len(localPaths) > 0 {
		// Single directory or single ZIP shortcut
		if len(localPaths) == 1 && len(uploaded) == 0 {
			p := strings.TrimSpace(localPaths[0])
			if err := validateNoTraversalOrNUL(p); err != nil {
				return nil, fmt.Errorf("unsafe local path %q: %w", p, err)
			}
			absP, err := filepath.Abs(p)
			if err != nil {
				return nil, fmt.Errorf("resolve local path %q: %w", p, err)
			}
			info, err := os.Lstat(absP)
			if err != nil {
				return nil, fmt.Errorf("inspect local path %q: %w", p, err)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("refusing symlink input %q", p)
			}
			if info.IsDir() {
				if err := copyDirectorySafely(ctx, absP, destDir, config.DefaultScanLimits()); err != nil {
					return nil, err
				}
				return listStagedRelPaths(destDir)
			}
			if strings.HasSuffix(strings.ToLower(absP), ".zip") {
				if _, err := archive.SafeExtract(ctx, absP, destDir, archive.DefaultLimits()); err != nil {
					return nil, fmt.Errorf("unsafe ZIP archive %q rejected: %w", p, err)
				}
				return listStagedRelPaths(destDir)
			}
		}

		// Multiple local regular files (or mixed files) — compute common ancestor dir if all share one
		absFiles := make([]string, 0, len(localPaths))
		for _, rawPath := range localPaths {
			p := strings.TrimSpace(rawPath)
			if p == "" {
				continue
			}
			if err := validateNoTraversalOrNUL(p); err != nil {
				return nil, fmt.Errorf("unsafe local path %q: %w", p, err)
			}
			absP, err := filepath.Abs(p)
			if err != nil {
				return nil, fmt.Errorf("resolve local path %q: %w", p, err)
			}
			info, err := os.Lstat(absP)
			if err != nil {
				return nil, fmt.Errorf("inspect local path %q: %w", p, err)
			}
			if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
				return nil, fmt.Errorf("local import %q must be a regular non-symlink file", p)
			}
			if info.Size() > maxSingleUploadedFileBytes {
				return nil, fmt.Errorf("file %q exceeds %d MiB single-file limit", p, maxSingleUploadedFileBytes/(1024*1024))
			}
			absFiles = append(absFiles, absP)
		}

		commonBase := commonParentDir(absFiles)
		for _, absP := range absFiles {
			relCandidate := filepath.Base(absP)
			if commonBase != "" {
				if relFromBase, rErr := filepath.Rel(commonBase, absP); rErr == nil && relFromBase != "." && !strings.HasPrefix(relFromBase, "..") {
					relCandidate = filepath.ToSlash(relFromBase)
				}
			}
			rel, err := sanitizeImportedRelPath(relCandidate)
			if err != nil {
				return nil, fmt.Errorf("invalid staged relative path for %q: %w", absP, err)
			}
			lower := strings.ToLower(rel)
			if _, dup := seenLower[lower]; dup {
				return nil, fmt.Errorf("duplicate imported filename %q", rel)
			}
			seenLower[lower] = struct{}{}

			raw, err := os.ReadFile(absP)
			if err != nil {
				return nil, fmt.Errorf("read local file %q: %w", absP, err)
			}
			totalBytes += int64(len(raw))
			if totalBytes > maxTotalUploadedBatchBytes {
				return nil, fmt.Errorf("total imported size exceeds %d MiB limit", maxTotalUploadedBatchBytes/(1024*1024))
			}
			dst := filepath.Join(destDir, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
				return nil, err
			}
			if err := os.WriteFile(dst, raw, 0o640); err != nil {
				return nil, err
			}
			staged = append(staged, rel)
		}
	}

	sort.Strings(staged)
	return staged, nil
}

func decodeUploadedPayload(b64 string, maxBytes int64) ([]byte, error) {
	cleaned := strings.TrimSpace(b64)
	// Support optional data URL prefix gracefully if provided
	if idx := strings.Index(cleaned, ";base64,"); idx >= 0 {
		cleaned = cleaned[idx+len(";base64,"):]
	}
	if int64(base64.StdEncoding.DecodedLen(len(cleaned))) > maxBytes+4 {
		return nil, fmt.Errorf("payload exceeds %d byte cap", maxBytes)
	}
	raw, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 encoding: %w", err)
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("decoded payload %d bytes exceeds %d byte cap", len(raw), maxBytes)
	}
	return raw, nil
}

func sanitizeImportedRelPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("empty relative path")
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", errors.New("contains NUL byte")
	}
	// Reject Windows drive letters (C:\...) and UNC prefixes (\\server\share) before slash normalization
	if len(trimmed) >= 2 && trimmed[1] == ':' && ((trimmed[0] >= 'a' && trimmed[0] <= 'z') || (trimmed[0] >= 'A' && trimmed[0] <= 'Z')) {
		return "", errors.New("absolute drive path is not allowed")
	}
	if strings.HasPrefix(trimmed, `\\`) || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, `\`) {
		return "", errors.New("absolute or UNC path is not allowed")
	}

	normalized := strings.ReplaceAll(trimmed, `\`, "/")
	validRel, err := scanner.ValidateRelativePath(normalized, 240)
	if err != nil {
		return "", err
	}
	for _, seg := range strings.Split(validRel, "/") {
		base := seg
		if dot := strings.IndexByte(base, '.'); dot >= 0 {
			base = base[:dot]
		}
		if _, reserved := windowsReservedDeviceNames[strings.ToUpper(base)]; reserved {
			return "", fmt.Errorf("reserved Windows device filename %q is not allowed", seg)
		}
	}
	return validRel, nil
}

func commonParentDir(absPaths []string) string {
	if len(absPaths) == 0 {
		return ""
	}
	if len(absPaths) == 1 {
		return filepath.Dir(absPaths[0])
	}
	parts := strings.Split(filepath.Clean(filepath.Dir(absPaths[0])), string(filepath.Separator))
	for _, p := range absPaths[1:] {
		cur := strings.Split(filepath.Clean(filepath.Dir(p)), string(filepath.Separator))
		limit := len(parts)
		if len(cur) < limit {
			limit = len(cur)
		}
		i := 0
		for i < limit && parts[i] == cur[i] {
			i++
		}
		parts = parts[:i]
		if len(parts) == 0 {
			return ""
		}
	}
	joined := strings.Join(parts, string(filepath.Separator))
	if joined == "" && strings.HasPrefix(absPaths[0], string(filepath.Separator)) {
		return string(filepath.Separator)
	}
	return joined
}

func copyDirectorySafely(ctx context.Context, srcDir, destDir string, limits config.ScanLimits) error {
	var fileCount int
	var totalBytes int64
	excludedDirs := map[string]struct{}{
		".git": {}, "vendor": {}, "node_modules": {},
	}
	return filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if p == srcDir {
			return nil
		}
		info, lErr := os.Lstat(p)
		if lErr != nil {
			return lErr
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if _, skip := excludedDirs[strings.ToLower(d.Name())]; skip {
				return filepath.SkipDir
			}
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		rel, rErr := filepath.Rel(srcDir, p)
		if rErr != nil {
			return rErr
		}
		cleanRel, sErr := sanitizeImportedRelPath(filepath.ToSlash(rel))
		if sErr != nil {
			return sErr
		}
		fileCount++
		if limits.MaxFiles > 0 && fileCount > limits.MaxFiles {
			return fmt.Errorf("imported directory exceeds max file limit (%d)", limits.MaxFiles)
		}
		totalBytes += info.Size()
		if limits.MaxTotalBytes > 0 && totalBytes > limits.MaxTotalBytes {
			return fmt.Errorf("imported directory exceeds max total size (%d bytes)", limits.MaxTotalBytes)
		}
		dst := filepath.Join(destDir, filepath.FromSlash(cleanRel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return err
		}
		in, err := os.Open(p)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
		if err != nil {
			return err
		}
		_, cpErr := io.Copy(out, io.LimitReader(in, maxSingleUploadedFileBytes+1))
		clErr := out.Close()
		if cpErr != nil {
			return cpErr
		}
		return clErr
	})
}

func listStagedRelPaths(rootDir string) ([]string, error) {
	files := make([]string, 0)
	err := filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, rErr := filepath.Rel(rootDir, p)
		if rErr != nil {
			return rErr
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	sort.Strings(files)
	return files, err
}

func selectAutoProtectionPolicy(stagedDir string) (protection.ProtectionPolicy, string) {
	_, hasArtisan := os.Stat(filepath.Join(stagedDir, "artisan"))
	_, hasComposer := os.Stat(filepath.Join(stagedDir, "composer.json"))
	if hasArtisan == nil && hasComposer == nil {
		return protection.DefaultLaravelPolicy(), "laravel-safe-default (preserves Laravel boot entrypoints, encrypts app/ business logic)"
	}
	return protection.ProtectionPolicy{
		Name:                 "standalone-php-all",
		ProtectRoutes:        true,
		KeepReadablePatterns: nil,
		ExcludePatterns: []string{
			".git/**",
			"vendor/**",
			"node_modules/**",
			"*.map",
		},
		IncludeExtensions: []string{".php", ".phtml"},
		ScanLimits:        config.DefaultScanLimits(),
	}, "standalone-php-all (encrypts 100% of imported PHP files)"
}

func autoDetectRunnableEntry(stagedDir string, stagedFiles []string) string {
	for _, preferred := range []string{"public/index.php", "index.php", "app.php", "main.php"} {
		for _, f := range stagedFiles {
			if f == preferred {
				return f
			}
		}
	}
	// Prefer a .php file that executes code (echo / print / return / require) rather than pure class declaration
	firstPHP := ""
	for _, f := range stagedFiles {
		lower := strings.ToLower(f)
		if !strings.HasSuffix(lower, ".php") && !strings.HasSuffix(lower, ".phtml") {
			continue
		}
		if firstPHP == "" {
			firstPHP = f
		}
		raw, err := os.ReadFile(filepath.Join(stagedDir, filepath.FromSlash(f)))
		if err != nil {
			continue
		}
		txt := string(raw)
		if strings.Contains(txt, "echo ") || strings.Contains(txt, "echo(") || strings.Contains(txt, "print ") || strings.Contains(txt, "json_encode(") {
			return f
		}
	}
	return firstPHP
}

func runPlaintextPHPBaseline(ctx context.Context, phpBin, stagedDir, entryRel string) (string, int) {
	runCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	entryAbs := filepath.Join(stagedDir, filepath.FromSlash(entryRel))
	cmd := exec.CommandContext(runCtx, phpBin, entryAbs)
	cmd.Dir = stagedDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	out := strings.TrimSpace(stdout.String())
	if len(out) > 16*1024 {
		out = out[:16*1024] + "... (truncated)"
	}
	return out, exitCode
}

func inspectEncryptedArtifacts(
	srcDir string,
	outDir string,
	engine protection.EngineID,
	entryRel string,
	protectedRels []string,
) (zeroPlaintextOK bool, previewRel string, previewSnippet string) {
	if len(protectedRels) == 0 {
		return false, "", ""
	}
	zeroPlaintextOK = true
	for _, rel := range protectedRels {
		encBytes, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(rel)))
		if err != nil || len(encBytes) == 0 {
			zeroPlaintextOK = false
			continue
		}
		if protection.IsNativeEngine(engine) {
			isArmored := bytes.Contains(encBytes, []byte("/* WHALEPHP:B64:")) && bytes.Contains(encBytes, []byte("WHALEPHP:END */"))
			isLegacy := bytes.Contains(encBytes, []byte("WPHP01")) && bytes.Contains(encBytes, []byte("__halt_compiler();"))
			if !isArmored && !isLegacy {
				zeroPlaintextOK = false
			}
		} else {
			if !bytes.Contains(encBytes, []byte("EnvelopeLoader::load")) {
				zeroPlaintextOK = false
			}
		}
		// Spot-check significant original code lines (length >= 24 chars, non-comment) do not appear in plaintext
		if srcBytes, sErr := os.ReadFile(filepath.Join(srcDir, filepath.FromSlash(rel))); sErr == nil {
			for _, line := range strings.Split(string(srcBytes), "\n") {
				trimmed := strings.TrimSpace(line)
				if len(trimmed) < 24 || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "<?php") || strings.HasPrefix(trimmed, "declare(") {
					continue
				}
				if bytes.Contains(encBytes, []byte(trimmed)) {
					zeroPlaintextOK = false
					break
				}
			}
		}
	}

	previewRel = protectedRels[0]
	for _, rel := range protectedRels {
		if rel == entryRel {
			previewRel = rel
			break
		}
	}
	if raw, err := os.ReadFile(filepath.Join(outDir, filepath.FromSlash(previewRel))); err == nil {
		previewSnippet = sanitizePreviewBytes(raw, 680)
	}
	return zeroPlaintextOK, previewRel, previewSnippet
}

func sanitizePreviewBytes(raw []byte, maxChars int) string {
	n := len(raw)
	if n > maxChars {
		n = maxChars
	}
	var sb strings.Builder
	sb.Grow(n + 16)
	for i := 0; i < n; i++ {
		b := raw[i]
		if b == '\n' || b == '\r' || b == '\t' || (b >= 32 && b <= 126) {
			sb.WriteByte(b)
		} else {
			sb.WriteByte('.')
		}
	}
	if len(raw) > maxChars {
		sb.WriteString(" ... [WPHP03 ciphertext]")
	}
	return sb.String()
}

func writeBatchVaultFiles(
	vaultEnvPath string,
	guidePath string,
	batchID string,
	engine protection.EngineID,
	outputDir string,
	zipPath string,
	entryRel string,
	loaderPath string,
	allowedDomain string,
	masterKeyHex string,
	publicKeyHex string,
	strictRuntime bool,
) (string, error) {
	if entryRel == "" {
		entryRel = "index.php"
	}
	entryFull := filepath.Join(outputDir, filepath.FromSlash(entryRel))

	var envContent strings.Builder
	var guide strings.Builder
	var runHint string

	envContent.WriteString("# WhalePHP Automated Runtime Key Vault (Owner-Only 0600 — NEVER commit or place inside webroot)\n")
	envContent.WriteString(fmt.Sprintf("# Batch ID: %s | Engine: %s\n", batchID, engine))

	if protection.IsNativeEngine(engine) {
		envContent.WriteString(fmt.Sprintf("WHALEPHP_MASTER_KEY=%s\n", masterKeyHex))
		envContent.WriteString(fmt.Sprintf("WHALEPHP_PUBLIC_KEY=%s\n", publicKeyHex))
		if strings.TrimSpace(allowedDomain) != "" {
			firstHost := strings.TrimSpace(strings.Split(allowedDomain, ",")[0])
			envContent.WriteString(fmt.Sprintf("WHALEPHP_SERVER_HOST=%s\n", firstHost))
		}
		if loaderPath != "" {
			envContent.WriteString(fmt.Sprintf("WHALEPHP_LOADER_PATH=%s\n", loaderPath))
		}
		if runtime.GOOS == "windows" {
			runHint = fmt.Sprintf(`# Load keys from %q into environment, then deploy %q to Linux PHP 8.1-8.5 with whalephp.so`, vaultEnvPath, zipPath)
		} else {
			extArg := loaderPath
			if extArg == "" {
				extArg = "whalephp.so"
			}
			runHint = fmt.Sprintf(`set -a; source %q; set +a; php -d extension=%q %q`, vaultEnvPath, extArg, entryFull)
		}
	} else {
		envContent.WriteString(fmt.Sprintf("WALLPHP_ENVELOPE_KEY=%s\n", masterKeyHex))
		if strictRuntime {
			envContent.WriteString("WALLPHP_STRICT_RUNTIME=1\n")
		} else {
			envContent.WriteString("WALLPHP_STRICT_RUNTIME=0\n")
		}
		if runtime.GOOS == "windows" {
			runHint = fmt.Sprintf(`Get-Content %q | Where-Object { $_ -match '^[^#].*=' } | ForEach-Object { $k,$v = $_ -split '=',2; Set-Item "Env:$k" $v }; php %q`, vaultEnvPath, entryFull)
		} else {
			runHint = fmt.Sprintf(`set -a; source %q; set +a; php %q`, vaultEnvPath, entryFull)
		}
	}

	if err := os.WriteFile(vaultEnvPath, []byte(envContent.String()), 0o600); err != nil {
		return "", err
	}

	guide.WriteString("WALLPHP Automated Deployment & Runtime Guide\n")
	guide.WriteString("============================================\n")
	guide.WriteString(fmt.Sprintf("Batch ID          : %s\n", batchID))
	guide.WriteString(fmt.Sprintf("Engine            : %s\n", engine))
	guide.WriteString(fmt.Sprintf("Encrypted Output  : %s\n", outputDir))
	guide.WriteString(fmt.Sprintf("Verified Export   : %s\n", zipPath))
	guide.WriteString(fmt.Sprintf("Key Vault (0600)  : %s\n\n", vaultEnvPath))
	guide.WriteString("Quick Run Command:\n")
	guide.WriteString("  " + runHint + "\n\n")
	guide.WriteString("Security Note:\n")
	guide.WriteString("  Keep the .env vault file strictly outside your public webroot and never commit it to git.\n")

	if err := os.WriteFile(guidePath, []byte(guide.String()), 0o600); err != nil {
		return "", err
	}
	return runHint, nil
}

func mapNativeLiveReportToDTO(rep nativeengine.LiveNativeValidationReport) LivePHPValidationResult {
	tamperDTOs := make([]TamperTestResultDTO, 0, len(rep.SecurityChecks))
	for _, sc := range rep.SecurityChecks {
		tamperDTOs = append(tamperDTOs, TamperTestResultDTO{
			Name:        sc.Name,
			Passed:      sc.Passed,
			ExitCode:    sc.ExitCode,
			ErrorOutput: sc.Detail,
			Summary:     sc.Detail,
		})
	}
	return LivePHPValidationResult{
		Executed:          rep.Executed,
		SkippedReason:     rep.SkippedReason,
		HostOS:            runtime.GOOS,
		HostArch:          runtime.GOARCH,
		PHPVersion:        rep.PHPVersion,
		ThreadSafety:      rep.ThreadSafety,
		WebSAPIStatus:     runtimephp.WebSAPIUnknownStatus,
		ZeroPlaintextPass: rep.Executed,
		CLISuccess:        rep.CLISuccess,
		CLIExitCode:       rep.CLIExitCode,
		CLIOutput:         rep.CLIOutput,
		CLIDurationMS:     rep.CLIDurationMs,
		HTTPTested:        rep.HTTPTested,
		HTTPSuccess:       rep.HTTPSuccess,
		HTTPStatus:        rep.HTTPStatus,
		HTTPOutput:        rep.HTTPOutput,
		HTTPDurationMS:    rep.HTTPDurationMs,
		TamperTests:       tamperDTOs,
		AllPassed:         rep.AllPassed,
	}
}

func (a *DesktopApp) loadAutoEncryptHistory(ctx context.Context) []AutoEncryptHistoryItem {
	if a.db == nil {
		return []AutoEncryptHistoryItem{}
	}
	pref, err := a.db.Preferences().Get(ctx, prefKeyAutoEncryptHistory)
	if err != nil || strings.TrimSpace(pref.ValueJSON) == "" {
		return []AutoEncryptHistoryItem{}
	}
	var items []AutoEncryptHistoryItem
	if err := json.Unmarshal([]byte(pref.ValueJSON), &items); err != nil || items == nil {
		return []AutoEncryptHistoryItem{}
	}
	return items
}

func (a *DesktopApp) appendAutoEncryptHistory(ctx context.Context, item AutoEncryptHistoryItem) {
	if a.db == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	existing := a.loadAutoEncryptHistory(ctx)
	next := make([]AutoEncryptHistoryItem, 0, len(existing)+1)
	next = append(next, item)
	for _, old := range existing {
		if old.BatchID == item.BatchID {
			continue
		}
		next = append(next, old)
		if len(next) >= maxAutoEncryptHistoryItems {
			break
		}
	}
	encoded, err := json.Marshal(next)
	if err != nil {
		return
	}
	_ = a.db.Preferences().Set(ctx, sqlite.Preference{
		Key:       prefKeyAutoEncryptHistory,
		ValueJSON: string(encoded),
		ValueType: "json",
		UpdatedAt: a.clk.Now().UTC(),
	})
}

func sanitizeBatchID(raw string) string {
	var sb strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			sb.WriteRune(r)
		}
	}
	out := sb.String()
	if len(out) < 4 {
		out = fmt.Sprintf("batch-%d", time.Now().UTC().UnixNano())
	}
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

func sanitizeProductSlug(label, fallback string) string {
	base := path.Base(strings.ReplaceAll(strings.TrimSpace(label), `\`, "/"))
	if idx := strings.LastIndexByte(base, '.'); idx > 0 {
		base = base[:idx]
	}
	var sb strings.Builder
	for _, r := range strings.ToLower(base) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			sb.WriteRune(r)
		} else if r == ' ' || r == '.' {
			sb.WriteByte('-')
		}
		if sb.Len() >= 32 {
			break
		}
	}
	slug := strings.Trim(sb.String(), "-_")
	if slug == "" {
		return sanitizeBatchID(fallback)
	}
	return slug
}
