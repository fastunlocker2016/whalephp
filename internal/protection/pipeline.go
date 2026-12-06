package protection

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/scanner"
)

var (
	// ErrInvalidBuildRequest indicates missing or malformed build configuration.
	ErrInvalidBuildRequest = errors.New("protection: invalid build request")
	// ErrUnsafeOutputPath indicates OutputDir overlaps SourcePath, contains traversal, symlinks, or existing files.
	ErrUnsafeOutputPath = errors.New("protection: unsafe output path")
	// ErrSourceMutated indicates the source tree digest changed between pre-build and post-build verification.
	ErrSourceMutated = errors.New("protection: source immutability check failed")
	// ErrNullingIndicatorFound indicates an AN-001 through AN-004 anti-nulling error was detected in output.
	ErrNullingIndicatorFound = errors.New("protection: anti-nulling error detected in build output")
	// ErrEngineUnavailable indicates a requested vendor or archive adapter was not configured.
	ErrEngineUnavailable = errors.New("protection: required engine or archive adapter unavailable")
	// ErrManifestVerification indicates fail-closed Ed25519 manifest verification failed.
	ErrManifestVerification = errors.New("protection: signed manifest verification failed")
)

// ArchiveHandler abstracts hardened ZIP extraction and verified ZIP creation
// so internal/protection remains decoupled from concrete archive implementations.
type ArchiveHandler interface {
	SafeExtract(ctx context.Context, zipPath, destDir string) error
	CreateAndVerifyZIP(ctx context.Context, srcDir, destZIP string) (string, error)
}

// VendorEncodeRequest defines inputs passed to an official customer-licensed vendor encoder.
type VendorEncodeRequest struct {
	Engine       EngineID          `json:"engine"`
	WorkInputDir string            `json:"work_input_dir"`
	WorkOutDir   string            `json:"work_out_dir"`
	Files        []string          `json:"files"`
	TargetPHP    string            `json:"target_php,omitempty"`
	Options      map[string]string `json:"options,omitempty"`
}

// VendorEncodeResult summarizes outputs written by an official licensed vendor encoder.
type VendorEncodeResult struct {
	Engine         EngineID `json:"engine"`
	EncoderVersion string   `json:"encoder_version,omitempty"`
	EncodedFiles   []string `json:"encoded_files"`
	Warnings       []string `json:"warnings,omitempty"`
}

// VendorEncoder abstracts a first-party native bytecode encoder adapter.
type VendorEncoder interface {
	Engine() EngineID
	Encode(ctx context.Context, req VendorEncodeRequest) (VendorEncodeResult, error)
}

// PipelineOption configures a Pipeline instance.
type PipelineOption func(*Pipeline)

// WithPipelineClock injects a deterministic clock for builds and manifests.
func WithPipelineClock(clk clock.Clock) PipelineOption {
	return func(p *Pipeline) {
		if clk != nil {
			p.clk = clk
		}
	}
}

// WithPipelineIDGenerator injects a deterministic build ID generator.
func WithPipelineIDGenerator(gen clock.IDGenerator) PipelineOption {
	return func(p *Pipeline) {
		if gen != nil {
			p.idGen = gen
		}
	}
}

// WithArchiveHandler injects a hardened ZIP extractor/packer implementation.
func WithArchiveHandler(h ArchiveHandler) PipelineOption {
	return func(p *Pipeline) {
		if h != nil {
			p.archive = h
		}
	}
}

// WithVendorEncoder registers a native encoder adapter for WhalePHP's protection pipeline.
func WithVendorEncoder(v VendorEncoder) PipelineOption {
	return func(p *Pipeline) {
		if v != nil && IsValidEngine(v.Engine()) {
			p.vendors[v.Engine()] = v
			if IsNativeEngine(v.Engine()) {
				p.vendors[EngineWhalePHPNative] = v
				p.vendors[EngineWALLPHPNative] = v
			}
		}
	}
}

// Pipeline orchestrates strictly read-only source ingestion, isolated workspace builds,
// protection execution, AI directives, Ed25519 manifest signing/verification, and anti-nulling audits.
type Pipeline struct {
	clk     clock.Clock
	idGen   clock.IDGenerator
	archive ArchiveHandler
	vendors map[EngineID]VendorEncoder
}

// NewPipeline constructs a hardened Pipeline with injectable adapters.
func NewPipeline(opts ...PipelineOption) *Pipeline {
	p := &Pipeline{
		clk:     clock.SystemClock{},
		idGen:   clock.CryptoIDGenerator{},
		vendors: make(map[EngineID]VendorEncoder),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(p)
		}
	}
	return p
}

// BuildRequest configures a single isolated protection build execution.
// Secret key fields (EnvelopeKey, SigningPrivateKey) are never serialized or logged.
type BuildRequest struct {
	ProductID           string                    `json:"product_id"`
	KeyID               string                    `json:"key_id"`
	InputMode           InputMode                 `json:"input_mode"`
	SourcePath          string                    `json:"source_path"`
	Files               []string                  `json:"files,omitempty"`
	ManifestPath        string                    `json:"manifest_path,omitempty"`
	OutputDir           string                    `json:"output_dir"`
	OutputZIPPath       string                    `json:"output_zip_path,omitempty"`
	ManifestOutPath     string                    `json:"manifest_out_path,omitempty"`
	Engine              EngineID                  `json:"engine"`
	Policy              ProtectionPolicy          `json:"policy"`
	EnvelopeKey         []byte                    `json:"-"`
	SigningPrivateKey   ed25519.PrivateKey        `json:"-"`
	IncludeAIDirectives bool                      `json:"include_ai_directives"`
	AIProfile           aipolicy.DirectiveProfile `json:"ai_profile"`
	TargetPHP           string                    `json:"target_php,omitempty"`
	VendorOptions       map[string]string         `json:"vendor_options,omitempty"`
}

// OutputFileRecord tracks each processed or excluded path with integrity metadata.
type OutputFileRecord struct {
	RelPath        string      `json:"rel_path"`
	Disposition    Disposition `json:"disposition"`
	Reason         string      `json:"reason,omitempty"`
	SizeBytes      int64       `json:"size_bytes"`
	OriginalSHA256 string      `json:"original_sha256,omitempty"`
	OutputSHA256   string      `json:"output_sha256,omitempty"`
	IsDir          bool        `json:"is_dir,omitempty"`
}

// BuildResult is the complete, secret-free audit record of a completed protection build.
type BuildResult struct {
	BuildID                string                   `json:"build_id"`
	CreatedAt              time.Time                `json:"created_at"`
	DurationMS             int64                    `json:"duration_ms"`
	ProductID              string                   `json:"product_id"`
	KeyID                  string                   `json:"key_id"`
	Engine                 EngineID                 `json:"engine"`
	EncoderVersion         string                   `json:"encoder_version,omitempty"`
	InputMode              InputMode                `json:"input_mode"`
	SourcePath             string                   `json:"source_path"`
	OutputDir              string                   `json:"output_dir"`
	SourceTreeDigestSHA256 string                   `json:"source_tree_digest_sha256"`
	OutputTreeDigestSHA256 string                   `json:"output_tree_digest_sha256"`
	SourceUnchanged        bool                     `json:"source_unchanged"`
	DryRunPlan             DryRunPlan               `json:"dry_run_plan"`
	Files                  []OutputFileRecord       `json:"files"`
	DispositionCounts      map[Disposition]int      `json:"disposition_counts"`
	SignedManifest         aipolicy.SignedManifest  `json:"signed_manifest"`
	IntegrityReport        aipolicy.IntegrityReport `json:"integrity_report"`
	ManifestFilePath       string                   `json:"manifest_file_path,omitempty"`
	AntiNullingFindings    []aipolicy.Finding       `json:"anti_nulling_findings,omitempty"`
	AIProtectionFindings   []aipolicy.Finding       `json:"ai_protection_findings,omitempty"`
	OutputZIPPath          string                   `json:"output_zip_path,omitempty"`
	OutputZIPSHA256        string                   `json:"output_zip_sha256,omitempty"`
	Warnings               []string                 `json:"warnings,omitempty"`
	HonestSecurityNotice   string                   `json:"honest_security_notice"`
}

// Execute runs the full end-to-end isolated protection pipeline without ever modifying source files.
func (p *Pipeline) Execute(ctx context.Context, req BuildRequest) (BuildResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return BuildResult{}, err
	}

	start := p.clk.Now().UTC()

	mode := req.InputMode
	if mode == "" {
		mode = InputModeDirectory
	}
	if !IsValidInputMode(mode) {
		return BuildResult{}, fmt.Errorf("%w: unsupported input mode %q", ErrInvalidBuildRequest, mode)
	}

	engine := req.Engine
	if engine == "" {
		engine = EngineSealedEnvelope
	}
	if !IsValidEngine(engine) {
		return BuildResult{}, fmt.Errorf("%w: unsupported engine %q", ErrInvalidBuildRequest, engine)
	}

	productID, err := validateEnvelopeIdentifier("product_id", req.ProductID, 128)
	if err != nil {
		return BuildResult{}, fmt.Errorf("%w: %v", ErrInvalidBuildRequest, err)
	}
	keyID, err := validateEnvelopeIdentifier("key_id", req.KeyID, maxEnvelopeKeyIDLen)
	if err != nil {
		return BuildResult{}, fmt.Errorf("%w: %v", ErrInvalidBuildRequest, err)
	}
	if len(req.SigningPrivateKey) != ed25519.PrivateKeySize {
		return BuildResult{}, fmt.Errorf("%w: valid 64-byte Ed25519 signing private key is required", ErrInvalidSigningKey)
	}
	pubKey := req.SigningPrivateKey.Public().(ed25519.PublicKey)

	if engine == EngineSealedEnvelope {
		if len(req.EnvelopeKey) != EnvelopeKeySize {
			return BuildResult{}, fmt.Errorf("%w: valid 32-byte AES-256 envelope key is required for sealed-envelope", ErrInvalidEnvelopeKey)
		}
	} else {
		if _, ok := p.vendors[engine]; !ok {
			return BuildResult{}, fmt.Errorf("%w: no vendor encoder registered for engine %q", ErrEngineUnavailable, engine)
		}
	}
	if (mode == InputModeZIP || strings.TrimSpace(req.OutputZIPPath) != "") && p.archive == nil {
		return BuildResult{}, fmt.Errorf("%w: ArchiveHandler is required for ZIP input or output", ErrEngineUnavailable)
	}

	policy := req.Policy.withDefaults()
	if err := policy.Validate(); err != nil {
		return BuildResult{}, err
	}

	// 1. Validate SourcePath and OutputDir (OutputDir MUST NOT overlap SourcePath and must be empty/new).
	resolvedSource, err := resolveSourceInputPath(req.SourcePath, mode)
	if err != nil {
		return BuildResult{}, fmt.Errorf("%w: %v", ErrInvalidBuildRequest, err)
	}
	resolvedOutput, err := validateIsolatedOutputDir(resolvedSource, req.OutputDir)
	if err != nil {
		return BuildResult{}, err
	}
	if strings.TrimSpace(req.ManifestOutPath) != "" {
		if err := validateAuxiliaryOutFile(req.ManifestOutPath, resolvedSource, resolvedOutput); err != nil {
			return BuildResult{}, fmt.Errorf("%w: manifest_out_path: %v", ErrUnsafeOutputPath, err)
		}
	}
	if strings.TrimSpace(req.OutputZIPPath) != "" {
		if err := validateAuxiliaryOutFile(req.OutputZIPPath, resolvedSource, resolvedOutput); err != nil {
			return BuildResult{}, fmt.Errorf("%w: output_zip_path: %v", ErrUnsafeOutputPath, err)
		}
	}

	// 2. Compute pre-build source inventory and SHA-256 digest (strictly read-only).
	prePlan, err := BuildDryRunPlan(ctx, resolvedSource, DryRunRequest{
		InputMode:    mode,
		Engine:       engine,
		Files:        req.Files,
		ManifestPath: req.ManifestPath,
		Policy:       policy,
		Clock:        p.clk,
	})
	if err != nil {
		return BuildResult{}, fmt.Errorf("pre-build dry-run plan: %w", err)
	}
	var preSourceZIPHash string
	if mode == InputModeZIP {
		_, preSourceZIPHash, err = hashRegularFileBounded(resolvedSource, 0)
		if err != nil {
			return BuildResult{}, fmt.Errorf("hash source zip: %w", err)
		}
	}

	// 3. Create fresh ephemeral isolated workspace (always cleaned up via defer).
	workspace, err := os.MkdirTemp("", "wallphp-build-*")
	if err != nil {
		return BuildResult{}, fmt.Errorf("create isolated workspace: %w", err)
	}
	defer func() {
		_ = os.RemoveAll(workspace)
	}()

	workIn := filepath.Join(workspace, "in")
	workOut := filepath.Join(workspace, "out")
	if err := os.MkdirAll(workIn, 0o700); err != nil {
		return BuildResult{}, fmt.Errorf("create workspace input dir: %w", err)
	}
	if err := os.MkdirAll(workOut, 0o700); err != nil {
		return BuildResult{}, fmt.Errorf("create workspace output dir: %w", err)
	}

	// Stage inputs into workIn without ever modifying resolvedSource.
	activePlan := prePlan
	if mode == InputModeZIP {
		if err := p.archive.SafeExtract(ctx, resolvedSource, workIn); err != nil {
			return BuildResult{}, fmt.Errorf("safe extract input zip: %w", err)
		}
		extractedPlan, err := BuildDryRunPlan(ctx, workIn, DryRunRequest{
			InputMode: InputModeDirectory,
			Engine:    engine,
			Policy:    policy,
			Clock:     p.clk,
		})
		if err != nil {
			return BuildResult{}, fmt.Errorf("classify extracted zip workspace: %w", err)
		}
		activePlan = extractedPlan
	} else {
		if err := stageSourceToWorkspace(ctx, resolvedSource, mode, activePlan.Entries, workIn, policy.ScanLimits.MaxFileBytes); err != nil {
			return BuildResult{}, fmt.Errorf("stage source workspace: %w", err)
		}
	}

	// 4. Execute selected protection engine inside isolated workspace.
	recordsByPath := make(map[string]OutputFileRecord, len(activePlan.Entries)+16)
	var protectedPaths []string
	var warnings []string
	var encoderVersion string

	for _, entry := range activePlan.Entries {
		if err := ctx.Err(); err != nil {
			return BuildResult{}, err
		}
		switch entry.Disposition {
		case DispositionExcluded:
			recordsByPath[entry.RelPath] = OutputFileRecord{
				RelPath:        entry.RelPath,
				Disposition:    DispositionExcluded,
				Reason:         entry.Reason,
				SizeBytes:      entry.SizeBytes,
				OriginalSHA256: entry.SHA256,
				IsDir:          entry.IsDir,
			}
		case DispositionIntentionallyReadable:
			srcFile := filepath.Join(workIn, filepath.FromSlash(entry.RelPath))
			dstFile := filepath.Join(workOut, filepath.FromSlash(entry.RelPath))
			n, outHash, err := copyRegularFileContained(workIn, srcFile, workOut, dstFile, policy.ScanLimits.MaxFileBytes)
			if err != nil {
				return BuildResult{}, fmt.Errorf("copy readable file %q: %w", entry.RelPath, err)
			}
			recordsByPath[entry.RelPath] = OutputFileRecord{
				RelPath:        entry.RelPath,
				Disposition:    DispositionIntentionallyReadable,
				Reason:         entry.Reason,
				SizeBytes:      n,
				OriginalSHA256: entry.SHA256,
				OutputSHA256:   outHash,
			}
		case DispositionProtected:
			protectedPaths = append(protectedPaths, entry.RelPath)
			recordsByPath[entry.RelPath] = OutputFileRecord{
				RelPath:        entry.RelPath,
				Disposition:    DispositionProtected,
				Reason:         entry.Reason,
				SizeBytes:      entry.SizeBytes,
				OriginalSHA256: entry.SHA256,
			}
		}
	}
	sort.Strings(protectedPaths)

	switch engine {
	case EngineSealedEnvelope:
		encoderVersion = EnvelopeFormatName
		if len(protectedPaths) > 0 {
			if _, exists := recordsByPath[RuntimeBootstrapFilename]; exists && recordsByPath[RuntimeBootstrapFilename].Disposition != DispositionExcluded {
				return BuildResult{}, fmt.Errorf("%w: source contains file colliding with %s", ErrInvalidBuildRequest, RuntimeBootstrapFilename)
			}
		}
		for _, relPath := range protectedPaths {
			if err := ctx.Err(); err != nil {
				return BuildResult{}, err
			}
			srcFile := filepath.Join(workIn, filepath.FromSlash(relPath))
			plainBytes, err := readRegularFileBounded(srcFile, policy.ScanLimits.MaxFileBytes)
			if err != nil {
				return BuildResult{}, fmt.Errorf("read protected source %q: %w", relPath, err)
			}
			stubBytes, sealErr := SealPHPFile(relPath, productID, keyID, plainBytes, req.EnvelopeKey, req.SigningPrivateKey)
			clear(plainBytes)
			if sealErr != nil {
				return BuildResult{}, fmt.Errorf("seal %q: %w", relPath, sealErr)
			}

			dstFile := filepath.Join(workOut, filepath.FromSlash(relPath))
			outHash, err := writeFileContained(workOut, dstFile, stubBytes, 0o644)
			if err != nil {
				return BuildResult{}, fmt.Errorf("write sealed artifact %q: %w", relPath, err)
			}
			rec := recordsByPath[relPath]
			rec.SizeBytes = int64(len(stubBytes))
			rec.OutputSHA256 = outHash
			recordsByPath[relPath] = rec
		}

		if len(protectedPaths) > 0 {
			bootstrapBytes, err := GenerateRuntimeBootstrap(productID, keyID, pubKey)
			if err != nil {
				return BuildResult{}, fmt.Errorf("generate runtime bootstrap: %w", err)
			}
			bootPath := filepath.Join(workOut, RuntimeBootstrapFilename)
			bootHash, err := writeFileContained(workOut, bootPath, bootstrapBytes, 0o644)
			if err != nil {
				return BuildResult{}, fmt.Errorf("write runtime bootstrap: %w", err)
			}
			recordsByPath[RuntimeBootstrapFilename] = OutputFileRecord{
				RelPath:      RuntimeBootstrapFilename,
				Disposition:  DispositionRuntimeDependency,
				Reason:       "WALLPHP-ENV-V1 runtime Ed25519/AES-256-GCM verification bootstrap (public key only)",
				SizeBytes:    int64(len(bootstrapBytes)),
				OutputSHA256: bootHash,
			}
		}

	case EngineWhalePHPNative, EngineWALLPHPNative:
		vendor := p.vendors[engine]
		opts := make(map[string]string, len(req.VendorOptions)+4)
		for k, v := range req.VendorOptions {
			opts[k] = v
		}
		if opts["product_id"] == "" {
			opts["product_id"] = productID
		}
		if opts["key_id"] == "" {
			opts["key_id"] = keyID
		}
		if len(req.EnvelopeKey) == EnvelopeKeySize && opts["master_key_hex"] == "" {
			opts["master_key_hex"] = hex.EncodeToString(req.EnvelopeKey)
		}
		if len(req.SigningPrivateKey) == ed25519.PrivateKeySize && opts["signing_seed_hex"] == "" {
			opts["signing_seed_hex"] = hex.EncodeToString(req.SigningPrivateKey.Seed())
		}
		vRes, err := vendor.Encode(ctx, VendorEncodeRequest{
			Engine:       engine,
			WorkInputDir: workIn,
			WorkOutDir:   workOut,
			Files:        protectedPaths,
			TargetPHP:    req.TargetPHP,
			Options:      opts,
		})
		if err != nil {
			return BuildResult{}, fmt.Errorf("encoder %s failed: %w", engine, err)
		}
		encoderVersion = vRes.EncoderVersion
		warnings = append(warnings, vRes.Warnings...)
		for _, relPath := range protectedPaths {
			outFile := filepath.Join(workOut, filepath.FromSlash(relPath))
			if _, err := scanner.VerifyContained(workOut, outFile, policy.ScanLimits.MaxPathLength); err != nil {
				return BuildResult{}, fmt.Errorf("vendor output containment failed for %q: %w", relPath, err)
			}
			if err := verifyNoSymlinkComponents(workOut, outFile); err != nil {
				return BuildResult{}, fmt.Errorf("vendor output symlink rejected for %q: %w", relPath, err)
			}
			size, outHash, err := hashRegularFileBounded(outFile, policy.ScanLimits.MaxFileBytes)
			if err != nil {
				return BuildResult{}, fmt.Errorf("verify vendor output %q: %w", relPath, err)
			}
			rec := recordsByPath[relPath]
			rec.SizeBytes = size
			rec.OutputSHA256 = outHash
			recordsByPath[relPath] = rec
		}
	}

	// 5. Optional Static AI Opt-Out Directive Pack (written before signing so manifest covers them).
	if req.IncludeAIDirectives {
		bundle, err := aipolicy.GenerateDirectives(req.AIProfile)
		if err != nil {
			return BuildResult{}, fmt.Errorf("generate AI opt-out directives: %w", err)
		}
		if err := aipolicy.WriteDirectives(workOut, bundle); err != nil {
			return BuildResult{}, fmt.Errorf("write AI opt-out directives: %w", err)
		}
		dirPaths := make([]string, 0, len(bundle.Files))
		for rel := range bundle.Files {
			dirPaths = append(dirPaths, rel)
		}
		sort.Strings(dirPaths)
		for _, rel := range dirPaths {
			full := filepath.Join(workOut, filepath.FromSlash(rel))
			size, sum, err := hashRegularFileBounded(full, policy.ScanLimits.MaxFileBytes)
			if err != nil {
				return BuildResult{}, fmt.Errorf("hash generated AI directive %q: %w", rel, err)
			}
			recordsByPath[rel] = OutputFileRecord{
				RelPath:      rel,
				Disposition:  DispositionGenerated,
				Reason:       "WALLPHP static AI opt-out directive pack",
				SizeBytes:    size,
				OutputSHA256: sum,
			}
		}
	}

	// 6. Static anti-nulling scan on EVERY staged output file BEFORE promoting to OutputDir (fail closed on AN-001..AN-004).
	antiNullFindings, err := scanOutputTreeForNulling(ctx, workOut, policy.ScanLimits.MaxFileBytes)
	if err != nil {
		return BuildResult{}, err
	}
	for _, f := range antiNullFindings {
		if isBlockingAntiNullingRule(f) {
			return BuildResult{}, fmt.Errorf("%w: %s in %q (line %d): %s", ErrNullingIndicatorFound, f.RuleID, f.FilePath, f.Line, f.Summary)
		}
	}

	// 7. Promote verified staged files from ephemeral workspace into isolated OutputDir.
	if err := promoteWorkspaceToOutput(workOut, resolvedOutput, policy.ScanLimits.MaxFileBytes); err != nil {
		return BuildResult{}, fmt.Errorf("materialize output directory: %w", err)
	}

	// 8. Build Ed25519 signed manifest over OutputDir and verify fail-closed.
	signedManifest, err := aipolicy.BuildAndSignManifestWithClock(resolvedOutput, productID, keyID, req.SigningPrivateKey, p.clk)
	if err != nil {
		return BuildResult{}, fmt.Errorf("%w: build/sign: %v", ErrManifestVerification, err)
	}
	integrityReport, err := aipolicy.VerifyManifest(resolvedOutput, signedManifest, pubKey)
	if err != nil || !integrityReport.Valid {
		return BuildResult{}, fmt.Errorf("%w: %v", ErrManifestVerification, err)
	}

	var manifestFilePath string
	if strings.TrimSpace(req.ManifestOutPath) != "" {
		absManifestOut, err := filepath.Abs(strings.TrimSpace(req.ManifestOutPath))
		if err != nil {
			return BuildResult{}, fmt.Errorf("resolve manifest output path: %w", err)
		}
		manifestJSON, err := json.MarshalIndent(signedManifest, "", "  ")
		if err != nil {
			return BuildResult{}, fmt.Errorf("marshal signed manifest: %w", err)
		}
		manifestJSON = append(manifestJSON, '\n')
		if err := os.MkdirAll(filepath.Dir(absManifestOut), 0o755); err != nil {
			return BuildResult{}, fmt.Errorf("create manifest output parent dir: %w", err)
		}
		if err := atomicWriteBytes(absManifestOut, manifestJSON, 0o644); err != nil {
			return BuildResult{}, fmt.Errorf("write signed manifest file: %w", err)
		}
		manifestFilePath = absManifestOut
	}

	aiFindings, err := aipolicy.AuditProjectAIProtection(resolvedOutput)
	if err != nil {
		return BuildResult{}, fmt.Errorf("audit output AI protection: %w", err)
	}

	// 9. Re-hash original source input and assert 100% byte-for-byte immutability.
	sourceUnchanged := false
	if mode == InputModeZIP {
		_, postHash, err := hashRegularFileBounded(resolvedSource, 0)
		if err != nil {
			return BuildResult{}, fmt.Errorf("post-build source zip verification: %w", err)
		}
		sourceUnchanged = (postHash == preSourceZIPHash)
	} else {
		postPlan, err := BuildDryRunPlan(ctx, resolvedSource, DryRunRequest{
			InputMode:    mode,
			Engine:       engine,
			Files:        req.Files,
			ManifestPath: req.ManifestPath,
			Policy:       policy,
			Clock:        p.clk,
		})
		if err != nil {
			return BuildResult{}, fmt.Errorf("post-build source verification: %w", err)
		}
		sourceUnchanged = (postPlan.SourceTreeDigestSHA256 == prePlan.SourceTreeDigestSHA256 &&
			postPlan.TotalFiles == prePlan.TotalFiles &&
			postPlan.TotalBytes == prePlan.TotalBytes)
	}
	if !sourceUnchanged {
		return BuildResult{}, fmt.Errorf("%w: source digest changed during build", ErrSourceMutated)
	}

	// 10. Optional verified ZIP archive output via ArchiveHandler.
	var outZIPPath, outZIPSHA string
	if strings.TrimSpace(req.OutputZIPPath) != "" {
		absZIPOut, err := filepath.Abs(strings.TrimSpace(req.OutputZIPPath))
		if err != nil {
			return BuildResult{}, fmt.Errorf("resolve output zip path: %w", err)
		}
		zipSHA, err := p.archive.CreateAndVerifyZIP(ctx, resolvedOutput, absZIPOut)
		if err != nil {
			return BuildResult{}, fmt.Errorf("create and verify output zip: %w", err)
		}
		if strings.TrimSpace(zipSHA) == "" {
			if _, computed, hErr := hashRegularFileBounded(absZIPOut, 0); hErr == nil {
				zipSHA = computed
			}
		}
		outZIPPath = absZIPOut
		outZIPSHA = zipSHA
	}

	buildID, err := p.idGen.NewID("bld")
	if err != nil {
		return BuildResult{}, fmt.Errorf("generate build id: %w", err)
	}

	files := make([]OutputFileRecord, 0, len(recordsByPath))
	counts := emptyDispositionCounts()
	for _, rec := range recordsByPath {
		files = append(files, rec)
		counts[rec.Disposition]++
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].RelPath < files[j].RelPath
	})

	durMS := p.clk.Now().UTC().Sub(start).Milliseconds()
	if durMS < 0 {
		durMS = 0
	}

	honestNotice := prePlan.HonestSecurityNotice
	if engine == EngineSealedEnvelope {
		honestNotice = SealedEnvelopeHonestyNotice
	}

	return BuildResult{
		BuildID:                buildID,
		CreatedAt:              start,
		DurationMS:             durMS,
		ProductID:              productID,
		KeyID:                  keyID,
		Engine:                 engine,
		EncoderVersion:         encoderVersion,
		InputMode:              mode,
		SourcePath:             resolvedSource,
		OutputDir:              resolvedOutput,
		SourceTreeDigestSHA256: prePlan.SourceTreeDigestSHA256,
		OutputTreeDigestSHA256: computeManifestDigest(signedManifest.Files),
		SourceUnchanged:        sourceUnchanged,
		DryRunPlan:             prePlan,
		Files:                  files,
		DispositionCounts:      counts,
		SignedManifest:         signedManifest,
		IntegrityReport:        integrityReport,
		ManifestFilePath:       manifestFilePath,
		AntiNullingFindings:    antiNullFindings,
		AIProtectionFindings:   aiFindings,
		OutputZIPPath:          outZIPPath,
		OutputZIPSHA256:        outZIPSHA,
		Warnings:               warnings,
		HonestSecurityNotice:   honestNotice,
	}, nil
}

func isBlockingAntiNullingRule(f aipolicy.Finding) bool {
	if strings.EqualFold(f.Severity, "error") {
		return true
	}
	switch f.RuleID {
	case "AN-001", "AN-002", "AN-003", "AN-004":
		return true
	default:
		return false
	}
}

func scanOutputTreeForNulling(ctx context.Context, rootDir string, maxFileBytes int64) ([]aipolicy.Finding, error) {
	var all []aipolicy.Finding
	err := filepath.WalkDir(rootDir, func(current string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if current == rootDir {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink encountered in output workspace %q", ErrUnsafeOutputPath, current)
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%w: non-regular special file in output workspace %q", ErrUnsafeOutputPath, current)
		}
		relOS, err := filepath.Rel(rootDir, current)
		if err != nil {
			return err
		}
		relPOSIX := filepath.ToSlash(relOS)
		data, err := readRegularFileBounded(current, maxFileBytes)
		if err != nil {
			return err
		}
		findings := aipolicy.ScanForNullingIndicators(relPOSIX, data)
		all = append(all, findings...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].FilePath != all[j].FilePath {
			return all[i].FilePath < all[j].FilePath
		}
		if all[i].RuleID != all[j].RuleID {
			return all[i].RuleID < all[j].RuleID
		}
		return all[i].ByteOffset < all[j].ByteOffset
	})
	return all, nil
}

func resolveSourceInputPath(srcPath string, mode InputMode) (string, error) {
	trimmed := strings.TrimSpace(srcPath)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return "", errors.New("source_path is required and must not contain NUL bytes")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("source_path must not be a symlink")
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	switch mode {
	case InputModeZIP:
		if !info.Mode().IsRegular() {
			return "", errors.New("zip input requires a regular file")
		}
	case InputModeSingleFile:
		if !info.Mode().IsRegular() && !info.IsDir() {
			return "", errors.New("single_file input requires a regular file or directory")
		}
	default:
		if !info.IsDir() {
			return "", errors.New("source_path must be a directory")
		}
	}
	return resolved, nil
}

func validateIsolatedOutputDir(resolvedSource, rawOutputDir string) (string, error) {
	trimmed := strings.TrimSpace(rawOutputDir)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return "", fmt.Errorf("%w: output_dir is required and must not contain NUL bytes", ErrUnsafeOutputPath)
	}
	normSlashes := strings.ReplaceAll(trimmed, "\\", "/")
	for _, seg := range strings.Split(normSlashes, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: output_dir must not contain traversal segments", ErrUnsafeOutputPath)
		}
	}
	cleaned := filepath.Clean(trimmed)
	if cleaned == "." || cleaned == string(filepath.Separator) {
		return "", fmt.Errorf("%w: refusing unsafe root or relative output_dir %q", ErrUnsafeOutputPath, rawOutputDir)
	}

	absOut, err := filepath.Abs(cleaned)
	if err != nil {
		return "", fmt.Errorf("%w: resolve output_dir: %v", ErrUnsafeOutputPath, err)
	}
	if info, err := os.Lstat(absOut); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: output_dir must not be a symlink", ErrUnsafeOutputPath)
		}
		if !info.IsDir() {
			return "", fmt.Errorf("%w: output_dir exists and is not a directory", ErrUnsafeOutputPath)
		}
		entries, rErr := os.ReadDir(absOut)
		if rErr != nil {
			return "", fmt.Errorf("%w: read output_dir: %v", ErrUnsafeOutputPath, rErr)
		}
		if len(entries) > 0 {
			return "", fmt.Errorf("%w: output_dir must be a fresh or empty isolated directory", ErrUnsafeOutputPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%w: stat output_dir: %v", ErrUnsafeOutputPath, err)
	}

	resolvedOut, err := resolvePathThroughExistingAncestor(absOut)
	if err != nil {
		return "", fmt.Errorf("%w: resolve output_dir symlinks: %v", ErrUnsafeOutputPath, err)
	}
	if pathsOverlap(resolvedSource, resolvedOut) {
		return "", fmt.Errorf("%w: output_dir %q must not be equal to, inside, or enclosing source_path %q", ErrUnsafeOutputPath, resolvedOut, resolvedSource)
	}
	return resolvedOut, nil
}

func validateAuxiliaryOutFile(rawPath, resolvedSource, resolvedOutput string) error {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return errors.New("path is empty or contains NUL byte")
	}
	for _, seg := range strings.Split(strings.ReplaceAll(trimmed, "\\", "/"), "/") {
		if seg == ".." {
			return errors.New("path contains traversal segment")
		}
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return err
	}
	if info, err := os.Lstat(absPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return errors.New("target path must not be a symlink")
		}
		if info.IsDir() {
			return errors.New("target path is a directory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	resolved, err := resolvePathThroughExistingAncestor(absPath)
	if err != nil {
		return err
	}
	if pathsOverlap(resolvedSource, resolved) {
		return errors.New("target path must not reside inside source_path")
	}
	if pathsOverlap(resolvedOutput, resolved) {
		return errors.New("target path must not reside inside output_dir")
	}
	return nil
}

func resolvePathThroughExistingAncestor(absPath string) (string, error) {
	cur := absPath
	var tail []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				return "", evalErr
			}
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return absPath, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func pathsOverlap(a, b string) bool {
	return isSameOrSubpath(a, b) || isSameOrSubpath(b, a)
}

func isSameOrSubpath(parent, child string) bool {
	pClean := filepath.Clean(parent)
	cClean := filepath.Clean(child)
	if runtime.GOOS == "windows" {
		pClean = strings.ToLower(pClean)
		cClean = strings.ToLower(cClean)
	}
	rel, err := filepath.Rel(pClean, cClean)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func stageSourceToWorkspace(ctx context.Context, resolvedSource string, mode InputMode, entries []PlannedFile, workIn string, maxFileBytes int64) error {
	srcInfo, err := os.Lstat(resolvedSource)
	if err != nil {
		return err
	}
	singleFileDirect := (mode == InputModeSingleFile && srcInfo.Mode().IsRegular())

	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.IsDir || e.Disposition == DispositionExcluded {
			continue
		}
		var srcFile string
		if singleFileDirect {
			srcFile = resolvedSource
		} else {
			srcFile = filepath.Join(resolvedSource, filepath.FromSlash(e.RelPath))
			if err := verifyNoSymlinkComponents(resolvedSource, srcFile); err != nil {
				return err
			}
		}
		dstFile := filepath.Join(workIn, filepath.FromSlash(e.RelPath))
		if _, _, err := copyRegularFileContained(filepath.Dir(srcFile), srcFile, workIn, dstFile, maxFileBytes); err != nil {
			return fmt.Errorf("stage %q: %w", e.RelPath, err)
		}
	}
	return nil
}

func promoteWorkspaceToOutput(workOut, resolvedOutput string, maxFileBytes int64) error {
	if err := os.MkdirAll(resolvedOutput, 0o755); err != nil {
		return err
	}
	return filepath.WalkDir(workOut, func(current string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if current == workOut {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink in staged output", ErrUnsafeOutputPath)
		}
		relOS, err := filepath.Rel(workOut, current)
		if err != nil {
			return err
		}
		relPOSIX := filepath.ToSlash(relOS)
		if _, err := scanner.ValidateRelativePath(relPOSIX, 512); err != nil {
			return err
		}
		dstPath := filepath.Join(resolvedOutput, filepath.FromSlash(relPOSIX))
		if d.IsDir() {
			return ensureContainedOutputDirs(resolvedOutput, dstPath)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%w: special file in staged output", ErrUnsafeOutputPath)
		}
		_, _, err = copyRegularFileContained(workOut, current, resolvedOutput, dstPath, maxFileBytes)
		return err
	})
}

func readRegularFileBounded(filePath string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(filePath)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("refusing to read symlink or non-regular file")
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, fmt.Errorf("file size %d exceeds max_file_bytes %d", info.Size(), maxBytes)
	}
	f, err := os.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var r io.Reader = f
	if maxBytes > 0 {
		r = io.LimitReader(f, maxBytes+1)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file grew past max_file_bytes %d", maxBytes)
	}
	return data, nil
}

func copyRegularFileContained(srcRoot, srcPath, dstRoot, dstPath string, maxBytes int64) (int64, string, error) {
	info, err := os.Lstat(srcPath)
	if err != nil {
		return 0, "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0, "", errors.New("refusing to copy symlink or non-regular file")
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return 0, "", fmt.Errorf("file exceeds max_file_bytes (%d > %d)", info.Size(), maxBytes)
	}
	if _, err := scanner.VerifyContained(dstRoot, dstPath, 512); err != nil {
		return 0, "", err
	}
	if err := ensureContainedOutputDirs(dstRoot, filepath.Dir(dstPath)); err != nil {
		return 0, "", err
	}

	in, err := os.Open(srcPath)
	if err != nil {
		return 0, "", err
	}
	defer in.Close()

	var reader io.Reader = in
	if maxBytes > 0 {
		reader = io.LimitReader(in, maxBytes+1)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return 0, "", err
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return 0, "", fmt.Errorf("file grew past max_file_bytes (%d)", maxBytes)
	}
	if err := atomicWriteBytes(dstPath, data, 0o644); err != nil {
		return 0, "", err
	}
	sum := sha256.Sum256(data)
	_ = srcRoot
	return int64(len(data)), hex.EncodeToString(sum[:]), nil
}

func writeFileContained(dstRoot, dstPath string, data []byte, perm os.FileMode) (string, error) {
	if _, err := scanner.VerifyContained(dstRoot, dstPath, 512); err != nil {
		return "", err
	}
	if err := ensureContainedOutputDirs(dstRoot, filepath.Dir(dstPath)); err != nil {
		return "", err
	}
	if err := atomicWriteBytes(dstPath, data, perm); err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

func ensureContainedOutputDirs(root, targetDir string) error {
	if targetDir == root {
		return nil
	}
	rel, err := filepath.Rel(root, targetDir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%w: directory escapes output root", ErrUnsafeOutputPath)
	}
	cur := root
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		if info, err := os.Lstat(cur); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: intermediate symlink rejected %q", ErrUnsafeOutputPath, cur)
			}
			if !info.IsDir() {
				return fmt.Errorf("%w: intermediate path is not a directory %q", ErrUnsafeOutputPath, cur)
			}
		} else if errors.Is(err, os.ErrNotExist) {
			if mkErr := os.Mkdir(cur, 0o755); mkErr != nil {
				return mkErr
			}
		} else {
			return err
		}
	}
	return nil
}

func atomicWriteBytes(targetPath string, data []byte, perm os.FileMode) error {
	if info, err := os.Lstat(targetPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: target path is a symlink", ErrUnsafeOutputPath)
		}
		if info.IsDir() {
			return fmt.Errorf("%w: target path is a directory", ErrUnsafeOutputPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(targetPath), ".wallphp-out-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func computeManifestDigest(files []aipolicy.FileDigest) string {
	sorted := make([]aipolicy.FileDigest, len(files))
	copy(sorted, files)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Path < sorted[j].Path
	})
	h := sha256.New()
	for _, f := range sorted {
		_, _ = io.WriteString(h, f.Path)
		_, _ = h.Write([]byte{0})
		_, _ = io.WriteString(h, strconv.FormatInt(f.SizeBytes, 10))
		_, _ = h.Write([]byte{0})
		_, _ = io.WriteString(h, f.SHA256)
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}
