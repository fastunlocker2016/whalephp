package protection

import (
	"archive/zip"
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/config"
	"github.com/fastunlocker2016/whalephp/internal/scanner"
)

// InputMode defines how source files are supplied to dry-run planning and protection builds.
type InputMode string

const (
	InputModeSingleFile InputMode = "single_file"
	InputModeFileList   InputMode = "file_list"
	InputModeManifest   InputMode = "manifest"
	InputModeDirectory  InputMode = "directory"
	InputModeZIP        InputMode = "zip"
)

// IsValidInputMode reports whether m is a supported WALLPHP protection input mode.
func IsValidInputMode(m InputMode) bool {
	switch m {
	case InputModeSingleFile, InputModeFileList, InputModeManifest, InputModeDirectory, InputModeZIP:
		return true
	default:
		return false
	}
}

// EngineID identifies the protection engine executed by the pipeline.
type EngineID string

const (
	EngineWhalePHPNative EngineID = "whalephp-native"
	EngineWALLPHPNative  EngineID = "wallphp-native"
	EngineSealedEnvelope EngineID = "sealed-envelope"
)

// NativeEngineHonestyNotice documents the honest security and ABI boundaries of WhalePHP's
// first-party Rust + C Zend extension loader (whalephp.so / php_whalephp.dll).
const NativeEngineHonestyNotice = "WhalePHP Native Engine (WPHP03) is 100% first-party proprietary technology (Rust OpenSSL 3 cryptographic core + native PHP Zend extension whalephp) delivering ASCII-armored /* WHALEPHP:B64:... WHALEPHP:END */ WPHPBC03 semantic-stripped binary AST-bytecode with HKDF-SHA256 per-file keys, AES-256-GCM, Ed25519 verify-before-decrypt, opaque SHA-256 path binding, domain/expiry locks, whalephp.revoked_keys CKL revocation, anti-debugger guards, and in-RAM Zend compilation (zero source on disk, zero docblocks, zero local variable names, zero userland eval()). Each target PHP minor version requires its exact ABI-matched whalephp loader binary; native loading substantially raises reverse-engineering and AI-reconstruction cost, but cannot mathematically stop a privileged root host administrator inspecting live process RAM."

// IsNativeEngine reports whether e selects WhalePHP's first-party native Zend bytecode engine.
func IsNativeEngine(e EngineID) bool {
	return e == EngineWhalePHPNative || e == EngineWALLPHPNative
}

// IsValidEngine reports whether e is a recognized first-party WhalePHP protection engine.
func IsValidEngine(e EngineID) bool {
	switch e {
	case EngineWhalePHPNative, EngineWALLPHPNative, EngineSealedEnvelope:
		return true
	default:
		return false
	}
}

// Disposition classifies how each file is handled in the protection pipeline
// matching docs/02-encryption/PROTECTION-PIPELINE.md.
type Disposition string

const (
	DispositionProtected             Disposition = "protected"
	DispositionIntentionallyReadable Disposition = "intentionally_readable"
	DispositionExcluded              Disposition = "excluded"
	DispositionGenerated             Disposition = "generated"
	DispositionRuntimeDependency     Disposition = "runtime_dependency"
)

// AllDispositions returns the canonical ordered list of file dispositions.
func AllDispositions() []Disposition {
	return []Disposition{
		DispositionProtected,
		DispositionIntentionallyReadable,
		DispositionExcluded,
		DispositionGenerated,
		DispositionRuntimeDependency,
	}
}

var (
	// ErrInvalidPolicy indicates malformed protection policy configuration.
	ErrInvalidPolicy = errors.New("protection: invalid policy")
	// ErrInvalidInput indicates malformed input mode, missing source, or unsafe input paths.
	ErrInvalidInput = errors.New("protection: invalid input")
)

// ProtectionPolicy defines Laravel-aware file classification rules and scan bounds.
type ProtectionPolicy struct {
	Name                 string            `json:"name"`
	ProtectRoutes        bool              `json:"protect_routes"`
	KeepReadablePatterns []string          `json:"keep_readable_patterns"`
	ExcludePatterns      []string          `json:"exclude_patterns"`
	ProtectPatterns      []string          `json:"protect_patterns,omitempty"`
	IncludeExtensions    []string          `json:"include_extensions"`
	ScanLimits           config.ScanLimits `json:"scan_limits"`
}

// DefaultLaravelPolicy returns WALLPHP's Laravel-safe default protection policy.
//
// It preserves framework boot entrypoints, Composer metadata, configuration,
// migrations, seeders, Blade templates, static assets, and routes (by default)
// as intentionally readable, excludes vendor/tooling/tests/logs/caches/source-maps,
// and protects first-party proprietary PHP files (app/**, src/**, and custom .php files).
func DefaultLaravelPolicy() ProtectionPolicy {
	return ProtectionPolicy{
		Name:          "laravel-safe-default",
		ProtectRoutes: false,
		KeepReadablePatterns: []string{
			"public/index.php",
			"artisan",
			"bootstrap/**",
			"config/**",
			"database/migrations/**",
			"database/seeders/**",
			"composer.json",
			"composer.lock",
			".env.example",
			"*.blade.php",
			"resources/views/**",
		},
		ExcludePatterns: []string{
			".git/**",
			"vendor/**",
			"node_modules/**",
			"tests/**",
			"storage/logs/**",
			"storage/framework/cache/**",
			"*.map",
		},
		IncludeExtensions: []string{".php", ".phtml"},
		ScanLimits:        config.DefaultScanLimits(),
	}
}

// Validate checks that policy fields and scan limits are well-formed.
func (p ProtectionPolicy) Validate() error {
	limits := p.effectiveScanLimits()
	if err := limits.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPolicy, err)
	}
	for _, pat := range p.ExcludePatterns {
		if strings.ContainsRune(pat, '\x00') {
			return fmt.Errorf("%w: exclude pattern contains NUL byte", ErrInvalidPolicy)
		}
	}
	for _, pat := range p.KeepReadablePatterns {
		if strings.ContainsRune(pat, '\x00') {
			return fmt.Errorf("%w: keep_readable pattern contains NUL byte", ErrInvalidPolicy)
		}
	}
	for _, pat := range p.ProtectPatterns {
		if strings.ContainsRune(pat, '\x00') {
			return fmt.Errorf("%w: protect pattern contains NUL byte", ErrInvalidPolicy)
		}
	}
	return nil
}

func (p ProtectionPolicy) withDefaults() ProtectionPolicy {
	if strings.TrimSpace(p.Name) == "" &&
		len(p.KeepReadablePatterns) == 0 &&
		len(p.ExcludePatterns) == 0 &&
		len(p.ProtectPatterns) == 0 &&
		len(p.IncludeExtensions) == 0 {
		return DefaultLaravelPolicy()
	}
	out := p
	if strings.TrimSpace(out.Name) == "" {
		out.Name = "custom-policy"
	}
	if len(out.IncludeExtensions) == 0 {
		out.IncludeExtensions = []string{".php", ".phtml"}
	}
	out.ScanLimits = out.effectiveScanLimits()
	return out
}

func (p ProtectionPolicy) effectiveScanLimits() config.ScanLimits {
	limits := p.ScanLimits
	if limits.MaxFiles == 0 && limits.MaxFileBytes == 0 && limits.MaxTotalBytes == 0 && limits.MaxDepth == 0 && limits.MaxPathLength == 0 && limits.Timeout == 0 {
		limits = config.DefaultScanLimits()
	}
	// Derive scanner directory exclusions from explicit policy ExcludePatterns so
	// large trees like vendor/ or node_modules/ are pruned cleanly unless overridden.
	if len(p.ExcludePatterns) > 0 {
		dirSet := make(map[string]struct{})
		for _, raw := range p.ExcludePatterns {
			norm := normalizePattern(raw)
			if strings.HasSuffix(norm, "/**") {
				dir := strings.TrimSuffix(norm, "/**")
				if dir != "" && !strings.ContainsAny(dir, "*?") {
					dirSet[dir] = struct{}{}
				}
			}
		}
		dirs := make([]string, 0, len(dirSet))
		for d := range dirSet {
			dirs = append(dirs, d)
		}
		sort.Strings(dirs)
		limits.ExcludeDirs = dirs
	}
	return limits
}

// Classify assigns a deterministic Disposition and human-readable reason for a
// canonical POSIX relative file path.
func (p ProtectionPolicy) Classify(relPath string) (Disposition, string, error) {
	pol := p.withDefaults()
	validRel, err := scanner.ValidateRelativePath(relPath, pol.ScanLimits.MaxPathLength)
	if err != nil {
		return DispositionExcluded, "unsafe_path", err
	}

	// 1. Explicit exclusions always take precedence.
	for _, rawPat := range pol.ExcludePatterns {
		pat := normalizePattern(rawPat)
		if pat != "" && MatchPattern(pat, validRel) {
			return DispositionExcluded, fmt.Sprintf("excluded by policy rule %q", pat), nil
		}
	}

	// 2. Laravel-safe readable rules (including optional routes/**).
	for _, rawPat := range pol.KeepReadablePatterns {
		pat := normalizePattern(rawPat)
		if pat != "" && MatchPattern(pat, validRel) {
			return DispositionIntentionallyReadable, fmt.Sprintf("kept readable by policy rule %q", pat), nil
		}
	}
	if !pol.ProtectRoutes && MatchPattern("routes/**", validRel) {
		return DispositionIntentionallyReadable, "kept readable by Laravel-safe routes/** default", nil
	}

	// 3. Protect first-party PHP files not excluded or kept readable.
	if pol.isProtectableExtension(validRel) {
		if len(pol.ProtectPatterns) == 0 {
			return DispositionProtected, "first-party PHP source eligible for protection", nil
		}
		for _, rawPat := range pol.ProtectPatterns {
			pat := normalizePattern(rawPat)
			if pat != "" && MatchPattern(pat, validRel) {
				return DispositionProtected, fmt.Sprintf("matched protect rule %q", pat), nil
			}
		}
		return DispositionIntentionallyReadable, "PHP file outside explicit protect_patterns scope", nil
	}

	// 4. All other non-excluded non-PHP files (static assets, metadata) stay readable.
	return DispositionIntentionallyReadable, "non-PHP static or metadata file", nil
}

func (p ProtectionPolicy) isProtectableExtension(relPath string) bool {
	lower := strings.ToLower(path.Base(relPath))
	for _, rawExt := range p.IncludeExtensions {
		ext := strings.ToLower(strings.TrimSpace(rawExt))
		if ext == "" {
			continue
		}
		if !strings.HasPrefix(ext, ".") {
			ext = "." + ext
		}
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func normalizePattern(raw string) string {
	s := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	if s == "" {
		return ""
	}

	// Collapse consecutive slashes in a single O(N) pass so redundant separators
	// like "app//Services/*.php" normalize deterministically.
	if strings.Contains(s, "//") {
		var b strings.Builder
		b.Grow(len(s))
		prevSlash := false
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c == '/' {
				if prevSlash {
					continue
				}
				prevSlash = true
			} else {
				prevSlash = false
			}
			b.WriteByte(c)
		}
		s = b.String()
	}

	for strings.HasPrefix(s, "./") || strings.HasPrefix(s, "/") {
		s = strings.TrimPrefix(s, "./")
		s = strings.TrimPrefix(s, "/")
	}
	s = strings.TrimRight(s, "/")
	return s
}

// MatchPattern evaluates a POSIX glob pattern supporting '*', '?', and recursive '**'
// against a canonical forward-slash relative path in O(N*M) time without regex backtracking.
func MatchPattern(pattern, relPath string) bool {
	pat := normalizePattern(pattern)
	rel := strings.TrimPrefix(strings.ReplaceAll(relPath, "\\", "/"), "./")
	if pat == "" || rel == "" {
		return false
	}

	// Basename-only pattern (no '/'): match against either full path or basename
	// (e.g., "*.map", "*.blade.php", "composer.json", "artisan").
	if !strings.Contains(pat, "/") {
		if matchSegment(pat, rel) {
			return true
		}
		return matchSegment(pat, path.Base(rel))
	}

	// Fast-path recursive directory prefix "dir/**"
	if strings.HasSuffix(pat, "/**") {
		prefix := strings.TrimSuffix(pat, "/**")
		if !strings.ContainsAny(prefix, "*?") {
			return rel == prefix || strings.HasPrefix(rel, prefix+"/")
		}
	}

	patSegs := strings.Split(pat, "/")
	relSegs := strings.Split(rel, "/")
	return matchSegmentsDP(patSegs, relSegs)
}

func matchSegmentsDP(patSegs, relSegs []string) bool {
	m := len(patSegs)
	n := len(relSegs)
	dp := make([][]bool, m+1)
	for i := range dp {
		dp[i] = make([]bool, n+1)
	}
	dp[0][0] = true

	for i := 1; i <= m; i++ {
		if patSegs[i-1] == "**" {
			dp[i][0] = dp[i-1][0]
		}
	}

	for i := 1; i <= m; i++ {
		for j := 1; j <= n; j++ {
			if patSegs[i-1] == "**" {
				// '**' matches zero segments (dp[i-1][j]) or one-or-more segments (dp[i][j-1]).
				dp[i][j] = dp[i-1][j] || dp[i][j-1]
			} else if matchSegment(patSegs[i-1], relSegs[j-1]) {
				dp[i][j] = dp[i-1][j-1]
			}
		}
	}
	return dp[m][n]
}

func matchSegment(pat, name string) bool {
	ok, err := path.Match(pat, name)
	return err == nil && ok
}

// DryRunRequest configures strictly read-only pre-build planning.
type DryRunRequest struct {
	InputMode    InputMode        `json:"input_mode"`
	Engine       EngineID         `json:"engine"`
	Files        []string         `json:"files,omitempty"`
	ManifestPath string           `json:"manifest_path,omitempty"`
	Policy       ProtectionPolicy `json:"policy"`
	Clock        clock.Clock      `json:"-"`
}

// PlannedFile records the deterministic classification and pre-build integrity hash of one entry.
type PlannedFile struct {
	RelPath     string            `json:"rel_path"`
	SizeBytes   int64             `json:"size_bytes"`
	SHA256      string            `json:"sha256,omitempty"`
	FileClass   scanner.FileClass `json:"file_class,omitempty"`
	Disposition Disposition       `json:"disposition"`
	Reason      string            `json:"reason"`
	IsDir       bool              `json:"is_dir,omitempty"`
}

// PlanWarning captures a non-fatal actionable finding discovered during dry-run planning.
type PlanWarning struct {
	Code    string `json:"code"`
	RelPath string `json:"rel_path,omitempty"`
	Message string `json:"message"`
}

// DryRunPlan is the deterministic, strictly read-only pre-build plan.
type DryRunPlan struct {
	PlanVersion            string              `json:"plan_version"`
	CreatedAt              time.Time           `json:"created_at"`
	InputMode              InputMode           `json:"input_mode"`
	Engine                 EngineID            `json:"engine"`
	SourcePath             string              `json:"source_path"`
	PolicyName             string              `json:"policy_name"`
	SourceTreeDigestSHA256 string              `json:"source_tree_digest_sha256"`
	Entries                []PlannedFile       `json:"entries"`
	Counts                 map[Disposition]int `json:"counts"`
	TotalFiles             int                 `json:"total_files"`
	TotalBytes             int64               `json:"total_bytes"`
	Warnings               []PlanWarning       `json:"warnings,omitempty"`
	HonestSecurityNotice   string              `json:"honest_security_notice"`
}

// BuildDryRunPlan inspects srcRoot strictly read-only (NEVER modifying srcRoot),
// classifies every discovered file deterministically against the protection policy,
// computes the pre-build SourceTreeDigestSHA256, and emits counts and actionable warnings.
func BuildDryRunPlan(ctx context.Context, srcRoot string, req DryRunRequest) (DryRunPlan, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return DryRunPlan{}, err
	}

	mode := req.InputMode
	if mode == "" {
		mode = InputModeDirectory
	}
	if !IsValidInputMode(mode) {
		return DryRunPlan{}, fmt.Errorf("%w: unsupported input mode %q", ErrInvalidInput, mode)
	}

	engine := req.Engine
	if engine == "" {
		engine = EngineSealedEnvelope
	}
	if !IsValidEngine(engine) {
		return DryRunPlan{}, fmt.Errorf("%w: unsupported engine %q", ErrInvalidInput, engine)
	}

	policy := req.Policy.withDefaults()
	if err := policy.Validate(); err != nil {
		return DryRunPlan{}, err
	}

	clk := req.Clock
	if clk == nil {
		clk = clock.SystemClock{}
	}

	plan := DryRunPlan{
		PlanVersion: "1.0",
		CreatedAt:   clk.Now().UTC(),
		InputMode:   mode,
		Engine:      engine,
		PolicyName:  policy.Name,
		Counts:      emptyDispositionCounts(),
	}
	switch {
	case IsNativeEngine(engine):
		plan.HonestSecurityNotice = NativeEngineHonestyNotice
	default:
		plan.HonestSecurityNotice = SealedEnvelopeHonestyNotice
	}

	var (
		resolvedSource string
		err            error
	)

	switch mode {
	case InputModeDirectory:
		resolvedSource, err = planFromDirectory(ctx, srcRoot, policy, clk, &plan)
	case InputModeSingleFile:
		resolvedSource, err = planFromSingleFile(ctx, srcRoot, req.Files, policy, &plan)
	case InputModeFileList:
		resolvedSource, err = planFromFileList(ctx, srcRoot, req.Files, policy, &plan)
	case InputModeManifest:
		resolvedSource, err = planFromManifest(ctx, srcRoot, req.ManifestPath, policy, &plan)
	case InputModeZIP:
		resolvedSource, err = planFromZIP(ctx, srcRoot, policy, &plan)
	default:
		return DryRunPlan{}, fmt.Errorf("%w: unsupported input mode %q", ErrInvalidInput, mode)
	}
	if err != nil {
		return DryRunPlan{}, err
	}
	plan.SourcePath = resolvedSource

	sort.Slice(plan.Entries, func(i, j int) bool {
		if plan.Entries[i].RelPath == plan.Entries[j].RelPath {
			return plan.Entries[i].Disposition < plan.Entries[j].Disposition
		}
		return plan.Entries[i].RelPath < plan.Entries[j].RelPath
	})

	if plan.Counts[DispositionProtected] == 0 {
		plan.Warnings = append(plan.Warnings, PlanWarning{
			Code:    "no_protected_files",
			Message: "No files matched the protected disposition under the current policy; review exclusions or input selection.",
		})
	}
	if !policy.ProtectRoutes && hasRoutesPHP(plan.Entries) {
		plan.Warnings = append(plan.Warnings, PlanWarning{
			Code:    "routes_kept_readable",
			Message: "routes/** files are kept intentionally readable by default to preserve Laravel route:cache compatibility; set protect_routes=true to override.",
		})
	}
	if engine == EngineSealedEnvelope && plan.Counts[DispositionProtected] > 0 {
		plan.Counts[DispositionRuntimeDependency]++
	}

	return plan, nil
}

func emptyDispositionCounts() map[Disposition]int {
	counts := make(map[Disposition]int, 5)
	for _, d := range AllDispositions() {
		counts[d] = 0
	}
	return counts
}

func planFromDirectory(ctx context.Context, srcRoot string, policy ProtectionPolicy, clk clock.Clock, plan *DryRunPlan) (string, error) {
	sc := scanner.New(clk)
	scanRes, err := sc.Scan(ctx, srcRoot, policy.ScanLimits)
	if err != nil {
		return "", fmt.Errorf("dry-run directory scan: %w", err)
	}

	plan.SourceTreeDigestSHA256 = scanRes.TreeDigestSHA256
	plan.TotalFiles = scanRes.FileCount
	plan.TotalBytes = scanRes.TotalBytes

	for _, w := range scanRes.Warnings {
		plan.Warnings = append(plan.Warnings, PlanWarning{
			Code:    w.Code,
			RelPath: w.RelPath,
			Message: w.Message,
		})
	}

	for _, f := range scanRes.Files {
		disp, reason, cErr := policy.Classify(f.RelPath)
		if cErr != nil {
			plan.Warnings = append(plan.Warnings, PlanWarning{
				Code:    "classification_rejected",
				RelPath: f.RelPath,
				Message: cErr.Error(),
			})
			disp = DispositionExcluded
			reason = "unsafe_path"
		}
		plan.Entries = append(plan.Entries, PlannedFile{
			RelPath:     f.RelPath,
			SizeBytes:   f.SizeBytes,
			SHA256:      f.SHA256,
			FileClass:   f.Class,
			Disposition: disp,
			Reason:      reason,
		})
		plan.Counts[disp]++
	}

	for _, ex := range scanRes.ExcludedEntries {
		isDir := ex.Reason == "excluded_dir" || ex.Reason == "max_depth"
		plan.Entries = append(plan.Entries, PlannedFile{
			RelPath:     ex.RelPath,
			Disposition: DispositionExcluded,
			Reason:      ex.Reason,
			IsDir:       isDir,
		})
		plan.Counts[DispositionExcluded]++
	}

	return scanRes.RootPath, nil
}

func planFromSingleFile(ctx context.Context, srcPath string, relList []string, policy ProtectionPolicy, plan *DryRunPlan) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(srcPath)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return "", fmt.Errorf("%w: source path is empty or contains NUL byte", ErrInvalidInput)
	}

	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: resolve source path: %v", ErrInvalidInput, err)
	}
	info, err := os.Lstat(absPath)
	if err != nil {
		return "", fmt.Errorf("%w: stat source path: %v", ErrInvalidInput, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: symlink source file rejected", ErrInvalidInput)
	}

	// Support either passing a direct file path as srcPath, or srcRoot + 1 relative path in relList.
	if info.IsDir() {
		if len(relList) != 1 {
			return "", fmt.Errorf("%w: single_file mode with directory root requires exactly one file path", ErrInvalidInput)
		}
		return planFromFileList(ctx, absPath, relList, policy, plan)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: source path is not a regular file", ErrInvalidInput)
	}

	relName := filepath.Base(absPath)
	validRel, err := scanner.ValidateRelativePath(relName, policy.ScanLimits.MaxPathLength)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	size, sum, err := hashRegularFileBounded(absPath, policy.ScanLimits.MaxFileBytes)
	if err != nil {
		return "", err
	}

	disp, reason, err := policy.Classify(validRel)
	if err != nil {
		return "", err
	}
	entry := PlannedFile{
		RelPath:     validRel,
		SizeBytes:   size,
		SHA256:      sum,
		FileClass:   scanner.ClassifyFile(validRel),
		Disposition: disp,
		Reason:      reason,
	}
	plan.Entries = append(plan.Entries, entry)
	plan.Counts[disp]++
	plan.TotalFiles = 1
	plan.TotalBytes = size
	plan.SourceTreeDigestSHA256 = computePlannedDigest([]PlannedFile{entry})
	return absPath, nil
}

func planFromFileList(ctx context.Context, srcRoot string, relPaths []string, policy ProtectionPolicy, plan *DryRunPlan) (string, error) {
	if len(relPaths) == 0 {
		return "", fmt.Errorf("%w: file_list mode requires at least one relative file path", ErrInvalidInput)
	}
	resolvedRoot, err := resolveRegularDirectory(srcRoot)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}

	seen := make(map[string]struct{}, len(relPaths))
	var digestEntries []PlannedFile
	var totalBytes int64

	for _, rawRel := range relPaths {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		validRel, err := scanner.ValidateRelativePath(rawRel, policy.ScanLimits.MaxPathLength)
		if err != nil {
			return "", fmt.Errorf("%w: invalid file list entry %q: %v", ErrInvalidInput, rawRel, err)
		}
		if _, dup := seen[validRel]; dup {
			return "", fmt.Errorf("%w: duplicate file list entry %q", ErrInvalidInput, validRel)
		}
		seen[validRel] = struct{}{}

		fullPath := filepath.Join(resolvedRoot, filepath.FromSlash(validRel))
		if _, err := scanner.VerifyContained(resolvedRoot, fullPath, policy.ScanLimits.MaxPathLength); err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}
		if err := verifyNoSymlinkComponents(resolvedRoot, fullPath); err != nil {
			return "", fmt.Errorf("%w: %v", ErrInvalidInput, err)
		}

		size, sum, err := hashRegularFileBounded(fullPath, policy.ScanLimits.MaxFileBytes)
		if err != nil {
			return "", fmt.Errorf("%w: %q: %v", ErrInvalidInput, validRel, err)
		}
		totalBytes += size
		if totalBytes > policy.ScanLimits.MaxTotalBytes {
			return "", fmt.Errorf("%w: aggregate size exceeds max_total_bytes (%d)", ErrInvalidInput, policy.ScanLimits.MaxTotalBytes)
		}

		disp, reason, err := policy.Classify(validRel)
		if err != nil {
			return "", err
		}
		entry := PlannedFile{
			RelPath:     validRel,
			SizeBytes:   size,
			SHA256:      sum,
			FileClass:   scanner.ClassifyFile(validRel),
			Disposition: disp,
			Reason:      reason,
		}
		plan.Entries = append(plan.Entries, entry)
		plan.Counts[disp]++
		digestEntries = append(digestEntries, entry)
	}

	sort.Slice(digestEntries, func(i, j int) bool {
		return digestEntries[i].RelPath < digestEntries[j].RelPath
	})
	plan.TotalFiles = len(digestEntries)
	plan.TotalBytes = totalBytes
	plan.SourceTreeDigestSHA256 = computePlannedDigest(digestEntries)
	return resolvedRoot, nil
}

func planFromManifest(ctx context.Context, srcRoot, manifestPath string, policy ProtectionPolicy, plan *DryRunPlan) (string, error) {
	relPaths, err := readManifestPaths(manifestPath, policy.ScanLimits.MaxFiles)
	if err != nil {
		return "", err
	}
	return planFromFileList(ctx, srcRoot, relPaths, policy, plan)
}

func readManifestPaths(manifestPath string, maxEntries int) ([]string, error) {
	trimmed := strings.TrimSpace(manifestPath)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return nil, fmt.Errorf("%w: manifest path is required", ErrInvalidInput)
	}
	absManifest, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("%w: resolve manifest path: %v", ErrInvalidInput, err)
	}
	info, err := os.Lstat(absManifest)
	if err != nil {
		return nil, fmt.Errorf("%w: stat manifest: %v", ErrInvalidInput, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: manifest must be a regular non-symlink file", ErrInvalidInput)
	}
	const maxManifestFileBytes = 4 * 1024 * 1024
	if info.Size() > maxManifestFileBytes {
		return nil, fmt.Errorf("%w: manifest file exceeds %d bytes", ErrInvalidInput, maxManifestFileBytes)
	}

	f, err := os.Open(absManifest)
	if err != nil {
		return nil, fmt.Errorf("%w: open manifest: %v", ErrInvalidInput, err)
	}
	defer f.Close()

	var paths []string
	sc := bufio.NewScanner(io.LimitReader(f, maxManifestFileBytes))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(paths) >= maxEntries {
			return nil, fmt.Errorf("%w: manifest exceeds max_files (%d)", ErrInvalidInput, maxEntries)
		}
		paths = append(paths, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%w: read manifest: %v", ErrInvalidInput, err)
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("%w: manifest contains no file paths", ErrInvalidInput)
	}
	return paths, nil
}

func planFromZIP(ctx context.Context, zipPath string, policy ProtectionPolicy, plan *DryRunPlan) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(zipPath)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return "", fmt.Errorf("%w: zip path is required", ErrInvalidInput)
	}
	absZIP, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: resolve zip path: %v", ErrInvalidInput, err)
	}
	info, err := os.Lstat(absZIP)
	if err != nil {
		return "", fmt.Errorf("%w: stat zip: %v", ErrInvalidInput, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: zip input must be a regular non-symlink file", ErrInvalidInput)
	}

	zr, err := zip.OpenReader(absZIP)
	if err != nil {
		return "", fmt.Errorf("%w: open zip archive: %v", ErrInvalidInput, err)
	}
	defer zr.Close()

	seen := make(map[string]struct{}, len(zr.File))
	var digestEntries []PlannedFile
	var totalBytes int64

	for _, zf := range zr.File {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if zf.Flags&0x1 != 0 {
			return "", fmt.Errorf("%w: encrypted zip archive entry rejected: %q", ErrInvalidInput, zf.Name)
		}
		mode := zf.Mode()
		if mode&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: symlink entry in zip archive rejected: %q", ErrInvalidInput, zf.Name)
		}
		if zf.FileInfo().IsDir() {
			continue
		}
		if len(digestEntries) >= policy.ScanLimits.MaxFiles {
			return "", fmt.Errorf("%w: zip archive exceeds max_files (%d)", ErrInvalidInput, policy.ScanLimits.MaxFiles)
		}

		validRel, err := scanner.ValidateRelativePath(zf.Name, policy.ScanLimits.MaxPathLength)
		if err != nil {
			return "", fmt.Errorf("%w: unsafe zip entry path %q: %v", ErrInvalidInput, zf.Name, err)
		}
		lowerKey := strings.ToLower(validRel)
		if _, dup := seen[lowerKey]; dup {
			return "", fmt.Errorf("%w: duplicate normalized zip entry %q", ErrInvalidInput, validRel)
		}
		seen[lowerKey] = struct{}{}

		if int64(zf.UncompressedSize64) > policy.ScanLimits.MaxFileBytes {
			return "", fmt.Errorf("%w: zip entry %q exceeds max_file_bytes", ErrInvalidInput, validRel)
		}

		rc, err := zf.Open()
		if err != nil {
			return "", fmt.Errorf("%w: read zip entry %q: %v", ErrInvalidInput, validRel, err)
		}
		h := sha256.New()
		n, copyErr := io.Copy(h, io.LimitReader(rc, policy.ScanLimits.MaxFileBytes+1))
		_ = rc.Close()
		if copyErr != nil {
			return "", fmt.Errorf("%w: hash zip entry %q: %v", ErrInvalidInput, validRel, copyErr)
		}
		if n > policy.ScanLimits.MaxFileBytes {
			return "", fmt.Errorf("%w: zip entry %q decompressed past max_file_bytes", ErrInvalidInput, validRel)
		}
		totalBytes += n
		if totalBytes > policy.ScanLimits.MaxTotalBytes {
			return "", fmt.Errorf("%w: zip aggregate size exceeds max_total_bytes", ErrInvalidInput)
		}

		disp, reason, err := policy.Classify(validRel)
		if err != nil {
			return "", err
		}
		entry := PlannedFile{
			RelPath:     validRel,
			SizeBytes:   n,
			SHA256:      hex.EncodeToString(h.Sum(nil)),
			FileClass:   scanner.ClassifyFile(validRel),
			Disposition: disp,
			Reason:      reason,
		}
		plan.Entries = append(plan.Entries, entry)
		plan.Counts[disp]++
		digestEntries = append(digestEntries, entry)
	}

	sort.Slice(digestEntries, func(i, j int) bool {
		return digestEntries[i].RelPath < digestEntries[j].RelPath
	})
	plan.TotalFiles = len(digestEntries)
	plan.TotalBytes = totalBytes
	plan.SourceTreeDigestSHA256 = computePlannedDigest(digestEntries)
	return absZIP, nil
}

func hasRoutesPHP(entries []PlannedFile) bool {
	for _, e := range entries {
		if !e.IsDir && MatchPattern("routes/**", e.RelPath) && strings.HasSuffix(strings.ToLower(e.RelPath), ".php") {
			return true
		}
	}
	return false
}

func computePlannedDigest(entries []PlannedFile) string {
	sorted := make([]PlannedFile, len(entries))
	copy(sorted, entries)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].RelPath < sorted[j].RelPath
	})
	h := sha256.New()
	for _, f := range sorted {
		_, _ = io.WriteString(h, f.RelPath)
		_, _ = h.Write([]byte{0})
		_, _ = io.WriteString(h, strconv.FormatInt(f.SizeBytes, 10))
		_, _ = h.Write([]byte{0})
		_, _ = io.WriteString(h, f.SHA256)
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

func resolveRegularDirectory(dir string) (string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return "", errors.New("directory path is empty or contains NUL byte")
	}
	absDir, err := filepath.Abs(trimmed)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(absDir)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("directory must not be a symlink")
	}
	if !info.IsDir() {
		return "", errors.New("path is not a directory")
	}
	return filepath.EvalSymlinks(absDir)
}

func verifyNoSymlinkComponents(resolvedRoot, fullPath string) error {
	rel, err := filepath.Rel(resolvedRoot, fullPath)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return errors.New("path escapes source root")
	}
	cur := resolvedRoot
	for _, part := range strings.Split(filepath.ToSlash(rel), "/") {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink component rejected: %q", part)
		}
	}
	return nil
}

func hashRegularFileBounded(filePath string, maxBytes int64) (int64, string, error) {
	info, err := os.Lstat(filePath)
	if err != nil {
		return 0, "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return 0, "", errors.New("refusing to read symlink or non-regular file")
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return 0, "", fmt.Errorf("file exceeds max_file_bytes (%d > %d)", info.Size(), maxBytes)
	}
	f, err := os.Open(filePath)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()

	h := sha256.New()
	var reader io.Reader = f
	if maxBytes > 0 {
		reader = io.LimitReader(f, maxBytes+1)
	}
	n, err := io.Copy(h, reader)
	if err != nil {
		return 0, "", err
	}
	if maxBytes > 0 && n > maxBytes {
		return 0, "", fmt.Errorf("file grew beyond max_file_bytes (%d)", maxBytes)
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}
