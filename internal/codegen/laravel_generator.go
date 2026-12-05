package codegen

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
	"github.com/fastunlocker2016/whalephp/internal/clock"
)

const (
	composerCreateProjectTimeout  = 180 * time.Second
	composerCreateProjectMaxOut   = 1024 * 1024 // 1 MiB
	composerDumpAutoloadTimeout   = 60 * time.Second
	composerDumpAutoloadMaxOut    = 512 * 1024 // 512 KiB
	maxComposerLockReadBytes      = 8 * 1024 * 1024
	maxTreeHashFiles              = 50000
	maxTreeHashSingleFileBytes    = 64 * 1024 * 1024
	laravelMigrationFileTimestamp = "2026_12_05_000001"
)

// GenerateLaravelProject scaffolds a hardened, modular Laravel 13 project into an isolated
// output directory using either official Composer scaffolding or deterministic offline blueprint mode.
func GenerateLaravelProject(ctx context.Context, spec LaravelSpec) (GenerationResult, error) {
	return GenerateLaravelProjectWithClock(ctx, spec, clock.SystemClock{})
}

// GenerateLaravelProjectWithClock allows deterministic timestamps in tests and reproducible builds.
func GenerateLaravelProjectWithClock(ctx context.Context, spec LaravelSpec, clk clock.Clock) (GenerationResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if clk == nil {
		clk = clock.SystemClock{}
	}
	if err := ctx.Err(); err != nil {
		return GenerationResult{}, err
	}

	norm := spec.Normalize()
	if err := norm.Validate(); err != nil {
		return GenerationResult{}, err
	}
	for _, seg := range strings.Split(strings.ReplaceAll(norm.OutputDir, "\\", "/"), "/") {
		if seg == ".." {
			return GenerationResult{}, fmt.Errorf("%w: output_dir contains traversal segment", ErrUnsafeOutputDir)
		}
	}
	if err := CheckOutputDirSafety(norm.OutputDir); err != nil {
		return GenerationResult{}, err
	}

	absOut, err := filepath.Abs(norm.OutputDir)
	if err != nil {
		return GenerationResult{}, fmt.Errorf("%w: resolve output path: %v", ErrUnsafeOutputDir, err)
	}

	plan, err := PlanLaravelProjectWithClock(ctx, norm, clk)
	if err != nil {
		return GenerationResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return GenerationResult{}, err
	}

	if err := os.MkdirAll(absOut, 0o755); err != nil {
		return GenerationResult{}, fmt.Errorf("codegen: create isolated output directory: %w", err)
	}
	resolvedOut, err := genResolveOutputRoot(absOut)
	if err != nil {
		return GenerationResult{}, err
	}

	warnings := append([]string(nil), plan.Warnings...)
	laravelVersion := norm.LaravelConstraint + " (blueprint)"
	var composerBin string

	switch norm.ScaffoldMode {
	case ScaffoldModeOfficialComposer:
		composerBin, err = ResolveComposerBinary(norm.ComposerBinary)
		if err != nil {
			return GenerationResult{}, err
		}

		args := []string{
			"create-project",
			"--no-interaction",
			"--prefer-dist",
			"--no-progress",
			"laravel/laravel",
			absOut,
			norm.LaravelConstraint,
		}
		execRes, cmdErr := runBoundedCommand(
			ctx,
			filepath.Dir(absOut),
			composerBin,
			args,
			nil,
			composerCreateProjectTimeout,
			composerCreateProjectMaxOut,
		)
		if cmdErr != nil {
			return GenerationResult{}, fmt.Errorf("codegen: composer create-project execution failed: %w", cmdErr)
		}
		if execRes.ExitCode != 0 {
			snippet := genBoundedErrorSnippet(execRes.Stderr, execRes.Stdout)
			return GenerationResult{}, fmt.Errorf("codegen: composer create-project exited with code %d: %s", execRes.ExitCode, snippet)
		}

		// Immediately strip any auto-created .env (with auto-generated APP_KEY) to enforce
		// CODE-GENERATION.md and Laravel Security Guard LSG-002.
		if remErr := os.Remove(filepath.Join(resolvedOut, ".env")); remErr != nil && !errors.Is(remErr, os.ErrNotExist) {
			return GenerationResult{}, fmt.Errorf("codegen: remove auto-generated .env: %w", remErr)
		}
		// Remove any auto-created binary SQLite DB created by Laravel's post-create-project script
		// so generated source stays clean and triggers zero AN-001 embedded-NUL findings.
		if remErr := os.Remove(filepath.Join(resolvedOut, "database", "database.sqlite")); remErr != nil && !errors.Is(remErr, os.ErrNotExist) {
			return GenerationResult{}, fmt.Errorf("codegen: remove auto-generated database.sqlite: %w", remErr)
		}

		if lockedVer, ok := genReadLaravelVersionFromLock(filepath.Join(resolvedOut, "composer.lock")); ok {
			laravelVersion = lockedVer
		} else {
			laravelVersion = norm.LaravelConstraint
			warnings = append(warnings, "composer.lock did not report an installed laravel/framework version; using spec constraint")
		}

	case ScaffoldModeBlueprint:
		// Zero-network, 100% deterministic Laravel 13 layout written below.
	default:
		return GenerationResult{}, fmt.Errorf("%w: unsupported scaffold_mode %q", ErrInvalidSpec, norm.ScaffoldMode)
	}

	writtenSet := make(map[string]struct{}, 64)
	recordFile := func(relPath string, content []byte, perm os.FileMode) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := genWriteProjectFile(resolvedOut, relPath, content, perm); err != nil {
			return err
		}
		writtenSet[relPath] = struct{}{}
		return nil
	}

	// Ensure Laravel writable runtime directories exist with clean .gitignore files.
	runtimeDirs := []string{
		"storage/app",
		"storage/framework/cache",
		"storage/framework/sessions",
		"storage/framework/views",
		"storage/logs",
		"bootstrap/cache",
	}
	for _, dir := range runtimeDirs {
		if norm.ScaffoldMode == ScaffoldModeBlueprint {
			if err := recordFile(dir+"/.gitignore", []byte("*\n!.gitignore\n"), 0o644); err != nil {
				return GenerationResult{}, err
			}
		} else {
			if err := genEnsureContainedDir(resolvedOut, filepath.Join(resolvedOut, filepath.FromSlash(dir))); err != nil {
				return GenerationResult{}, err
			}
		}
	}

	// Blueprint-only core Laravel 13 skeleton files (in official_composer mode we preserve
	// Composer's official composer.json, composer.lock, artisan, config/app.php, config/database.php,
	// bootstrap/providers.php, phpunit.xml, and tests/TestCase.php).
	if norm.ScaffoldMode == ScaffoldModeBlueprint {
		composerJSON, err := renderBlueprintComposerJSON(norm)
		if err != nil {
			return GenerationResult{}, fmt.Errorf("codegen: render composer.json: %w", err)
		}
		blueprintFiles := []struct {
			relPath string
			content []byte
			perm    os.FileMode
		}{
			{".gitignore", []byte(renderRootGitignore()), 0o644},
			{"composer.json", composerJSON, 0o644},
			{"artisan", []byte(renderBlueprintArtisan(norm)), 0o755},
			{"bootstrap/providers.php", []byte(renderBootstrapProviders()), 0o644},
			{"config/app.php", []byte(renderConfigApp(norm)), 0o644},
			{"config/database.php", []byte(renderConfigDatabase()), 0o644},
			{"database/factories/.gitkeep", []byte(""), 0o644},
			{"database/seeders/DatabaseSeeder.php", []byte(renderDatabaseSeeder()), 0o644},
			{"phpunit.xml", []byte(renderPHPUnitXML()), 0o644},
			{"tests/TestCase.php", []byte(renderBaseTestCase()), 0o644},
			{"tests/smoke_bootstrap.php", []byte(renderSmokeBootstrap(norm)), 0o644},
		}
		for _, f := range blueprintFiles {
			if err := recordFile(f.relPath, f.content, f.perm); err != nil {
				return GenerationResult{}, err
			}
		}
	}

	// Shared modular Laravel 13 application, domain, security, config, migration, CI, and test files
	// overlaid in BOTH blueprint and official_composer modes.
	entity := norm.DomainEntity
	table := PluralSnakeCase(entity)
	includeStandard := norm.LayerProfile == LayerProfileStandard || norm.LayerProfile == LayerProfileEnterprise
	includeEnterprise := norm.LayerProfile == LayerProfileEnterprise

	sharedFiles := []struct {
		relPath string
		content string
		perm    os.FileMode
	}{
		{"public/index.php", renderPublicIndex(norm), 0o644},
		{"bootstrap/app.php", renderBootstrapApp(norm), 0o644},
		{"config/security.php", renderConfigSecurity(norm), 0o644},
		{"routes/web.php", renderRoutesWeb(), 0o644},
		{"routes/console.php", renderRoutesConsole(norm), 0o644},
		{"resources/views/welcome.blade.php", renderWelcomeBlade(norm), 0o644},
		{"app/Domain/" + entity + "PolicyEngine.php", renderDomainPolicyEngine(norm), 0o644},
		{"app/Services/" + entity + "PricingService.php", renderPricingService(norm), 0o644},
		{"app/Models/" + entity + ".php", renderEntityModel(norm, table), 0o644},
		{"app/Http/Requests/Store" + entity + "Request.php", renderStoreEntityRequest(norm), 0o644},
		{"app/Http/Middleware/SecurityHeadersMiddleware.php", renderSecurityHeadersMiddleware(norm), 0o644},
		{"app/Http/Controllers/Controller.php", renderBaseController(), 0o644},
		{"app/Http/Controllers/Api/HealthController.php", renderHealthController(norm), 0o644},
		{"app/Http/Controllers/Api/" + entity + "Controller.php", renderEntityController(norm, includeStandard, includeEnterprise), 0o644},
		{"app/Providers/AppServiceProvider.php", renderAppServiceProvider(norm, includeStandard, includeEnterprise), 0o644},
		{"database/migrations/" + laravelMigrationFileTimestamp + "_create_" + table + "_table.php", renderEntityMigration(table), 0o644},
		{"tests/Feature/" + entity + "ApiTest.php", renderFeatureAPITest(norm, table), 0o644},
		{".env.example", renderEnvExample(norm), 0o644},
		{".github/workflows/laravel-ci.yml", renderLaravelCIWorkflow(norm), 0o644},
		{"DEPLOYMENT.md", renderDeploymentMarkdown(norm), 0o644},
	}

	if norm.IncludeAPI {
		sharedFiles = append(sharedFiles, struct {
			relPath string
			content string
			perm    os.FileMode
		}{"routes/api.php", renderRoutesAPI(norm), 0o644})
	}
	if norm.IncludeAuthPolicies && includeStandard {
		sharedFiles = append(sharedFiles, struct {
			relPath string
			content string
			perm    os.FileMode
		}{"app/Policies/" + entity + "Policy.php", renderEntityPolicy(norm), 0o644})
	}
	if includeEnterprise {
		sharedFiles = append(sharedFiles,
			struct {
				relPath string
				content string
				perm    os.FileMode
			}{"app/Repositories/" + entity + "RepositoryInterface.php", renderEntityRepositoryInterface(norm), 0o644},
			struct {
				relPath string
				content string
				perm    os.FileMode
			}{"app/Repositories/Eloquent" + entity + "Repository.php", renderEloquentEntityRepository(norm), 0o644},
		)
	}
	if norm.IncludeQueuesEvents && includeStandard {
		sharedFiles = append(sharedFiles,
			struct {
				relPath string
				content string
				perm    os.FileMode
			}{"app/Events/" + entity + "Quoted.php", renderEntityQuotedEvent(norm), 0o644},
			struct {
				relPath string
				content string
				perm    os.FileMode
			}{"app/Jobs/Audit" + entity + "Job.php", renderAuditEntityJob(norm), 0o644},
		)
	}
	if norm.IncludeNginxConfig {
		sharedFiles = append(sharedFiles, struct {
			relPath string
			content string
			perm    os.FileMode
		}{"deploy/nginx.conf", renderNginxConfig(norm), 0o644})
	}

	for _, f := range sharedFiles {
		if err := recordFile(f.relPath, []byte(f.content), f.perm); err != nil {
			return GenerationResult{}, err
		}
	}

	// Attach WALLPHP Static AI Opt-Out Directives (IETF AIPREF + well-known + .aiignore).
	aiAttached := false
	if norm.IncludeAIDirectives {
		aiProfile := aipolicy.DefaultDirectiveProfile()
		aiProfile.SiteName = norm.AppName
		aiProfile.EffectiveDate = clk.Now().UTC().Format("2006-01-02")
		bundle, err := aipolicy.GenerateDirectives(aiProfile)
		if err != nil {
			return GenerationResult{}, fmt.Errorf("codegen: generate AI opt-out directives: %w", err)
		}
		aiFiles := []struct {
			relPath string
			content string
		}{
			{"public/robots.txt", bundle.RobotsTxt},
			{"public/.well-known/ai.txt", bundle.WellKnownAITxt},
			{"public/.well-known/ai.json", bundle.WellKnownAIJSON},
			{"public/.well-known/tdmrep.json", bundle.WellKnownTDMRep},
			{".aiignore", bundle.IDEIgnoreFiles[".aiignore"]},
		}
		for _, af := range aiFiles {
			if err := recordFile(af.relPath, []byte(af.content), 0o644); err != nil {
				return GenerationResult{}, err
			}
		}
		aiAttached = true
	}

	// Refresh Composer PSR-4 autoload map after overlaying classes in official_composer mode.
	if norm.ScaffoldMode == ScaffoldModeOfficialComposer {
		dumpRes, dumpErr := runBoundedCommand(
			ctx,
			resolvedOut,
			composerBin,
			[]string{"dump-autoload", "--no-interaction", "--no-ansi"},
			nil,
			composerDumpAutoloadTimeout,
			composerDumpAutoloadMaxOut,
		)
		if dumpErr != nil {
			return GenerationResult{}, fmt.Errorf("codegen: composer dump-autoload failed: %w", dumpErr)
		}
		if dumpRes.ExitCode != 0 {
			snippet := genBoundedErrorSnippet(dumpRes.Stderr, dumpRes.Stdout)
			return GenerationResult{}, fmt.Errorf("codegen: composer dump-autoload exited with code %d: %s", dumpRes.ExitCode, snippet)
		}
	}

	filesWritten := make([]string, 0, len(writtenSet))
	for rel := range writtenSet {
		filesWritten = append(filesWritten, rel)
	}
	sort.Strings(filesWritten)

	treeSHA256, err := genComputeProjectTreeSHA256(ctx, resolvedOut)
	if err != nil {
		return GenerationResult{}, fmt.Errorf("codegen: compute project tree digest: %w", err)
	}

	auditReport, err := AuditLaravelProjectWithClock(ctx, resolvedOut, clk)
	if err != nil {
		return GenerationResult{}, fmt.Errorf("codegen: run post-generation Laravel security audit: %w", err)
	}

	return GenerationResult{
		GeneratedAt:          clk.Now().UTC(),
		Plan:                 plan,
		OutputDir:            absOut,
		ScaffoldModeUsed:     norm.ScaffoldMode,
		LaravelVersion:       laravelVersion,
		QualityLabel:         QualityScaffolded,
		FilesWritten:         filesWritten,
		ProjectTreeSHA256:    treeSHA256,
		AIDirectivesAttached: aiAttached,
		SecurityAudit:        auditReport,
		Warnings:             warnings,
		HonestQualityNotice:  HonestQualityNotice,
	}, nil
}

// --- Safe filesystem, hashing, and Composer lock helpers ---

func genResolveOutputRoot(absOut string) (string, error) {
	info, err := os.Lstat(absOut)
	if err != nil {
		return "", fmt.Errorf("%w: stat output directory: %v", ErrUnsafeOutputDir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: output directory is a symlink: %q", ErrUnsafeOutputDir, absOut)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: output path is not a directory: %q", ErrUnsafeOutputDir, absOut)
	}
	resolved, err := filepath.EvalSymlinks(absOut)
	if err != nil {
		return "", fmt.Errorf("%w: evaluate output directory: %v", ErrUnsafeOutputDir, err)
	}
	return resolved, nil
}

func genValidateRelPath(rel string) error {
	if rel == "" {
		return fmt.Errorf("%w: empty relative path", ErrUnsafeOutputDir)
	}
	if strings.ContainsRune(rel, '\x00') || strings.Contains(rel, "\\") {
		return fmt.Errorf("%w: invalid relative path %q", ErrUnsafeOutputDir, rel)
	}
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "~") {
		return fmt.Errorf("%w: absolute relative path %q", ErrUnsafeOutputDir, rel)
	}
	if len(rel) >= 2 && ((rel[0] >= 'A' && rel[0] <= 'Z') || (rel[0] >= 'a' && rel[0] <= 'z')) && rel[1] == ':' {
		return fmt.Errorf("%w: drive-prefixed path %q", ErrUnsafeOutputDir, rel)
	}
	if path.Clean(rel) != rel {
		return fmt.Errorf("%w: non-canonical relative path %q", ErrUnsafeOutputDir, rel)
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: traversal segment in %q", ErrUnsafeOutputDir, rel)
		}
	}
	return nil
}

func genEnsureContainedDir(resolvedRoot, targetDir string) error {
	if targetDir == resolvedRoot {
		return nil
	}
	if !isPathWithinAuditRoot(resolvedRoot, targetDir) {
		return fmt.Errorf("%w: directory escapes output root: %q", ErrUnsafeOutputDir, targetDir)
	}
	rel, err := filepath.Rel(resolvedRoot, targetDir)
	if err != nil {
		return fmt.Errorf("%w: compute relative dir: %v", ErrUnsafeOutputDir, err)
	}
	cur := resolvedRoot
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		if info, statErr := os.Lstat(cur); statErr == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: refusing symlinked intermediate directory %q", ErrUnsafeOutputDir, cur)
			}
			if !info.IsDir() {
				return fmt.Errorf("%w: intermediate path is not a directory: %q", ErrUnsafeOutputDir, cur)
			}
		} else if errors.Is(statErr, os.ErrNotExist) {
			if mkErr := os.Mkdir(cur, 0o755); mkErr != nil {
				return mkErr
			}
		} else {
			return statErr
		}
	}
	return nil
}

func genWriteProjectFile(resolvedRoot, relPath string, data []byte, perm os.FileMode) error {
	if err := genValidateRelPath(relPath); err != nil {
		return err
	}
	target := filepath.Join(resolvedRoot, filepath.FromSlash(relPath))
	if !isPathWithinAuditRoot(resolvedRoot, target) {
		return fmt.Errorf("%w: path escapes output root: %q", ErrUnsafeOutputDir, relPath)
	}
	parent := filepath.Dir(target)
	if err := genEnsureContainedDir(resolvedRoot, parent); err != nil {
		return err
	}
	if info, statErr := os.Lstat(target); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: refusing to overwrite symlink target %q", ErrUnsafeOutputDir, relPath)
		}
		if info.IsDir() {
			return fmt.Errorf("%w: target path is a directory %q", ErrUnsafeOutputDir, relPath)
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("codegen: stat %q: %w", relPath, statErr)
	}

	tmp, err := os.CreateTemp(parent, ".wallphp-gen-*.tmp")
	if err != nil {
		return fmt.Errorf("codegen: create temp file for %q: %w", relPath, err)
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
		return fmt.Errorf("codegen: write %q: %w", relPath, err)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("codegen: chmod %q: %w", relPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("codegen: close %q: %w", relPath, err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return fmt.Errorf("codegen: rename %q: %w", relPath, err)
	}
	cleanup = false
	return nil
}

type genTreeDigestEntry struct {
	relPath string
	size    int64
	sha256  string
}

func genComputeProjectTreeSHA256(ctx context.Context, resolvedRoot string) (string, error) {
	entries := make([]genTreeDigestEntry, 0, 64)

	var walk func(absDir, relDir string) error
	walk = func(absDir, relDir string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		dirEntries, err := os.ReadDir(absDir)
		if err != nil {
			return err
		}
		for _, de := range dirEntries {
			name := de.Name()
			if name == "" || name == "." || name == ".." {
				continue
			}
			relPath := name
			if relDir != "" {
				relPath = relDir + "/" + name
			}
			fullPath := filepath.Join(absDir, name)
			if !isPathWithinAuditRoot(resolvedRoot, fullPath) {
				return fmt.Errorf("%w: entry escapes output root: %q", ErrUnsafeOutputDir, relPath)
			}
			info, err := os.Lstat(fullPath)
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: symlink found in generated output: %q", ErrUnsafeOutputDir, relPath)
			}
			if info.IsDir() {
				if relPath == "vendor" || relPath == ".git" {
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
			if len(entries) >= maxTreeHashFiles {
				return fmt.Errorf("codegen: project tree exceeds maximum hashed file count (%d)", maxTreeHashFiles)
			}
			digest, size, err := genHashRegularFile(fullPath, info)
			if err != nil {
				return err
			}
			entries = append(entries, genTreeDigestEntry{
				relPath: relPath,
				size:    size,
				sha256:  digest,
			})
		}
		return nil
	}

	if err := walk(resolvedRoot, ""); err != nil {
		return "", err
	}

	sort.Slice(entries, func(i, j int) bool {
		return entries[i].relPath < entries[j].relPath
	})

	h := sha256.New()
	for _, e := range entries {
		_, _ = io.WriteString(h, e.relPath)
		_, _ = h.Write([]byte{0})
		_, _ = io.WriteString(h, strconv.FormatInt(e.size, 10))
		_, _ = h.Write([]byte{0})
		_, _ = io.WriteString(h, e.sha256)
		_, _ = h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func genHashRegularFile(fullPath string, lstatInfo os.FileInfo) (string, int64, error) {
	if lstatInfo.Size() > maxTreeHashSingleFileBytes {
		return "", 0, fmt.Errorf("file %q exceeds maximum hash size", filepath.Base(fullPath))
	}
	f, err := os.Open(fullPath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()

	fstat, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if !fstat.Mode().IsRegular() || !os.SameFile(lstatInfo, fstat) {
		return "", 0, errors.New("file changed during hashing")
	}

	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxTreeHashSingleFileBytes+1))
	if err != nil {
		return "", 0, err
	}
	if n > maxTreeHashSingleFileBytes {
		return "", 0, fmt.Errorf("file %q exceeded maximum hash size while reading", filepath.Base(fullPath))
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func genReadLaravelVersionFromLock(lockPath string) (string, bool) {
	info, err := os.Lstat(lockPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		return "", false
	}
	if info.Size() <= 0 || info.Size() > maxComposerLockReadBytes {
		return "", false
	}
	data, _, err := readRegularFileBounded(lockPath, info, maxComposerLockReadBytes)
	if err != nil || len(data) == 0 {
		return "", false
	}
	var doc struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", false
	}
	for _, pkg := range doc.Packages {
		if strings.EqualFold(pkg.Name, "laravel/framework") {
			ver := strings.TrimSpace(pkg.Version)
			if ver != "" {
				return ver, true
			}
		}
	}
	return "", false
}

func genBoundedErrorSnippet(stderr, stdout []byte) string {
	raw := strings.TrimSpace(string(stderr))
	if raw == "" {
		raw = strings.TrimSpace(string(stdout))
	}
	if raw == "" {
		return "no command output captured"
	}
	if len(raw) > 600 {
		raw = raw[:600] + "... (truncated)"
	}
	return raw
}

func genEscapePHPSingleQuoted(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return s
}

func genEscapeEnvDoubleQuoted(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

// --- Deterministic Laravel 13 templates ---

func renderBlueprintComposerJSON(spec LaravelSpec) ([]byte, error) {
	type composerAutoload struct {
		PSR4 map[string]string `json:"psr-4"`
	}
	type composerConfig struct {
		OptimizeAutoloader bool   `json:"optimize-autoloader"`
		PreferredInstall   string `json:"preferred-install"`
		SortPackages       bool   `json:"sort-packages"`
	}
	type composerDoc struct {
		Schema           string            `json:"$schema"`
		Name             string            `json:"name"`
		Type             string            `json:"type"`
		Description      string            `json:"description"`
		License          string            `json:"license"`
		Require          map[string]string `json:"require"`
		RequireDev       map[string]string `json:"require-dev"`
		Autoload         composerAutoload  `json:"autoload"`
		AutoloadDev      composerAutoload  `json:"autoload-dev"`
		Scripts          map[string]string `json:"scripts"`
		Config           composerConfig    `json:"config"`
		MinimumStability string            `json:"minimum-stability"`
		PreferStable     bool              `json:"prefer-stable"`
	}

	doc := composerDoc{
		Schema:      "https://getcomposer.org/schema.json",
		Name:        spec.VendorName + "/" + spec.PackageSlug,
		Type:        "project",
		Description: spec.AppName + " — Modular Laravel 13 application scaffolded by WALLPHP.",
		License:     "proprietary",
		Require: map[string]string{
			"php":               spec.PHPConstraint,
			"laravel/framework": spec.LaravelConstraint,
		},
		RequireDev: map[string]string{
			"phpunit/phpunit": "^11.5",
		},
		Autoload: composerAutoload{
			PSR4: map[string]string{
				"App\\":                 "app/",
				"Database\\Factories\\": "database/factories/",
				"Database\\Seeders\\":   "database/seeders/",
			},
		},
		AutoloadDev: composerAutoload{
			PSR4: map[string]string{
				"Tests\\": "tests/",
			},
		},
		Scripts: map[string]string{
			"test": "phpunit",
		},
		Config: composerConfig{
			OptimizeAutoloader: true,
			PreferredInstall:   "dist",
			SortPackages:       true,
		},
		MinimumStability: "stable",
		PreferStable:     true,
	}

	raw, err := json.MarshalIndent(doc, "", "    ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func renderRootGitignore() string {
	return `/.phpunit.cache
/node_modules
/public/build
/public/hot
/public/storage
/storage/*.key
/storage/pail
/vendor
/database/database.sqlite
.env
.env.*
!.env.example
.phpunit.result.cache
`
}

func renderBlueprintArtisan(spec LaravelSpec) string {
	appName := genEscapePHPSingleQuoted(spec.AppName)
	return fmt.Sprintf(`#!/usr/bin/env php
<?php

declare(strict_types=1);

use Illuminate\Foundation\Application;
use Symfony\Component\Console\Input\ArgvInput;

define('LARAVEL_START', microtime(true));

$vendorAutoload = __DIR__ . '/vendor/autoload.php';
if (!file_exists($vendorAutoload)) {
    fwrite(
        STDERR,
        "%s (offline blueprint mode): vendor/autoload.php is not installed yet.\n"
        . "Run 'composer install' to enable full Laravel 13 Artisan commands, or run 'php tests/smoke_bootstrap.php' for offline verification.\n"
    );
    exit(1);
}

require $vendorAutoload;

/** @var Application $app */
$app = require_once __DIR__ . '/bootstrap/app.php';
$status = $app->handleCommand(new ArgvInput());

exit($status);
`, appName)
}

func renderBootstrapProviders() string {
	return `<?php

declare(strict_types=1);

return [
    App\Providers\AppServiceProvider::class,
];
`
}

func renderBootstrapApp(spec LaravelSpec) string {
	apiLine := ""
	if spec.IncludeAPI {
		apiLine = "\n        api: __DIR__ . '/../routes/api.php',"
	}
	return fmt.Sprintf(`<?php

declare(strict_types=1);

use App\Http\Middleware\SecurityHeadersMiddleware;
use Illuminate\Foundation\Application;
use Illuminate\Foundation\Configuration\Exceptions;
use Illuminate\Foundation\Configuration\Middleware;

return Application::configure(basePath: dirname(__DIR__))
    ->withRouting(
        web: __DIR__ . '/../routes/web.php',%s
        commands: __DIR__ . '/../routes/console.php',
        health: '/up',
    )
    ->withMiddleware(function (Middleware $middleware): void {
        $middleware->append(SecurityHeadersMiddleware::class);
    })
    ->withExceptions(function (Exceptions $exceptions): void {
        // Custom exception reporting/rendering hooks can be registered here.
    })
    ->create();
`, apiLine)
}

func renderConfigApp(spec LaravelSpec) string {
	appName := genEscapePHPSingleQuoted(spec.AppName)
	return fmt.Sprintf(`<?php

declare(strict_types=1);

return [
    'name' => env('APP_NAME', '%s'),
    'env' => env('APP_ENV', 'production'),
    'debug' => (bool) env('APP_DEBUG', false),
    'url' => env('APP_URL', 'http://localhost'),
    'timezone' => 'UTC',
    'locale' => env('APP_LOCALE', 'en'),
    'fallback_locale' => env('APP_FALLBACK_LOCALE', 'en'),
    'faker_locale' => env('APP_FAKER_LOCALE', 'en_US'),
    'cipher' => 'AES-256-CBC',
    'key' => env('APP_KEY'),
    'previous_keys' => [
        ...array_filter(
            explode(',', (string) env('APP_PREVIOUS_KEYS', ''))
        ),
    ],
    'maintenance' => [
        'driver' => env('APP_MAINTENANCE_DRIVER', 'file'),
    ],
];
`, appName)
}

func renderConfigDatabase() string {
	return `<?php

declare(strict_types=1);

return [
    'default' => env('DB_CONNECTION', 'sqlite'),

    'connections' => [
        'sqlite' => [
            'driver' => 'sqlite',
            'url' => env('DB_URL'),
            'database' => env('DB_DATABASE', database_path('database.sqlite')),
            'prefix' => '',
            'foreign_key_constraints' => env('DB_FOREIGN_KEYS', true),
        ],

        'mysql' => [
            'driver' => 'mysql',
            'url' => env('DB_URL'),
            'host' => env('DB_HOST', '127.0.0.1'),
            'port' => env('DB_PORT', '3306'),
            'database' => env('DB_DATABASE', 'wallphp_app'),
            'username' => env('DB_USERNAME', 'wallphp'),
            'password' => env('DB_PASSWORD', ''),
            'charset' => env('DB_CHARSET', 'utf8mb4'),
            'collation' => env('DB_COLLATION', 'utf8mb4_unicode_ci'),
            'prefix' => '',
            'prefix_indexes' => true,
            'strict' => true,
            'engine' => null,
        ],
    ],

    'migrations' => [
        'table' => 'migrations',
        'update_date_on_publish' => true,
    ],
];
`
}

func renderConfigSecurity(spec LaravelSpec) string {
	aiDefault := "false"
	if spec.IncludeAIDirectives {
		aiDefault = "true"
	}
	return fmt.Sprintf(`<?php

declare(strict_types=1);

return [
    'ai_opt_out' => (bool) env('WALLPHP_AI_OPT_OUT', %s),
    'x_frame_options' => (string) env('WALLPHP_X_FRAME_OPTIONS', 'SAMEORIGIN'),
    'content_type_options' => (string) env('WALLPHP_X_CONTENT_TYPE_OPTIONS', 'nosniff'),
    'referrer_policy' => (string) env('WALLPHP_REFERRER_POLICY', 'strict-origin-when-cross-origin'),
    'headers' => [
        'X-Frame-Options' => (string) env('WALLPHP_X_FRAME_OPTIONS', 'SAMEORIGIN'),
        'X-Content-Type-Options' => (string) env('WALLPHP_X_CONTENT_TYPE_OPTIONS', 'nosniff'),
        'Referrer-Policy' => (string) env('WALLPHP_REFERRER_POLICY', 'strict-origin-when-cross-origin'),
    ],
];
`, aiDefault)
}

func renderPublicIndex(spec LaravelSpec) string {
	entity := spec.DomainEntity
	appName := genEscapePHPSingleQuoted(spec.AppName)
	aiDefault := "false"
	if spec.IncludeAIDirectives {
		aiDefault = "true"
	}

	return fmt.Sprintf(`<?php

declare(strict_types=1);

use Illuminate\Foundation\Application;
use Illuminate\Http\Request;

define('LARAVEL_START', microtime(true));

$vendorAutoload = __DIR__ . '/../vendor/autoload.php';
if (file_exists($vendorAutoload)) {
    if (file_exists($maintenance = __DIR__ . '/../storage/framework/maintenance.php')) {
        require $maintenance;
    }

    require $vendorAutoload;

    /** @var Application $app */
    $app = require_once __DIR__ . '/../bootstrap/app.php';
    $app->handleRequest(Request::capture());
    return;
}

// Offline blueprint fallback router (zero vendor/ dependencies; executes WALLPHP-ENV-V1 stubs live).
$requestUri = (string) ($_SERVER['REQUEST_URI'] ?? '/api/health');
$path = (string) (parse_url($requestUri, PHP_URL_PATH) ?: '/');
$method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));

if (PHP_SAPI === 'cli-server' && $path !== '/' && !str_ends_with(strtolower($path), '.php') && !str_contains($path, '..')) {
    $publicRoot = realpath(__DIR__);
    $candidate = realpath(__DIR__ . $path);
    if (
        is_string($publicRoot)
        && is_string($candidate)
        && str_starts_with($candidate, $publicRoot . DIRECTORY_SEPARATOR)
        && is_file($candidate)
    ) {
        return false;
    }
}

$sendHeaders = static function (int $statusCode, string $contentType = 'application/json; charset=utf-8'): void {
    if (PHP_SAPI !== 'cli' && !headers_sent()) {
        http_response_code($statusCode);
        header('Content-Type: ' . $contentType);
        header('X-Frame-Options: SAMEORIGIN');
        header('X-Content-Type-Options: nosniff');
        header('Referrer-Policy: strict-origin-when-cross-origin');

        $aiOptOutDefault = %s;
        $aiOptOutRaw = getenv('WALLPHP_AI_OPT_OUT');
        $aiOptOut = $aiOptOutRaw === false
            ? $aiOptOutDefault
            : !in_array(strtolower(trim($aiOptOutRaw)), ['0', 'false', 'no', 'off'], true);

        if ($aiOptOut) {
            header('Content-Usage: train-ai=n, ai-use=n');
            header('X-Robots-Tag: noai, noimageai, noindex');
            header('tdm-reservation: 1');
        }
    }
};

require_once __DIR__ . '/../app/Domain/%sPolicyEngine.php';
require_once __DIR__ . '/../app/Services/%sPricingService.php';

$policyEngine = new \App\Domain\%sPolicyEngine();
$pricingService = new \App\Services\%sPricingService($policyEngine);

if ($path === '/up') {
    $sendHeaders(200);
    echo json_encode([
        'status' => 'up',
        'app' => '%s',
        'mode' => 'blueprint_offline',
    ], JSON_THROW_ON_ERROR);
    return;
}

if ($path === '/' || $path === '/api/health') {
    $sendHeaders(200);
    echo json_encode([
        'status' => 'ok',
        'app' => '%s',
        'entity' => '%s',
        'php_version' => PHP_VERSION,
        'laravel_ready' => true,
        'security_headers' => true,
        'mode' => 'blueprint_offline',
    ], JSON_THROW_ON_ERROR);
    return;
}

if ($path === '/api/orders/quote' && ($method === 'GET' || $method === 'POST')) {
    $input = $_GET;
    if ($method === 'POST') {
        $rawBody = file_get_contents('php://input');
        if (is_string($rawBody) && trim($rawBody) !== '') {
            $decoded = json_decode($rawBody, true);
            if (is_array($decoded)) {
                $input = array_merge($input, $decoded);
            }
        }
        if (!empty($_POST)) {
            $input = array_merge($input, $_POST);
        }
    }

    $tier = (string) ($input['tier'] ?? 'pro-workstation');
    $seatsRaw = $input['seats'] ?? 5;
    $seats = filter_var($seatsRaw, FILTER_VALIDATE_INT);
    if ($seats === false) {
        $sendHeaders(422);
        echo json_encode([
            'message' => 'Seat count must be an integer between 1 and 500.',
            'policy_allowed' => false,
        ], JSON_THROW_ON_ERROR);
        return;
    }

    try {
        $quote = $pricingService->calculateQuote($tier, $seats);
        $sendHeaders(200);
        echo json_encode($quote, JSON_THROW_ON_ERROR);
    } catch (\InvalidArgumentException $e) {
        $sendHeaders(422);
        echo json_encode([
            'message' => $e->getMessage(),
            'policy_allowed' => false,
        ], JSON_THROW_ON_ERROR);
    }
    return;
}

$sendHeaders(404);
echo json_encode([
    'error' => 'Not Found',
    'path' => $path,
], JSON_THROW_ON_ERROR);
`, aiDefault, entity, entity, entity, entity, appName, appName, entity)
}

func renderDomainPolicyEngine(spec LaravelSpec) string {
	entity := spec.DomainEntity
	return fmt.Sprintf(`<?php

declare(strict_types=1);

namespace App\Domain;

final class %sPolicyEngine
{
    public const POLICY_SIGNATURE = 'WALLPHP_PROPRIETARY_TIER_POLICY_V1';
    public const MIN_SEATS = 1;
    public const MAX_SEATS = 500;

    /**
     * Supported tiers mapped to base unit price (USD cents), seat cap, and volume discount basis points.
     *
     * @var array<string, array{unit_price_cents:int, max_seats:int, volume_discount_bps:int}>
     */
    private const TIER_RULES = [
        'starter' => [
            'unit_price_cents' => 2900,
            'max_seats' => 25,
            'volume_discount_bps' => 500,
        ],
        'pro-workstation' => [
            'unit_price_cents' => 5900,
            'max_seats' => 200,
            'volume_discount_bps' => 1000,
        ],
        'enterprise-fleet' => [
            'unit_price_cents' => 11900,
            'max_seats' => 500,
            'volume_discount_bps' => 1500,
        ],
    ];

    /**
     * @return list<string>
     */
    public function supportedTiers(): array
    {
        return array_keys(self::TIER_RULES);
    }

    /**
     * Validates tier eligibility, seat bounds (1..500), and volume discount terms.
     *
     * @return array{
     *     policy_signature: string,
     *     tier: string,
     *     seats: int,
     *     policy_allowed: bool,
     *     unit_price_cents: int,
     *     discount_bps: int,
     *     reason: string
     * }
     */
    public function evaluate(string $tier, int $seats): array
    {
        $normalizedTier = strtolower(trim($tier));
        if (!array_key_exists($normalizedTier, self::TIER_RULES)) {
            return [
                'policy_signature' => self::POLICY_SIGNATURE,
                'tier' => $normalizedTier,
                'seats' => $seats,
                'policy_allowed' => false,
                'unit_price_cents' => 0,
                'discount_bps' => 0,
                'reason' => 'Unsupported tier; allowed tiers: starter, pro-workstation, enterprise-fleet.',
            ];
        }

        if ($seats < self::MIN_SEATS || $seats > self::MAX_SEATS) {
            return [
                'policy_signature' => self::POLICY_SIGNATURE,
                'tier' => $normalizedTier,
                'seats' => $seats,
                'policy_allowed' => false,
                'unit_price_cents' => 0,
                'discount_bps' => 0,
                'reason' => 'Seat count must be between 1 and 500.',
            ];
        }

        $rule = self::TIER_RULES[$normalizedTier];
        if ($seats > $rule['max_seats']) {
            return [
                'policy_signature' => self::POLICY_SIGNATURE,
                'tier' => $normalizedTier,
                'seats' => $seats,
                'policy_allowed' => false,
                'unit_price_cents' => $rule['unit_price_cents'],
                'discount_bps' => 0,
                'reason' => sprintf('Tier %%s supports at most %%d seats.', $normalizedTier, $rule['max_seats']),
            ];
        }

        $discountBps = $seats >= 5 ? $rule['volume_discount_bps'] : 0;

        return [
            'policy_signature' => self::POLICY_SIGNATURE,
            'tier' => $normalizedTier,
            'seats' => $seats,
            'policy_allowed' => true,
            'unit_price_cents' => $rule['unit_price_cents'],
            'discount_bps' => $discountBps,
            'reason' => 'eligible',
        ];
    }
}
`, entity)
}

func renderPricingService(spec LaravelSpec) string {
	entity := spec.DomainEntity
	return fmt.Sprintf(`<?php

declare(strict_types=1);

namespace App\Services;

use App\Domain\%sPolicyEngine;
use InvalidArgumentException;

final class %sPricingService
{
    public const ENGINE_SIGNATURE = 'WALLPHP_PROPRIETARY_PRICING_ENGINE_V1';
    public const CURRENCY = 'USD';

    public function __construct(
        private readonly %sPolicyEngine $policyEngine,
    ) {
    }

    /**
     * Computes deterministic unit price, volume discount, total cents, and SHA-256 quote fingerprint.
     *
     * @return array{
     *     entity: string,
     *     engine_signature: string,
     *     policy_signature: string,
     *     tier: string,
     *     seats: int,
     *     policy_allowed: bool,
     *     unit_price_cents: int,
     *     subtotal_cents: int,
     *     discount_bps: int,
     *     discount_cents: int,
     *     total_cents: int,
     *     currency: string,
     *     quote_fingerprint: string,
     *     reason: string
     * }
     */
    public function calculateQuote(string $tier, int $seats): array
    {
        $evaluation = $this->policyEngine->evaluate($tier, $seats);
        if (!$evaluation['policy_allowed']) {
            throw new InvalidArgumentException($evaluation['reason']);
        }

        $unitPriceCents = $evaluation['unit_price_cents'];
        $subtotalCents = $unitPriceCents * $seats;
        $discountBps = $evaluation['discount_bps'];
        $discountCents = intdiv($subtotalCents * $discountBps, 10000);
        $totalCents = $subtotalCents - $discountCents;

        $canonical = implode('|', [
            self::ENGINE_SIGNATURE,
            $evaluation['policy_signature'],
            '%s',
            $evaluation['tier'],
            (string) $seats,
            (string) $unitPriceCents,
            (string) $discountCents,
            (string) $totalCents,
            self::CURRENCY,
        ]);

        return [
            'entity' => '%s',
            'engine_signature' => self::ENGINE_SIGNATURE,
            'policy_signature' => $evaluation['policy_signature'],
            'tier' => $evaluation['tier'],
            'seats' => $seats,
            'policy_allowed' => true,
            'unit_price_cents' => $unitPriceCents,
            'subtotal_cents' => $subtotalCents,
            'discount_bps' => $discountBps,
            'discount_cents' => $discountCents,
            'total_cents' => $totalCents,
            'currency' => self::CURRENCY,
            'quote_fingerprint' => substr(hash('sha256', $canonical), 0, 16),
            'reason' => $evaluation['reason'],
        ];
    }
}
`, entity, entity, entity, entity, entity)
}

func renderEntityPolicy(spec LaravelSpec) string {
	entity := spec.DomainEntity
	return fmt.Sprintf(`<?php

declare(strict_types=1);

namespace App\Policies;

use App\Domain\%sPolicyEngine;
use App\Models\%s;

final class %sPolicy
{
    public function create(?object $user, int $seats = 1): bool
    {
        if ($seats < %sPolicyEngine::MIN_SEATS || $seats > %sPolicyEngine::MAX_SEATS) {
            return false;
        }
        if ($user !== null && property_exists($user, 'is_suspended') && (bool) $user->is_suspended) {
            return false;
        }

        return true;
    }

    public function view(?object $user, %s $record): bool
    {
        if ($user === null) {
            return false;
        }
        if (property_exists($user, 'email') && is_string($user->email)) {
            return hash_equals(strtolower($record->customer_email), strtolower($user->email));
        }

        return false;
    }
}
`, entity, entity, entity, entity, entity, entity)
}

func renderEntityModel(spec LaravelSpec, table string) string {
	entity := spec.DomainEntity
	return fmt.Sprintf(`<?php

declare(strict_types=1);

namespace App\Models;

use Illuminate\Database\Eloquent\Model;

final class %s extends Model
{
    /**
     * @var string
     */
    protected $table = '%s';

    /**
     * Explicit mass-assignment allowlist enforcing strict column control.
     *
     * @var list<string>
     */
    protected $fillable = [
        'customer_email',
        'tier',
        'seats',
        'total_cents',
        'currency',
        'quote_fingerprint',
        'status',
    ];

    /**
     * @var array<string, string>
     */
    protected $casts = [
        'seats' => 'integer',
        'total_cents' => 'integer',
    ];
}
`, entity, table)
}

func renderStoreEntityRequest(spec LaravelSpec) string {
	entity := spec.DomainEntity
	return fmt.Sprintf(`<?php

declare(strict_types=1);

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;

final class Store%sRequest extends FormRequest
{
    public function authorize(): bool
    {
        return true;
    }

    /**
     * @return array<string, list<string>>
     */
    public function rules(): array
    {
        return [
            'customer_email' => ['required', 'string', 'email', 'max:255'],
            'tier' => ['required', 'string', 'in:starter,pro-workstation,enterprise-fleet'],
            'seats' => ['required', 'integer', 'min:1', 'max:500'],
        ];
    }
}
`, entity)
}

func renderSecurityHeadersMiddleware(spec LaravelSpec) string {
	aiDefault := "false"
	if spec.IncludeAIDirectives {
		aiDefault = "true"
	}
	return fmt.Sprintf(`<?php

declare(strict_types=1);

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

final class SecurityHeadersMiddleware
{
    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);

        $response->headers->set('X-Frame-Options', (string) config('security.x_frame_options', 'SAMEORIGIN'));
        $response->headers->set('X-Content-Type-Options', (string) config('security.content_type_options', 'nosniff'));
        $response->headers->set('Referrer-Policy', (string) config('security.referrer_policy', 'strict-origin-when-cross-origin'));

        if ((bool) config('security.ai_opt_out', %s)) {
            $response->headers->set('Content-Usage', 'train-ai=n, ai-use=n');
            $response->headers->set('X-Robots-Tag', 'noai, noimageai, noindex');
            $response->headers->set('tdm-reservation', '1');
        }

        return $response;
    }
}
`, aiDefault)
}

func renderBaseController() string {
	return `<?php

declare(strict_types=1);

namespace App\Http\Controllers;

abstract class Controller
{
}
`
}

func renderHealthController(spec LaravelSpec) string {
	appName := genEscapePHPSingleQuoted(spec.AppName)
	return fmt.Sprintf(`<?php

declare(strict_types=1);

namespace App\Http\Controllers\Api;

use App\Http\Controllers\Controller;
use Illuminate\Http\JsonResponse;

final class HealthController extends Controller
{
    public function show(): JsonResponse
    {
        return response()->json([
            'status' => 'ok',
            'app' => (string) config('app.name', '%s'),
            'php_version' => PHP_VERSION,
            'laravel_ready' => true,
            'security_headers' => true,
            'ai_opt_out' => (bool) config('security.ai_opt_out', true),
        ], 200);
    }
}
`, appName)
}

func renderEntityController(spec LaravelSpec, includeStandard, includeEnterprise bool) string {
	entity := spec.DomainEntity
	includeEvents := spec.IncludeQueuesEvents && includeStandard

	var imports []string
	if includeEvents {
		imports = append(imports, fmt.Sprintf("use App\\Events\\%sQuoted;", entity))
	}
	imports = append(imports,
		"use App\\Http\\Controllers\\Controller;",
		fmt.Sprintf("use App\\Http\\Requests\\Store%sRequest;", entity),
	)
	if !includeEnterprise {
		imports = append(imports, fmt.Sprintf("use App\\Models\\%s;", entity))
	}
	if includeEnterprise {
		imports = append(imports, fmt.Sprintf("use App\\Repositories\\%sRepositoryInterface;", entity))
	}
	imports = append(imports,
		fmt.Sprintf("use App\\Services\\%sPricingService;", entity),
		"use Illuminate\\Http\\JsonResponse;",
		"use Illuminate\\Http\\Request;",
		"use InvalidArgumentException;",
	)
	sort.Strings(imports)

	ctorParams := fmt.Sprintf("        private readonly %sPricingService $pricingService,", entity)
	if includeEnterprise {
		ctorParams += fmt.Sprintf("\n        private readonly %sRepositoryInterface $repository,", entity)
	}

	dispatchSnippet := ""
	if includeEvents {
		dispatchSnippet = fmt.Sprintf("\n        event(new %sQuoted($quote));\n", entity)
	}

	listBody := fmt.Sprintf("        $records = %s::query()->latest('id')->limit(50)->get()->all();", entity)
	createBody := fmt.Sprintf("        $record = %s::query()->create($attributes);", entity)
	if includeEnterprise {
		listBody = "        $records = $this->repository->recent(50);"
		createBody = "        $record = $this->repository->create($attributes);"
	}

	return fmt.Sprintf(`<?php

declare(strict_types=1);

namespace App\Http\Controllers\Api;

%s

final class %sController extends Controller
{
    public function __construct(
%s
    ) {
    }

    public function index(): JsonResponse
    {
%s

        return response()->json([
            'data' => $records,
        ], 200);
    }

    public function quote(Request $request): JsonResponse
    {
        $tier = (string) $request->input('tier', 'pro-workstation');
        $seatsRaw = $request->input('seats', 5);
        $seats = filter_var($seatsRaw, FILTER_VALIDATE_INT);

        if ($seats === false) {
            return response()->json([
                'message' => 'Seat count must be an integer between 1 and 500.',
                'policy_allowed' => false,
            ], 422);
        }

        try {
            $quote = $this->pricingService->calculateQuote($tier, $seats);
        } catch (InvalidArgumentException $e) {
            return response()->json([
                'message' => $e->getMessage(),
                'policy_allowed' => false,
            ], 422);
        }
%s
        return response()->json($quote, 200);
    }

    public function store(Store%sRequest $request): JsonResponse
    {
        $validated = $request->validated();

        try {
            $quote = $this->pricingService->calculateQuote(
                (string) $validated['tier'],
                (int) $validated['seats'],
            );
        } catch (InvalidArgumentException $e) {
            return response()->json([
                'message' => $e->getMessage(),
                'errors' => [
                    'seats' => [$e->getMessage()],
                ],
            ], 422);
        }

        $attributes = [
            'customer_email' => (string) $validated['customer_email'],
            'tier' => $quote['tier'],
            'seats' => $quote['seats'],
            'total_cents' => $quote['total_cents'],
            'currency' => $quote['currency'],
            'quote_fingerprint' => $quote['quote_fingerprint'],
            'status' => 'quoted',
        ];

%s

        return response()->json([
            'id' => $record->id,
            'customer_email' => $record->customer_email,
            'tier' => $record->tier,
            'seats' => $record->seats,
            'total_cents' => $record->total_cents,
            'currency' => $record->currency,
            'quote_fingerprint' => $record->quote_fingerprint,
            'status' => $record->status,
            'policy_allowed' => true,
        ], 201);
    }
}
`, strings.Join(imports, "\n"), entity, ctorParams, listBody, dispatchSnippet, entity, createBody)
}

func renderEntityRepositoryInterface(spec LaravelSpec) string {
	entity := spec.DomainEntity
	return fmt.Sprintf(`<?php

declare(strict_types=1);

namespace App\Repositories;

use App\Models\%s;

interface %sRepositoryInterface
{
    /**
     * @param  array<string, mixed>  $attributes
     */
    public function create(array $attributes): %s;

    public function findById(int $id): ?%s;

    /**
     * @return list<%s>
     */
    public function recent(int $limit = 50): array;
}
`, entity, entity, entity, entity, entity)
}

func renderEloquentEntityRepository(spec LaravelSpec) string {
	entity := spec.DomainEntity
	return fmt.Sprintf(`<?php

declare(strict_types=1);

namespace App\Repositories;

use App\Models\%s;

final class Eloquent%sRepository implements %sRepositoryInterface
{
    /**
     * @param  array<string, mixed>  $attributes
     */
    public function create(array $attributes): %s
    {
        /** @var %s $record */
        $record = %s::query()->create($attributes);

        return $record;
    }

    public function findById(int $id): ?%s
    {
        /** @var ?%s $record */
        $record = %s::query()->find($id);

        return $record;
    }

    /**
     * @return list<%s>
     */
    public function recent(int $limit = 50): array
    {
        $bounded = max(1, min($limit, 100));

        /** @var list<%s> $rows */
        $rows = %s::query()->latest('id')->limit($bounded)->get()->all();

        return $rows;
    }
}
`, entity, entity, entity, entity, entity, entity, entity, entity, entity, entity, entity, entity)
}

func renderEntityQuotedEvent(spec LaravelSpec) string {
	entity := spec.DomainEntity
	return fmt.Sprintf(`<?php

declare(strict_types=1);

namespace App\Events;

final readonly class %sQuoted
{
    /**
     * @param  array<string, mixed>  $quote
     */
    public function __construct(
        public array $quote,
    ) {
    }
}
`, entity)
}

func renderAuditEntityJob(spec LaravelSpec) string {
	entity := spec.DomainEntity
	return fmt.Sprintf(`<?php

declare(strict_types=1);

namespace App\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Foundation\Bus\Dispatchable;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;
use Illuminate\Support\Facades\Log;

final class Audit%sJob implements ShouldQueue
{
    use Dispatchable;
    use InteractsWithQueue;
    use Queueable;
    use SerializesModels;

    public int $tries = 3;
    public int $backoff = 10;
    public int $timeout = 30;

    public function __construct(
        public readonly string $tier,
        public readonly int $seats,
        public readonly string $quoteFingerprint,
    ) {
    }

    public function handle(): void
    {
        Log::info('wallphp.quote.audited', [
            'entity' => '%s',
            'tier' => $this->tier,
            'seats' => $this->seats,
            'quote_fingerprint' => $this->quoteFingerprint,
        ]);
    }
}
`, entity, entity)
}

func renderAppServiceProvider(spec LaravelSpec, includeStandard, includeEnterprise bool) string {
	entity := spec.DomainEntity
	includePolicies := spec.IncludeAuthPolicies && includeStandard

	imports := []string{
		fmt.Sprintf("use App\\Domain\\%sPolicyEngine;", entity),
		fmt.Sprintf("use App\\Services\\%sPricingService;", entity),
		"use Illuminate\\Support\\ServiceProvider;",
	}
	if includePolicies {
		imports = append(imports,
			fmt.Sprintf("use App\\Models\\%s;", entity),
			fmt.Sprintf("use App\\Policies\\%sPolicy;", entity),
			"use Illuminate\\Support\\Facades\\Gate;",
		)
	}
	if includeEnterprise {
		imports = append(imports,
			fmt.Sprintf("use App\\Repositories\\Eloquent%sRepository;", entity),
			fmt.Sprintf("use App\\Repositories\\%sRepositoryInterface;", entity),
		)
	}
	sort.Strings(imports)

	repoBind := ""
	if includeEnterprise {
		repoBind = fmt.Sprintf(`
        $this->app->bind(
            %sRepositoryInterface::class,
            Eloquent%sRepository::class,
        );`, entity, entity)
	}

	policyBoot := ""
	if includePolicies {
		policyBoot = fmt.Sprintf("        Gate::policy(%s::class, %sPolicy::class);", entity, entity)
	}

	return fmt.Sprintf(`<?php

declare(strict_types=1);

namespace App\Providers;

%s

final class AppServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->singleton(%sPolicyEngine::class);
        $this->app->singleton(%sPricingService::class, static function ($app): %sPricingService {
            return new %sPricingService($app->make(%sPolicyEngine::class));
        });%s
    }

    public function boot(): void
    {
%s
    }
}
`, strings.Join(imports, "\n"), entity, entity, entity, entity, entity, repoBind, policyBoot)
}

func renderRoutesWeb() string {
	return `<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;

Route::view('/', 'welcome');
`
}

func renderRoutesAPI(spec LaravelSpec) string {
	entity := spec.DomainEntity
	return fmt.Sprintf(`<?php

declare(strict_types=1);

use App\Http\Controllers\Api\HealthController;
use App\Http\Controllers\Api\%sController;
use Illuminate\Support\Facades\Route;

Route::get('/health', [HealthController::class, 'show']);
Route::get('/orders/quote', [%sController::class, 'quote']);
Route::post('/orders/quote', [%sController::class, 'quote']);
Route::get('/orders', [%sController::class, 'index']);
Route::post('/orders', [%sController::class, 'store']);
`, entity, entity, entity, entity, entity)
}

func renderRoutesConsole(spec LaravelSpec) string {
	appName := genEscapePHPSingleQuoted(spec.AppName)
	return fmt.Sprintf(`<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Artisan;

Artisan::command('wallphp:status', function (): void {
    $this->info('%s — Laravel 13 modular workspace ready for native verification.');
})->purpose('Display WALLPHP application status');
`, appName)
}

func renderWelcomeBlade(spec LaravelSpec) string {
	appName := genEscapePHPSingleQuoted(spec.AppName)
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{{ config('app.name', '%s') }}</title>
</head>
<body>
    <main>
        <h1>{{ config('app.name', '%s') }}</h1>
        <p>Modular Laravel 13 workspace generated by WALLPHP.</p>
        <p>Health endpoint: <code>/up</code> &middot; API status: <code>/api/health</code></p>
    </main>
</body>
</html>
`, appName, appName)
}

func renderEntityMigration(table string) string {
	return fmt.Sprintf(`<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('%s', static function (Blueprint $table): void {
            $table->id();
            $table->string('customer_email', 255);
            $table->string('tier', 64);
            $table->unsignedInteger('seats');
            $table->unsignedBigInteger('total_cents');
            $table->string('currency', 8)->default('USD');
            $table->string('quote_fingerprint', 64);
            $table->string('status', 32)->default('quoted');
            $table->timestamps();
            $table->index(['tier', 'status']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('%s');
    }
};
`, table, table)
}

func renderDatabaseSeeder() string {
	return `<?php

declare(strict_types=1);

namespace Database\Seeders;

use Illuminate\Database\Seeder;

final class DatabaseSeeder extends Seeder
{
    public function run(): void
    {
        // Populate seed data here as application requirements evolve.
    }
}
`
}

func renderPHPUnitXML() string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<phpunit xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:noNamespaceSchemaLocation="vendor/phpunit/phpunit/phpunit.xsd"
         bootstrap="vendor/autoload.php"
         colors="true"
>
    <testsuites>
        <testsuite name="Feature">
            <directory>tests/Feature</directory>
        </testsuite>
    </testsuites>
    <source>
        <include>
            <directory>app</directory>
        </include>
    </source>
    <php>
        <env name="APP_ENV" value="testing"/>
        <env name="APP_DEBUG" value="false"/>
        <env name="BCRYPT_ROUNDS" value="4"/>
        <env name="CACHE_STORE" value="array"/>
        <env name="DB_CONNECTION" value="sqlite"/>
        <env name="DB_DATABASE" value=":memory:"/>
        <env name="MAIL_MAILER" value="array"/>
        <env name="QUEUE_CONNECTION" value="sync"/>
        <env name="SESSION_DRIVER" value="array"/>
    </php>
</phpunit>
`
}

func renderBaseTestCase() string {
	return `<?php

declare(strict_types=1);

namespace Tests;

use Illuminate\Foundation\Testing\TestCase as BaseTestCase;

abstract class TestCase extends BaseTestCase
{
}
`
}

func renderFeatureAPITest(spec LaravelSpec, table string) string {
	entity := spec.DomainEntity
	if !spec.IncludeAPI {
		aiHeaderAssert := ""
		if spec.IncludeAIDirectives {
			aiHeaderAssert = "\n            ->assertHeader('Content-Usage', 'train-ai=n, ai-use=n')"
		}
		return fmt.Sprintf(`<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Domain\%sPolicyEngine;
use App\Services\%sPricingService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

final class %sApiTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();

        if (!config('app.key')) {
            config(['app.key' => 'base64:' . base64_encode(random_bytes(32))]);
        }
    }

    public function test_health_up_endpoint_returns_ok_with_security_headers(): void
    {
        $this->get('/up')
            ->assertOk()
            ->assertHeader('X-Frame-Options', 'SAMEORIGIN')
            ->assertHeader('X-Content-Type-Options', 'nosniff')%s;
    }

    public function test_pricing_service_computes_deterministic_quote(): void
    {
        $service = new %sPricingService(new %sPolicyEngine());
        $quote = $service->calculateQuote('pro-workstation', 5);

        $this->assertTrue($quote['policy_allowed']);
        $this->assertSame('USD', $quote['currency']);
        $this->assertGreaterThan(0, $quote['total_cents']);
        $this->assertSame(16, strlen($quote['quote_fingerprint']));
    }
}
`, entity, entity, entity, aiHeaderAssert, entity, entity)
	}

	aiHeaderAssert := ""
	if spec.IncludeAIDirectives {
		aiHeaderAssert = "\n            ->assertHeader('Content-Usage', 'train-ai=n, ai-use=n')\n            ->assertHeader('X-Robots-Tag', 'noai, noimageai, noindex')"
	}

	return fmt.Sprintf(`<?php

declare(strict_types=1);

namespace Tests\Feature;

use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

final class %sApiTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();

        if (!config('app.key')) {
            config(['app.key' => 'base64:' . base64_encode(random_bytes(32))]);
        }
    }

    public function test_up_endpoint_returns_200(): void
    {
        $this->get('/up')->assertOk();
    }

    public function test_api_health_returns_json_and_security_headers(): void
    {
        $this->getJson('/api/health')
            ->assertOk()
            ->assertJson([
                'status' => 'ok',
                'laravel_ready' => true,
                'security_headers' => true,
            ])
            ->assertHeader('X-Frame-Options', 'SAMEORIGIN')
            ->assertHeader('X-Content-Type-Options', 'nosniff')
            ->assertHeader('Referrer-Policy', 'strict-origin-when-cross-origin')%s;
    }

    public function test_quote_endpoint_computes_policy_verified_pricing(): void
    {
        $response = $this->getJson('/api/orders/quote?tier=pro-workstation&seats=5');

        $response
            ->assertOk()
            ->assertJsonPath('policy_allowed', true)
            ->assertJsonPath('tier', 'pro-workstation')
            ->assertJsonPath('seats', 5)
            ->assertJsonPath('currency', 'USD')
            ->assertJsonStructure([
                'entity',
                'tier',
                'seats',
                'policy_allowed',
                'unit_price_cents',
                'subtotal_cents',
                'discount_cents',
                'total_cents',
                'currency',
                'quote_fingerprint',
            ]);

        $this->assertGreaterThan(0, (int) $response->json('total_cents'));
        $this->assertSame(16, strlen((string) $response->json('quote_fingerprint')));
    }

    public function test_store_order_persists_valid_record_and_rejects_invalid_seats(): void
    {
        $createResponse = $this->postJson('/api/orders', [
            'customer_email' => 'ops@example.com',
            'tier' => 'pro-workstation',
            'seats' => 5,
        ]);

        $createResponse
            ->assertCreated()
            ->assertJsonPath('customer_email', 'ops@example.com')
            ->assertJsonPath('tier', 'pro-workstation')
            ->assertJsonPath('seats', 5)
            ->assertJsonPath('currency', 'USD')
            ->assertJsonPath('policy_allowed', true)
            ->assertJsonStructure([
                'id',
                'customer_email',
                'tier',
                'seats',
                'total_cents',
                'currency',
                'quote_fingerprint',
                'status',
            ]);

        $this->assertDatabaseHas('%s', [
            'customer_email' => 'ops@example.com',
            'tier' => 'pro-workstation',
            'seats' => 5,
            'currency' => 'USD',
        ]);

        $this->postJson('/api/orders', [
            'customer_email' => 'ops@example.com',
            'tier' => 'pro-workstation',
            'seats' => 0,
        ])
            ->assertUnprocessable()
            ->assertJsonValidationErrors(['seats']);

        $this->postJson('/api/orders', [
            'customer_email' => 'ops@example.com',
            'tier' => 'pro-workstation',
            'seats' => 501,
        ])
            ->assertUnprocessable()
            ->assertJsonValidationErrors(['seats']);
    }
}
`, entity, aiHeaderAssert, table)
}

func renderSmokeBootstrap(spec LaravelSpec) string {
	entity := spec.DomainEntity
	table := PluralSnakeCase(entity)
	return fmt.Sprintf(`<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Domain/%sPolicyEngine.php';
require_once __DIR__ . '/../app/Services/%sPricingService.php';

$fail = static function (string $message): never {
    fwrite(STDERR, 'smoke_bootstrap failed: ' . $message . "\n");
    exit(1);
};

if (!extension_loaded('pdo_sqlite')) {
    $fail('Required PHP extension pdo_sqlite is not loaded.');
}

$policyEngine = new \App\Domain\%sPolicyEngine();
$pricingService = new \App\Services\%sPricingService($policyEngine);

$quote = $pricingService->calculateQuote('pro-workstation', 5);
if (($quote['policy_allowed'] ?? false) !== true) {
    $fail('Expected policy_allowed=true for valid pro-workstation quote.');
}
if (($quote['total_cents'] ?? 0) !== 26550) {
    $fail('Unexpected total_cents: ' . (string) ($quote['total_cents'] ?? 0));
}
if (($quote['currency'] ?? '') !== 'USD') {
    $fail('Unexpected currency: ' . (string) ($quote['currency'] ?? ''));
}
if (strlen((string) ($quote['quote_fingerprint'] ?? '')) !== 16) {
    $fail('Expected 16-char SHA-256 quote_fingerprint.');
}

// Negative bounds verification.
foreach ([['pro-workstation', 0], ['pro-workstation', 501], ['unknown-tier', 5]] as [$badTier, $badSeats]) {
    $rejected = false;
    try {
        $pricingService->calculateQuote($badTier, $badSeats);
    } catch (\InvalidArgumentException) {
        $rejected = true;
    }
    if (!$rejected) {
        $fail(sprintf('Expected rejection for tier=%%s seats=%%d', $badTier, $badSeats));
    }
}

// In-memory SQLite PDO schema migration + parameterized insert/select roundtrip.
$pdo = new \PDO('sqlite::memory:');
$pdo->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
$pdo->exec(
    'CREATE TABLE %s ('
    . 'id INTEGER PRIMARY KEY AUTOINCREMENT, '
    . 'customer_email TEXT NOT NULL, '
    . 'tier TEXT NOT NULL, '
    . 'seats INTEGER NOT NULL, '
    . 'total_cents INTEGER NOT NULL, '
    . 'currency TEXT NOT NULL, '
    . 'quote_fingerprint TEXT NOT NULL, '
    . 'status TEXT NOT NULL'
    . ')'
);

$insert = $pdo->prepare(
    'INSERT INTO %s (customer_email, tier, seats, total_cents, currency, quote_fingerprint, status) '
    . 'VALUES (?, ?, ?, ?, ?, ?, ?)'
);
$insert->execute([
    'ops@example.com',
    $quote['tier'],
    $quote['seats'],
    $quote['total_cents'],
    $quote['currency'],
    $quote['quote_fingerprint'],
    'quoted',
]);

$count = (int) $pdo->query('SELECT COUNT(*) FROM %s')->fetchColumn();
if ($count !== 1) {
    $fail('Expected sqlite_rows=1, got ' . (string) $count);
}

$storedFingerprint = (string) $pdo->query('SELECT quote_fingerprint FROM %s LIMIT 1')->fetchColumn();
if (!hash_equals($quote['quote_fingerprint'], $storedFingerprint)) {
    $fail('Persisted quote_fingerprint mismatch.');
}

echo json_encode([
    'status' => 'ok',
    'mode' => 'blueprint_offline_smoke',
    'entity' => '%s',
    'tier' => $quote['tier'],
    'seats' => $quote['seats'],
    'total_cents' => $quote['total_cents'],
    'currency' => $quote['currency'],
    'quote_fingerprint' => $quote['quote_fingerprint'],
    'sqlite_rows' => $count,
], JSON_THROW_ON_ERROR) . "\n";
`, entity, entity, entity, entity, table, table, table, table, entity)
}

func renderEnvExample(spec LaravelSpec) string {
	aiVal := "false"
	if spec.IncludeAIDirectives {
		aiVal = "true"
	}
	return fmt.Sprintf(`APP_NAME="%s"
APP_ENV=production
APP_KEY=
APP_DEBUG=false
APP_URL=https://example.invalid

APP_LOCALE=en
APP_FALLBACK_LOCALE=en

LOG_CHANNEL=stack
LOG_LEVEL=warning

DB_CONNECTION=sqlite
# DB_DATABASE=/var/www/%s/database/database.sqlite

SESSION_DRIVER=database
SESSION_LIFETIME=120
SESSION_ENCRYPT=false

CACHE_STORE=database
QUEUE_CONNECTION=database

WALLPHP_AI_OPT_OUT=%s
WALLPHP_X_FRAME_OPTIONS=SAMEORIGIN
WALLPHP_X_CONTENT_TYPE_OPTIONS=nosniff
WALLPHP_REFERRER_POLICY=strict-origin-when-cross-origin
`, genEscapeEnvDoubleQuoted(spec.AppName), spec.PackageSlug, aiVal)
}

func renderNginxConfig(spec LaravelSpec) string {
	aiHeaders := ""
	if spec.IncludeAIDirectives {
		aiHeaders = `    add_header Content-Usage "train-ai=n, ai-use=n" always;
    add_header X-Robots-Tag "noai, noimageai, noindex" always;
    add_header tdm-reservation "1" always;
`
	}
	return fmt.Sprintf(`server {
    listen 80;
    listen [::]:80;
    server_name example.invalid;

    root /var/www/%s/public;
    index index.php;

    charset utf-8;
    server_tokens off;

    add_header X-Frame-Options "SAMEORIGIN" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
%s
    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }

    location = /favicon.ico { access_log off; log_not_found off; }
    location = /robots.txt  { access_log off; log_not_found off; }

    error_page 404 /index.php;

    location ~ ^/index\.php(/|$) {
        fastcgi_pass unix:/run/php/php8.3-fpm.sock;
        fastcgi_param SCRIPT_FILENAME $realpath_root$fastcgi_script_name;
        include fastcgi_params;
        fastcgi_hide_header X-Powered-By;
    }

    location ~ \.php$ {
        return 404;
    }

    location ~ /\.(?!well-known).* {
        deny all;
    }
}
`, spec.PackageSlug, aiHeaders)
}

func renderLaravelCIWorkflow(spec LaravelSpec) string {
	return fmt.Sprintf(`name: Laravel 13 Verification (%s)

on:
  push:
    branches: [main]
  pull_request:

jobs:
  verify:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false
      matrix:
        php: ['8.3', '8.4']

    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Setup PHP ${{ matrix.php }}
        uses: shivammathur/setup-php@v2
        with:
          php-version: ${{ matrix.php }}
          extensions: ctype, curl, dom, fileinfo, filter, hash, mbstring, openssl, pcre, pdo, pdo_sqlite, session, sodium, tokenizer, xml
          coverage: none

      - name: Validate Composer manifest
        run: composer validate --strict --no-interaction

      - name: Install Composer dependencies
        run: composer install --no-interaction --prefer-dist --no-progress

      - name: PHP syntax lint across application sources
        run: find app bootstrap config database routes tests -name '*.php' -print0 | xargs -0 -n1 php -l

      - name: Verify Laravel 13 config, route, and view cacheability
        env:
          APP_ENV: testing
          APP_DEBUG: 'false'
        run: |
          php -r "echo 'APP_KEY=base64:' . base64_encode(random_bytes(32)) . PHP_EOL;" >> "$GITHUB_ENV"
          php artisan config:cache
          php artisan route:cache
          php artisan view:cache
          php artisan optimize:clear

      - name: Run Laravel feature tests on SQLite
        env:
          APP_ENV: testing
          APP_DEBUG: 'false'
          DB_CONNECTION: sqlite
          DB_DATABASE: ':memory:'
        run: php artisan test --no-ansi

      - name: Run Composer security advisory audit
        run: composer audit --no-interaction
`, spec.PackageSlug)
}

func renderDeploymentMarkdown(spec LaravelSpec) string {
	return fmt.Sprintf(`# Deployment Guide — %s (%s/%s)

> **Honest Quality Notice:** %s

## 1. Runtime & PHP ABI Requirements (Laravel 13)
- **PHP version:** %s (Laravel 13 supports PHP 8.3–8.5)
- **Required Laravel 13 extensions:** `+"`ctype`"+`, `+"`curl`"+`, `+"`dom`"+`, `+"`fileinfo`"+`, `+"`filter`"+`, `+"`hash`"+`, `+"`mbstring`"+`, `+"`openssl`"+`, `+"`pcre`"+`, `+"`pdo`"+`, `+"`session`"+`, `+"`tokenizer`"+`, `+"`xml`"+`
- **Additional extensions:** `+"`pdo_sqlite`"+` (SQLite tests), `+"`sodium`"+` (`+"`WALLPHP-ENV-V1`"+` Ed25519 runtime verification)
- **CLI vs Web/FPM SAPI:** Never assume PHP CLI version, `+"`php.ini`"+`, or loaded extensions match PHP-FPM or Apache. Verify the target web SAPI independently before cutover.

## 2. Environment Provisioning (Zero Committed Secrets)
WALLPHP generates `+"`.env.example`"+` only and never ships a real `+"`.env`"+` or hardcoded `+"`APP_KEY`"+`.

`+"```bash"+`
cp .env.example .env
chmod 600 .env
php artisan key:generate --force
`+"```"+`

Ensure `+"`APP_ENV=production`"+` and `+"`APP_DEBUG=false`"+` before serving traffic.

## 3. Laravel 13 Build, Cache & Reload Sequence

`+"```bash"+`
composer install --no-dev --optimize-autoloader --no-interaction
php artisan migrate --force
php artisan config:cache
php artisan route:cache
php artisan view:cache
php artisan optimize
php artisan reload
`+"```"+`

## 4. Web Server Hardening
- Point the web server document root strictly to `+"`public/`"+` (see `+"`deploy/nginx.conf`"+`).
- Keep `+"`public/index.php`"+` as the sole executable PHP entrypoint inside `+"`public/`"+`.
- Deny hidden dotfiles except `+"`/.well-known/`"+` so static AI opt-out declarations (`+"`/.well-known/ai.txt`"+`, `+"`/.well-known/ai.json`"+`, `+"`/.well-known/tdmrep.json`"+`) remain reachable.

## 5. Honest WALLPHP Protection Boundaries
%s

- Keep `+"`public/index.php`"+`, `+"`artisan`"+`, `+"`bootstrap/**`"+`, `+"`config/**`"+`, `+"`routes/**`"+`, `+"`database/migrations/**`"+`, `+"`resources/views/**`"+`, `+"`composer.json`"+`, and `+"`vendor/**`"+` readable per WALLPHP's Laravel-safe protection policy.
- Protect first-party domain and application logic (`+"`app/Domain/**`"+`, `+"`app/Services/**`"+`, `+"`app/Http/**`"+`, `+"`app/Models/**`"+`).
- Static AI opt-out files (`+"`public/robots.txt`"+`, `+"`public/.well-known/ai.txt`"+`, `+"`Content-Usage`"+` header, `+"`.aiignore`"+`) govern compliant AI systems and are not cryptographic access controls.
`, spec.AppName, spec.VendorName, spec.PackageSlug, HonestQualityNotice, spec.PHPConstraint, HonestProtectionBoundaryNotice)
}
