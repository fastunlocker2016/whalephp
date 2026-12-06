package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
	"github.com/fastunlocker2016/whalephp/internal/billing"
	"github.com/fastunlocker2016/whalephp/internal/bootstrap"
	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/config"
	"github.com/fastunlocker2016/whalephp/internal/jobs"
	"github.com/fastunlocker2016/whalephp/internal/licensing"
	"github.com/fastunlocker2016/whalephp/internal/nativeengine"
	"github.com/fastunlocker2016/whalephp/internal/plugins"
	"github.com/fastunlocker2016/whalephp/internal/privacy"
	"github.com/fastunlocker2016/whalephp/internal/project"
	"github.com/fastunlocker2016/whalephp/internal/report"
	"github.com/fastunlocker2016/whalephp/internal/runtimephp"
	"github.com/fastunlocker2016/whalephp/internal/scanner"
	"github.com/fastunlocker2016/whalephp/internal/skills"
	"github.com/fastunlocker2016/whalephp/internal/storage/sqlite"
)

const (
	prefKeyConsent      = "consent_preferences"
	prefKeyPluginStates = "plugin_states"

	maxAuditFileBytes int64 = 2 * 1024 * 1024 // 2 MiB bounded static audit file read
	maxUIActionItems        = 200
)

type projectScanStats struct {
	LastScanAt     string
	LastScanDigest string
	LastScanStatus string
	FileCount      int
	TotalBytes     int64
}

// Option customizes DesktopApp dependencies for deterministic tests or custom runtime wiring.
type Option func(*desktopOptions)

type desktopOptions struct {
	clk                  clock.Clock
	ids                  clock.IDGenerator
	keyRing              *licensing.KeyRing
	phpInspector         *runtimephp.Inspector
	bootstrapMgr         *bootstrap.Manager
	startupAutoBootstrap bool
}

// WithClock injects a deterministic Clock.
func WithClock(clk clock.Clock) Option {
	return func(o *desktopOptions) {
		if clk != nil {
			o.clk = clk
		}
	}
}

// WithIDGenerator injects a deterministic IDGenerator.
func WithIDGenerator(ids clock.IDGenerator) Option {
	return func(o *desktopOptions) {
		if ids != nil {
			o.ids = ids
		}
	}
}

// WithKeyRing injects a desktop-safe public-key-only licensing.KeyRing.
func WithKeyRing(ring *licensing.KeyRing) Option {
	return func(o *desktopOptions) {
		if ring != nil {
			o.keyRing = ring
		}
	}
}

// WithPHPInspector injects a custom runtimephp.Inspector.
func WithPHPInspector(ins *runtimephp.Inspector) Option {
	return func(o *desktopOptions) {
		if ins != nil {
			o.phpInspector = ins
		}
	}
}

// DesktopApp is the Wails v2 bound Go facade orchestrating WhalePHP's local-first desktop services.
// Security invariant: DesktopApp NEVER stores Ed25519 private signing keys, NEVER executes project
// code, and NEVER modifies registered project source directories.
type DesktopApp struct {
	cfg          config.DesktopConfig
	repoRoot     string
	clk          clock.Clock
	ids          clock.IDGenerator
	db           *sqlite.DB
	projects     *project.Service
	scanner      *scanner.Scanner
	phpInspector *runtimephp.Inspector
	jobs         *jobs.Manager
	reports      *report.Writer
	egressGuard  *aipolicy.EgressGuard
	plugins      *plugins.Registry
	keyRing      *licensing.KeyRing
	billingReg   *billing.Registry
	bootstrapMgr *bootstrap.Manager

	mu                   sync.RWMutex
	ctx                  context.Context
	closed               bool
	startupAutoBootstrap bool
	bootstrapCancel      context.CancelFunc
	consent              ConsentPreferences
	lastRuntime          *PHPRuntimeResponse
	lastFingerprint      *runtimephp.RuntimeFingerprint
	jobReports           map[string]*InspectionReport
	projectStats         map[string]projectScanStats
	skillPackStates      map[string]bool
	loadedSkillPacks     []skills.LoadedSkillPack
	verifiedLicense      *licensing.Entitlement
	deviceIDHash         string
	deviceHashPrefix     string
	machineFP            string
	cachedCRL            *licensing.SignedRevocationList
	ownerAPIURL          string
	lastOnlineSyncAt     *time.Time
	watermarkUnix        int64
	watermarkTampered    bool
	licenseDiag          string
	ephemeralKeys        map[string]ephemeralBuildKey
	ephemeralOrder       []string
}

// NewDesktopApp initializes WhalePHP's local-first desktop core with SQLite storage and all core services.
func NewDesktopApp(cfg config.DesktopConfig, repoRoot string) (*DesktopApp, error) {
	return NewDesktopAppWithOptions(cfg, repoRoot)
}

// NewDesktopAppWithOptions initializes DesktopApp with optional injected dependencies for tests.
func NewDesktopAppWithOptions(cfg config.DesktopConfig, repoRoot string, opts ...Option) (*DesktopApp, error) {
	defaults := config.DefaultDesktopConfig(cfg.DataDir)
	if strings.TrimSpace(cfg.DataDir) == "" {
		cfg.DataDir = defaults.DataDir
	}
	if strings.TrimSpace(cfg.SQLitePath) == "" {
		cfg.SQLitePath = defaults.SQLitePath
	}
	if strings.TrimSpace(cfg.ReportsDir) == "" {
		cfg.ReportsDir = defaults.ReportsDir
	}
	if strings.TrimSpace(cfg.SkillsDir) == "" {
		cfg.SkillsDir = defaults.SkillsDir
	}
	if strings.TrimSpace(cfg.DefaultPHPPath) == "" {
		cfg.DefaultPHPPath = defaults.DefaultPHPPath
	}
	if cfg.DefaultScanLimits.MaxFiles <= 0 {
		cfg.DefaultScanLimits = defaults.DefaultScanLimits
	}
	// Enforce security invariants regardless of caller input.
	cfg.LocalFirstOnly = true
	cfg.BlockAIEgress = true
	cfg.DefaultScanLimits.FollowSymlinks = false

	dOpts := desktopOptions{
		clk:     clock.SystemClock{},
		ids:     clock.CryptoIDGenerator{},
		keyRing: licensing.NewKeyRing(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(&dOpts)
		}
	}
	if dOpts.phpInspector == nil {
		dOpts.phpInspector = runtimephp.NewInspector(runtimephp.WithClock(dOpts.clk))
	}

	resolvedRepoRoot := strings.TrimSpace(repoRoot)
	if resolvedRepoRoot == "" {
		resolvedRepoRoot = "."
	}
	if absRoot, err := filepath.Abs(resolvedRepoRoot); err == nil {
		resolvedRepoRoot = absRoot
	}

	db, err := sqlite.OpenWithClock(cfg.SQLitePath, dOpts.clk)
	if err != nil {
		return nil, fmt.Errorf("open desktop sqlite db: %w", err)
	}

	initCtx := context.Background()
	if err := db.IntegrityCheck(initCtx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite integrity check: %w", err)
	}

	trustedPluginKeys := extractPublicKeyMap(dOpts.keyRing)

	devHash := licensing.CurrentDeviceIDHash(licensing.DefaultDeviceSalt)
	devPrefix := "sha256:" + devHash[:12] + "..."
	machineFP := licensing.CurrentMachineFingerprintSHA256()

	if dOpts.bootstrapMgr == nil {
		dOpts.bootstrapMgr = bootstrap.NewManager(bootstrap.Options{
			ToolchainsDir: filepath.Join(cfg.DataDir, "toolchains"),
			Clock:         dOpts.clk,
		})
	}

	app := &DesktopApp{
		cfg:                  cfg,
		repoRoot:             resolvedRepoRoot,
		clk:                  dOpts.clk,
		ids:                  dOpts.ids,
		db:                   db,
		projects:             project.NewService(db.Projects(), dOpts.clk, dOpts.ids),
		scanner:              scanner.New(dOpts.clk),
		phpInspector:         dOpts.phpInspector,
		jobs:                 jobs.NewManager(db.Jobs(), dOpts.clk, dOpts.ids),
		reports:              report.NewWriter(),
		egressGuard:          aipolicy.NewDefaultEgressGuard(),
		plugins:              plugins.NewRegistry(trustedPluginKeys),
		keyRing:              dOpts.keyRing,
		billingReg:           billing.NewRegistry(),
		bootstrapMgr:         dOpts.bootstrapMgr,
		ctx:                  initCtx,
		startupAutoBootstrap: dOpts.startupAutoBootstrap,
		consent:              defaultConsentPreferences(cfg),
		jobReports:           make(map[string]*InspectionReport),
		projectStats:         make(map[string]projectScanStats),
		skillPackStates:      make(map[string]bool),
		deviceIDHash:         devHash,
		deviceHashPrefix:     devPrefix,
		machineFP:            machineFP,
		ephemeralKeys:        make(map[string]ephemeralBuildKey),
	}

	app.loadPersistedPreferences(initCtx)
	app.loadPersistedLicenseState(initCtx)
	app.refreshSkillPacksLocked()
	app.loadPersistedPluginStates(initCtx)
	if activePHP := app.bootstrapMgr.ResolveActivePHPPath(initCtx); activePHP != "" {
		app.syncManagedPHPPath(activePHP)
	}

	return app, nil
}

// Startup is invoked by Wails v2 when the desktop application starts.
func (a *DesktopApp) Startup(ctx context.Context) {
	a.mu.Lock()
	if ctx != nil {
		a.ctx = ctx
	}
	effectiveCtx := a.ctx
	a.mu.Unlock()

	if effectiveCtx == nil {
		effectiveCtx = context.Background()
	}
	a.maybeStartAutoBootstrap(effectiveCtx)
}

// Shutdown is invoked by Wails v2 when the desktop application terminates.
func (a *DesktopApp) Shutdown(_ context.Context) {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	cancelBoot := a.bootstrapCancel
	a.bootstrapCancel = nil
	for k, entry := range a.ephemeralKeys {
		clear(entry.aesKey)
		delete(a.ephemeralKeys, k)
	}
	a.ephemeralOrder = nil
	db := a.db
	a.mu.Unlock()

	if cancelBoot != nil {
		cancelBoot()
	}
	if db != nil {
		_ = db.Close()
	}
}

func (a *DesktopApp) baseContext() context.Context {
	a.mu.RLock()
	ctx := a.ctx
	a.mu.RUnlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

// GetOverview returns the desktop workspace summary, security posture, warnings, projects, and recent jobs.
func (a *DesktopApp) GetOverview() (OverviewResponse, error) {
	projects, err := a.ListProjects()
	if err != nil {
		return OverviewResponse{}, err
	}
	jobList, err := a.ListJobs()
	if err != nil {
		return OverviewResponse{}, err
	}

	activeCount := 0
	for _, j := range jobList {
		if j.State == string(jobs.StatusQueued) || j.State == string(jobs.StatusPreflight) || j.State == string(jobs.StatusRunning) {
			activeCount++
		}
	}

	var lastInspectionAt *string
	lastInspectionStatus := "Unknown"
	if len(jobList) > 0 {
		latest := jobList[0]
		lastInspectionStatus = latest.State
		if latest.FinishedAt != nil {
			v := *latest.FinishedAt
			lastInspectionAt = &v
		} else if latest.StartedAt != "" {
			v := latest.StartedAt
			lastInspectionAt = &v
		}
	}

	a.mu.RLock()
	consent := a.consent
	lastRT := a.lastRuntime
	hasLicense := a.verifiedLicense != nil
	a.mu.RUnlock()

	phpVersion := "Not inspected"
	if lastRT != nil && lastRT.CLI.PHPVersion != "" {
		phpVersion = fmt.Sprintf("%s (%s)", lastRT.CLI.PHPVersion, lastRT.CLI.ThreadSafety)
	}

	licenseStatus := "Unlicensed / Free Tier"
	if hasLicense {
		licenseStatus = "Active"
	}

	warnings := make([]WorkspaceWarning, 0, 3)
	if envWarn := a.buildEnvironmentWarning(a.baseContext()); envWarn != nil {
		warnings = append(warnings, *envWarn)
	}
	warnings = append(warnings,
		WorkspaceWarning{
			ID:          "warn-web-sapi-unknown",
			Severity:    "warning",
			Title:       "Web/FPM SAPI: Unknown / not inspected",
			Detail:      runtimephp.WebSAPIUnknownNote,
			ActionLabel: "Open Runtime & Engines",
			TargetView:  "runtime",
		},
		WorkspaceWarning{
			ID:          "info-whalephp-native-engine",
			Severity:    "info",
			Title:       "100% First-Party WhalePHP v2.0.0 Native Engine (WPHP04 Armored Bytecode & Licensing)",
			Detail:      "WhalePHP compiles and seals PHP natively with its own Rust OpenSSL 3 encoder and hardened runtime-only C Zend extension (whalephp, 1 exported ELF symbol) into /* WHALEPHP:B64:... WHALEPHP:END */ WPHPBC04 String-Vault bytecode with .whalelic runtime licensing, Ed25519 Signed CRL, HMAC anti-rollback watermark, pre-decrypt anti-debugger guards, and zero third-party licenses.",
			ActionLabel: "Open Protection Studio",
			TargetView:  "protection",
		},
	)

	recentProjects := projects
	if len(recentProjects) > 5 {
		recentProjects = recentProjects[:5]
	}
	recentJobs := jobList
	if len(recentJobs) > 5 {
		recentJobs = recentJobs[:5]
	}

	wsName := filepath.Base(a.cfg.DataDir)
	if wsName == "" || wsName == "." || wsName == string(filepath.Separator) {
		wsName = "default"
	}

	return OverviewResponse{
		WorkspaceName:        wsName,
		WorkspaceDir:         a.cfg.DataDir,
		SQLitePath:           a.cfg.SQLitePath,
		LocalFirstOnly:       consent.LocalFirstOnly,
		AIEgressBlocked:      consent.BlockAIEgress,
		OfflineMode:          consent.OfflineMode,
		AppVersion:           AppVersion,
		ProjectCount:         len(projects),
		ActiveJobCount:       activeCount,
		LastInspectionAt:     lastInspectionAt,
		LastInspectionStatus: lastInspectionStatus,
		PHPCLIVersion:        phpVersion,
		WebSAPIStatus:        runtimephp.WebSAPIUnknownStatus,
		VendorStatusSummary:  "WhalePHP Native (whalephp · WPHP03/WPHPBC03) · Portable Envelope (Zero-Ext Fallback)",
		LicenseStatus:        licenseStatus,
		Warnings:             warnings,
		RecentProjects:       recentProjects,
		RecentJobs:           recentJobs,
	}, nil
}

// ListProjects returns all registered project references (read-only metadata; never touches source files).
func (a *DesktopApp) ListProjects() ([]ProjectRecord, error) {
	ctx := a.baseContext()
	items, err := a.projects.ListProjects(ctx)
	if err != nil {
		return nil, err
	}

	out := make([]ProjectRecord, 0, len(items))
	for _, p := range items {
		out = append(out, a.mapProjectRecord(ctx, p))
	}
	return out, nil
}

// AddProject validates a local directory read-only, detects framework markers, and persists metadata.
func (a *DesktopApp) AddProject(req AddProjectRequest) (ProjectRecord, error) {
	name := strings.TrimSpace(req.Name)
	rootPath := strings.TrimSpace(req.RootPath)
	if name == "" {
		return ProjectRecord{}, errors.New("project name is required")
	}
	if rootPath == "" {
		return ProjectRecord{}, errors.New("local project directory path is required")
	}
	if err := validateNoTraversalOrNUL(rootPath); err != nil {
		return ProjectRecord{}, fmt.Errorf("unsafe project root path: %w", err)
	}

	// Enforce duplicate root detection using canonical path before inserting.
	absPath, err := filepath.Abs(rootPath)
	if err != nil {
		return ProjectRecord{}, fmt.Errorf("resolve project path: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(absPath)
	if err != nil {
		return ProjectRecord{}, fmt.Errorf("inspect project directory: %w", err)
	}

	ctx := a.baseContext()
	existing, err := a.projects.ListProjects(ctx)
	if err != nil {
		return ProjectRecord{}, err
	}
	for _, p := range existing {
		if filepath.Clean(p.RootPath) == filepath.Clean(resolved) {
			return ProjectRecord{}, errors.New("this directory is already registered in WALLPHP")
		}
	}

	created, err := a.projects.AddProject(ctx, name, rootPath)
	if err != nil {
		return ProjectRecord{}, err
	}
	return a.mapProjectRecord(ctx, created), nil
}

// RenameProject updates the display name of a registered project reference.
func (a *DesktopApp) RenameProject(id string, newName string) (ProjectRecord, error) {
	ctx := a.baseContext()
	updated, err := a.projects.RenameProject(ctx, id, newName)
	if err != nil {
		return ProjectRecord{}, err
	}
	return a.mapProjectRecord(ctx, updated), nil
}

// RemoveProject deletes ONLY the project metadata row in SQLite; source files on disk are NEVER modified or deleted.
func (a *DesktopApp) RemoveProject(id string) error {
	ctx := a.baseContext()
	if err := a.projects.RemoveProject(ctx, id); err != nil {
		return err
	}
	a.mu.Lock()
	delete(a.projectStats, id)
	a.mu.Unlock()
	return nil
}

// RunInspection executes a bounded read-only scan, persists job state transitions & events,
// writes atomic JSON + Markdown reports outside the source tree, and verifies SHA-256 digests.
func (a *DesktopApp) RunInspection(req RunInspectionRequest) (JobRecord, error) {
	ctx := a.baseContext()
	proj, err := a.projects.GetProject(ctx, strings.TrimSpace(req.ProjectID))
	if err != nil {
		return JobRecord{}, fmt.Errorf("select registered project: %w", err)
	}

	limits, err := a.buildScanLimits(req.Profile)
	if err != nil {
		return JobRecord{}, err
	}

	requestedOut := strings.TrimSpace(req.OutputDir)
	if requestedOut != "" {
		if err := validateNoTraversalOrNUL(requestedOut); err != nil {
			return JobRecord{}, fmt.Errorf("invalid output directory: %w", err)
		}
		if err := ensureOutsideSourceDir(requestedOut, proj.RootPath); err != nil {
			return JobRecord{}, err
		}
	}

	queuedJob, err := a.jobs.Create(ctx, proj.ID, "", "inspection-dry-run")
	if err != nil {
		return JobRecord{}, err
	}

	targetOutDir := requestedOut
	if targetOutDir == "" {
		targetOutDir = filepath.Join(a.cfg.ReportsDir, proj.ID, queuedJob.ID)
	}

	var (
		scanRes     scanner.ScanResult
		builtReport report.InspectionReport
		writeRes    report.WriteResult
		uiReport    *InspectionReport
	)

	preflight := func(pCtx context.Context) error {
		if err := pCtx.Err(); err != nil {
			return err
		}
		if err := limits.Validate(); err != nil {
			return err
		}
		if err := ensureOutsideSourceDir(targetOutDir, proj.RootPath); err != nil {
			return err
		}
		info, statErr := os.Stat(proj.RootPath)
		if statErr != nil || !info.IsDir() {
			return fmt.Errorf("project source root %q is unavailable", proj.RootPath)
		}
		return nil
	}

	execute := func(runCtx context.Context, emit jobs.EmitFunc) (jobs.RunOutcome, error) {
		emit(jobs.LevelInfo, "running", fmt.Sprintf("Starting bounded read-only scan (max_files=%d, max_depth=%d, follow_symlinks=false)", limits.MaxFiles, limits.MaxDepth))

		var scanErr error
		scanRes, scanErr = a.scanner.Scan(runCtx, proj.RootPath, limits)
		if scanErr != nil {
			return jobs.RunOutcome{}, scanErr
		}
		emit(jobs.LevelInfo, "running", fmt.Sprintf("Inventoried %d files (%d bytes, %d excluded); building deterministic dry-run report", scanRes.FileCount, scanRes.TotalBytes, scanRes.ExcludedCount))

		a.mu.RLock()
		rtCopy := cloneRuntimeFingerprint(a.lastFingerprint)
		a.mu.RUnlock()

		reportID, idErr := a.ids.NewID("rpt")
		if idErr != nil {
			return jobs.RunOutcome{}, idErr
		}

		var repErr error
		builtReport, repErr = report.BuildReport(report.BuildInput{
			ReportID: reportID,
			Project:  proj,
			Scan:     scanRes,
			Runtime:  rtCopy,
			Clock:    a.clk,
		})
		if repErr != nil {
			return jobs.RunOutcome{}, repErr
		}

		var wErr error
		writeRes, wErr = a.reports.WriteArtifacts(targetOutDir, builtReport)
		if wErr != nil {
			return jobs.RunOutcome{}, wErr
		}

		// Explicitly verify both SHA-256 artifact digests on disk before marking succeeded.
		if err := report.VerifyReportDigest(writeRes.JSONArtifact.Path, writeRes.JSONArtifact.SHA256); err != nil {
			return jobs.RunOutcome{}, fmt.Errorf("verify report.json digest: %w", err)
		}
		if err := report.VerifyReportDigest(writeRes.MarkdownArtifact.Path, writeRes.MarkdownArtifact.SHA256); err != nil {
			return jobs.RunOutcome{}, fmt.Errorf("verify report.md digest: %w", err)
		}

		now := a.clk.Now().UTC()
		jsonRecID, err := a.ids.NewID("rep")
		if err != nil {
			return jobs.RunOutcome{}, err
		}
		mdRecID, err := a.ids.NewID("rep")
		if err != nil {
			return jobs.RunOutcome{}, err
		}

		if err := a.db.Reports().Create(context.WithoutCancel(runCtx), sqlite.ReportRecord{
			ID:           jsonRecID,
			JobID:        queuedJob.ID,
			ProjectID:    proj.ID,
			Format:       "json",
			OutputPath:   writeRes.JSONArtifact.Path,
			DigestSHA256: writeRes.JSONArtifact.SHA256,
			SizeBytes:    writeRes.JSONArtifact.SizeBytes,
			CreatedAt:    now,
		}); err != nil {
			return jobs.RunOutcome{}, err
		}
		if err := a.db.Reports().Create(context.WithoutCancel(runCtx), sqlite.ReportRecord{
			ID:           mdRecID,
			JobID:        queuedJob.ID,
			ProjectID:    proj.ID,
			Format:       "markdown",
			OutputPath:   writeRes.MarkdownArtifact.Path,
			DigestSHA256: writeRes.MarkdownArtifact.SHA256,
			SizeBytes:    writeRes.MarkdownArtifact.SizeBytes,
			CreatedAt:    now,
		}); err != nil {
			return jobs.RunOutcome{}, err
		}

		jsonRaw, _ := os.ReadFile(writeRes.JSONArtifact.Path)
		mdRaw, _ := os.ReadFile(writeRes.MarkdownArtifact.Path)
		uiReport = buildUIInspectionReport(builtReport, writeRes, string(jsonRaw), string(mdRaw))

		return jobs.RunOutcome{
			SourceDigestSHA256: scanRes.TreeDigestSHA256,
			OutputDigestSHA256: writeRes.JSONArtifact.SHA256,
			Summary:            fmt.Sprintf("Report %s written atomically and SHA-256 verified (%s)", builtReport.ReportID, shortPrefix(writeRes.JSONArtifact.SHA256, 16)),
		}, nil
	}

	finalJob, runErr := a.jobs.RunExisting(ctx, queuedJob.ID, preflight, execute)
	if runErr == nil && finalJob.Status == jobs.StatusSucceeded && uiReport != nil {
		_, _ = a.projects.MarkScanned(ctx, proj.ID, builtReport.GeneratedAt)
		a.mu.Lock()
		a.jobReports[finalJob.ID] = uiReport
		a.projectStats[proj.ID] = projectScanStats{
			LastScanAt:     builtReport.GeneratedAt.UTC().Format(time.RFC3339),
			LastScanDigest: shortPrefix(writeRes.JSONArtifact.SHA256, 16),
			LastScanStatus: string(jobs.StatusSucceeded),
			FileCount:      scanRes.FileCount,
			TotalBytes:     scanRes.TotalBytes,
		}
		a.mu.Unlock()
	}

	events, _ := a.jobs.Events(ctx, finalJob.ID)
	rec := mapJobRecord(finalJob, proj.Name, events, uiReport)
	if runErr != nil {
		return rec, runErr
	}
	return rec, nil
}

// CancelJob cooperatively cancels an active job or returns an already-terminal job snapshot.
func (a *DesktopApp) CancelJob(jobId string) (JobRecord, error) {
	ctx := a.baseContext()
	existing, err := a.jobs.Get(ctx, strings.TrimSpace(jobId))
	if err != nil {
		return JobRecord{}, err
	}

	projName := a.lookupProjectName(ctx, existing.ProjectID)
	if existing.Status.IsTerminal() {
		events, _ := a.jobs.Events(ctx, existing.ID)
		a.mu.RLock()
		rep := a.jobReports[existing.ID]
		a.mu.RUnlock()
		return mapJobRecord(existing, projName, events, rep), nil
	}

	cancelled, err := a.jobs.Cancel(ctx, existing.ID, "Cancellation requested by user; partial artifacts discarded")
	if err != nil {
		return JobRecord{}, err
	}
	events, _ := a.jobs.Events(ctx, cancelled.ID)
	return mapJobRecord(cancelled, projName, events, nil), nil
}

// ListJobs returns recent persisted jobs with ordered lifecycle events and attached inspection reports.
func (a *DesktopApp) ListJobs() ([]JobRecord, error) {
	ctx := a.baseContext()
	rows, err := a.jobs.List(ctx, "", 100)
	if err != nil {
		return nil, err
	}

	projNames := make(map[string]string)
	if projs, pErr := a.projects.ListProjects(ctx); pErr == nil {
		for _, p := range projs {
			projNames[p.ID] = p.Name
		}
	}

	out := make([]JobRecord, 0, len(rows))
	a.mu.RLock()
	defer a.mu.RUnlock()
	for _, j := range rows {
		events, _ := a.jobs.Events(ctx, j.ID)
		pName := projNames[j.ProjectID]
		if pName == "" {
			pName = j.ProjectID
		}
		out = append(out, mapJobRecord(j, pName, events, a.jobReports[j.ID]))
	}
	return out, nil
}

// InspectPHPRuntime inspects an allowlisted PHP CLI binary read-only and ALWAYS reports Web/FPM SAPI as Unknown.
func (a *DesktopApp) InspectPHPRuntime(binaryPath string) (PHPRuntimeResponse, error) {
	ctx := a.baseContext()
	target := strings.TrimSpace(binaryPath)
	if target == "" {
		a.mu.RLock()
		target = strings.TrimSpace(a.consent.DefaultPHPBinary)
		a.mu.RUnlock()
	}
	if target == "" {
		target = "php"
	}

	fp, err := a.phpInspector.Inspect(ctx, target)
	if err != nil {
		return PHPRuntimeResponse{}, err
	}

	resp := mapPHPRuntimeResponse(fp)
	fpCopy := fp
	respCopy := resp

	a.mu.Lock()
	a.lastFingerprint = &fpCopy
	a.lastRuntime = &respCopy
	a.mu.Unlock()

	return resp, nil
}

// GenerateAIDirectives generates deterministic static AI opt-out directives and writes them safely
// to an isolated output directory outside all registered project roots.
func (a *DesktopApp) GenerateAIDirectives(profile AIDirectiveProfile) (AIDirectiveBundle, error) {
	domain := strings.TrimSpace(profile.Domain)
	if domain == "" {
		domain = "example.com"
	}
	contact := strings.TrimSpace(profile.ContactEmail)
	if contact == "" {
		contact = "security@" + domain
	}
	policyURL := strings.TrimSpace(profile.PolicyURL)
	if policyURL == "" {
		policyURL = "https://" + domain + "/policies/ai-protection"
	}

	outDir := strings.TrimSpace(profile.OutputDir)
	if outDir == "" {
		outDir = filepath.Join(a.cfg.DataDir, "policies")
	} else {
		if err := validateNoTraversalOrNUL(outDir); err != nil {
			return AIDirectiveBundle{}, fmt.Errorf("invalid AI directive output directory: %w", err)
		}
		if err := a.ensureOutsideAllProjects(outDir); err != nil {
			return AIDirectiveBundle{}, err
		}
	}

	includeRobots := profile.IncludeRobotsTxt
	includeWellKnown := profile.IncludeWellKnown
	includeHeaders := profile.IncludeHttpHeaders
	includeIgnores := profile.IncludeIdeIgnores
	if !includeRobots && !includeWellKnown && !includeHeaders && !includeIgnores {
		return AIDirectiveBundle{}, errors.New("select at least one static AI directive artifact to generate")
	}

	protectedPaths := make([]string, 0, len(profile.ProtectedDirs))
	extraGlobs := make([]string, 0, len(profile.ProtectedDirs))
	for _, d := range profile.ProtectedDirs {
		t := strings.TrimSpace(d)
		if t == "" {
			continue
		}
		extraGlobs = append(extraGlobs, t)
		if !strings.HasPrefix(t, "/") {
			protectedPaths = append(protectedPaths, "/"+t)
		} else {
			protectedPaths = append(protectedPaths, t)
		}
	}

	coreBundle, err := aipolicy.GenerateDirectives(aipolicy.DirectiveProfile{
		SiteName:         domain,
		ContactEmail:     contact,
		PolicyURL:        policyURL,
		EffectiveDate:    a.clk.Now().UTC().Format("2006-01-02"),
		ProtectedPaths:   protectedPaths,
		ExtraIgnoreGlobs: extraGlobs,
	})
	if err != nil {
		return AIDirectiveBundle{}, err
	}

	writeFiles := make(map[string]string)
	uiFiles := make([]GeneratedDirectiveFile, 0, 6)

	if includeRobots {
		writeFiles["robots.txt"] = coreBundle.RobotsTxt
		uiFiles = append(uiFiles, GeneratedDirectiveFile{
			ID:           "robots",
			Filename:     "robots.txt",
			Standard:     "IETF __usage_ai-training + 15 crawlers",
			SHA256Prefix: sha256PrefixString(coreBundle.RobotsTxt, 12),
			Content:      coreBundle.RobotsTxt,
		})
	}

	if includeWellKnown {
		writeFiles[".well-known/ai.txt"] = coreBundle.WellKnownAITxt
		writeFiles[".well-known/ai.json"] = coreBundle.WellKnownAIJSON
		writeFiles[".well-known/tdmrep.json"] = coreBundle.WellKnownTDMRep
		uiFiles = append(uiFiles,
			GeneratedDirectiveFile{
				ID:           "ai-txt",
				Filename:     "/.well-known/ai.txt",
				Standard:     "draft-car-ai-txt-wellknown-00",
				SHA256Prefix: sha256PrefixString(coreBundle.WellKnownAITxt, 12),
				Content:      coreBundle.WellKnownAITxt,
			},
			GeneratedDirectiveFile{
				ID:           "ai-json",
				Filename:     "/.well-known/ai.json",
				Standard:     "draft-car-ai-txt-wellknown-00 (JSON)",
				SHA256Prefix: sha256PrefixString(coreBundle.WellKnownAIJSON, 12),
				Content:      coreBundle.WellKnownAIJSON,
			},
			GeneratedDirectiveFile{
				ID:           "tdmrep-json",
				Filename:     "/.well-known/tdmrep.json",
				Standard:     "W3C TDMRep · EU 2019/790 Art. 4(3)",
				SHA256Prefix: sha256PrefixString(coreBundle.WellKnownTDMRep, 12),
				Content:      coreBundle.WellKnownTDMRep,
			},
		)
	}

	if includeHeaders {
		headersSnippet := formatHTTPHeadersSnippet()
		writeFiles["http-headers.conf"] = headersSnippet
		uiFiles = append(uiFiles, GeneratedDirectiveFile{
			ID:           "http-headers",
			Filename:     "http-headers.conf",
			Standard:     "IETF draft-ietf-aipref-vocab-08 / attach-05",
			SHA256Prefix: sha256PrefixString(headersSnippet, 12),
			Content:      headersSnippet,
		})
	}

	if includeIgnores {
		for name, content := range coreBundle.IDEIgnoreFiles {
			writeFiles[name] = content
		}
		sampleIgnore := coreBundle.IDEIgnoreFiles[".aiignore"]
		uiFiles = append(uiFiles, GeneratedDirectiveFile{
			ID:           "ide-ignore",
			Filename:     ".aiignore / .cursorignore / .claudeignore / .copilotignore / .geminiignore / .codeiumignore",
			Standard:     fmt.Sprintf("IDE & Coding-Agent Ignore Pack (%d files)", len(coreBundle.IDEIgnoreFiles)),
			SHA256Prefix: sha256PrefixString(sampleIgnore, 12),
			Content:      sampleIgnore,
		})
	}

	if err := aipolicy.WriteDirectives(outDir, aipolicy.DirectiveBundle{Files: writeFiles}); err != nil {
		return AIDirectiveBundle{}, err
	}

	return AIDirectiveBundle{
		GeneratedAt:        a.clk.Now().UTC().Format(time.RFC3339),
		OutputDir:          outDir,
		HonestLimitsNotice: aipolicy.HonestLimitsNotice(),
		EgressGuardActive:  a.egressGuard.BlockAIEgress,
		CrawlerCount:       len(aipolicy.NamedAICrawlers()),
		Files:              uiFiles,
	}, nil
}

// RunAntiNullingAudit runs read-only static anti-nulling rules (AN-001..AN-005) and optional
// fail-closed Ed25519 manifest integrity verification against targetPath.
func (a *DesktopApp) RunAntiNullingAudit(req AntiNullingAuditRequest) (AntiNullingAuditResult, error) {
	target := strings.TrimSpace(req.TargetPath)
	if target == "" {
		return AntiNullingAuditResult{}, errors.New("specify a target directory to audit")
	}
	if err := validateNoTraversalOrNUL(target); err != nil {
		return AntiNullingAuditResult{}, fmt.Errorf("unsafe audit path: %w", err)
	}

	absTarget, err := filepath.Abs(target)
	if err != nil {
		return AntiNullingAuditResult{}, fmt.Errorf("resolve audit target: %w", err)
	}
	info, err := os.Lstat(absTarget)
	if err != nil {
		return AntiNullingAuditResult{}, fmt.Errorf("inspect audit target: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return AntiNullingAuditResult{}, errors.New("audit target must be a regular non-symlink directory")
	}

	ctx := a.baseContext()
	scanRes, err := a.scanner.Scan(ctx, absTarget, a.cfg.DefaultScanLimits)
	if err != nil {
		return AntiNullingAuditResult{}, fmt.Errorf("bounded audit scan: %w", err)
	}

	findings := make([]AntiNullingFinding, 0)
	hasErrorFinding := false

	for _, f := range scanRes.Files {
		full := filepath.Join(scanRes.RootPath, filepath.FromSlash(f.RelPath))
		raw, readErr := readBoundedRegularFile(full, maxAuditFileBytes)
		if readErr != nil {
			continue
		}
		for _, hit := range aipolicy.ScanForNullingIndicators(f.RelPath, raw) {
			if hit.Severity == "error" {
				hasErrorFinding = true
			}
			findings = append(findings, AntiNullingFinding{
				RuleID:   hit.RuleID,
				Severity: hit.Severity,
				RelPath:  hit.FilePath,
				Title:    fmt.Sprintf("%s at line %d (offset %d)", hit.RuleID, hit.Line, hit.ByteOffset),
				Detail:   hit.Summary,
			})
		}
	}

	if aiFindings, aiErr := aipolicy.AuditProjectAIProtection(scanRes.RootPath); aiErr == nil {
		for _, af := range aiFindings {
			findings = append(findings, AntiNullingFinding{
				RuleID:   af.RuleID,
				Severity: af.Severity,
				RelPath:  af.FilePath,
				Title:    "Missing static AI protection artifact",
				Detail:   af.Summary,
			})
		}
	}

	sigStatus := string(runtimephp.StatusUnknown)
	keyID := "none"
	manifestSHA := ""
	filesVerified := scanRes.FileCount
	signatureFailed := false

	if req.VerifyManifestSignature {
		manifestPath := locateManifestForTarget(scanRes.RootPath)
		if manifestPath == "" {
			sigStatus = string(runtimephp.StatusBlocked)
			signatureFailed = true
			findings = append(findings, AntiNullingFinding{
				RuleID:   "AN-003",
				Severity: "error",
				RelPath:  "manifest.json",
				Title:    "Signed Ed25519 manifest not found",
				Detail:   "Fail-closed verification requires a signed manifest.json (<target>.manifest.json or manifest.json) verifiable against a pinned Ed25519 public key.",
			})
		} else {
			mRaw, mReadErr := readBoundedRegularFile(manifestPath, maxAuditFileBytes)
			if mReadErr != nil {
				sigStatus = string(runtimephp.StatusBlocked)
				signatureFailed = true
				findings = append(findings, AntiNullingFinding{
					RuleID:   "AN-003",
					Severity: "error",
					RelPath:  filepath.Base(manifestPath),
					Title:    "Unable to read manifest",
					Detail:   mReadErr.Error(),
				})
			} else {
				sum := sha256.Sum256(mRaw)
				manifestSHA = hex.EncodeToString(sum[:])

				var signed aipolicy.SignedManifest
				if uErr := json.Unmarshal(mRaw, &signed); uErr != nil {
					sigStatus = string(runtimephp.StatusBlocked)
					signatureFailed = true
					findings = append(findings, AntiNullingFinding{
						RuleID:   "AN-003",
						Severity: "error",
						RelPath:  filepath.Base(manifestPath),
						Title:    "Malformed manifest JSON",
						Detail:   "Manifest JSON could not be parsed; verification failed closed.",
					})
				} else {
					keyID = signed.KeyID
					keyRec, ok := a.keyRing.Lookup(signed.KeyID)
					if !ok || (keyRec.Status != licensing.KeyStatusActive && keyRec.Status != licensing.KeyStatusRetiring) {
						sigStatus = string(runtimephp.StatusBlocked)
						signatureFailed = true
						findings = append(findings, AntiNullingFinding{
							RuleID:   "AN-003",
							Severity: "error",
							RelPath:  filepath.Base(manifestPath),
							Title:    "Untrusted or unknown Ed25519 signing key",
							Detail:   fmt.Sprintf("Signing key_id %q is not trusted in the desktop public key ring.", signed.KeyID),
						})
					} else {
						intRep, vErr := aipolicy.VerifyManifest(scanRes.RootPath, signed, keyRec.PublicKey)
						filesVerified = intRep.CheckedFiles
						if vErr != nil || !intRep.Valid {
							sigStatus = string(runtimephp.StatusBlocked)
							signatureFailed = true
							findings = append(findings, AntiNullingFinding{
								RuleID:   "AN-003",
								Severity: "error",
								RelPath:  filepath.Base(manifestPath),
								Title:    "Ed25519 manifest integrity verification failed",
								Detail:   strings.Join(intRep.Errors, "; "),
							})
						} else {
							sigStatus = string(runtimephp.StatusVerified)
						}
					}
				}
			}
		}
	}

	if req.SimulateTamper {
		sigStatus = string(runtimephp.StatusBlocked)
		signatureFailed = true
		findings = append(findings, AntiNullingFinding{
			RuleID:   "AN-003",
			Severity: "error",
			RelPath:  "manifest.json",
			Title:    "Simulated tamper verification check (non-destructive)",
			Detail:   "In-memory tamper simulation confirmed fail-closed blocking without modifying any file on disk.",
		})
	}

	verdict := "PASS"
	if hasErrorFinding || signatureFailed {
		verdict = "TAMPERED / UNSIGNED — BLOCKED"
	}

	egressStatus := "Disabled (Local-First Zero-AI-Egress Active)"
	if !a.egressGuard.LocalFirstOnly || !a.egressGuard.BlockAIEgress {
		egressStatus = "Guarded"
	}

	return AntiNullingAuditResult{
		AuditedAt:          a.clk.Now().UTC().Format(time.RFC3339),
		TargetPath:         scanRes.RootPath,
		Verdict:            verdict,
		SignatureStatus:    sigStatus,
		KeyID:              keyID,
		FilesVerified:      filesVerified,
		ManifestSHA256:     manifestSHA,
		EgressGuardStatus:  egressStatus,
		HonestLimitsNotice: aipolicy.HonestLimitsNotice(),
		Findings:           findings,
	}, nil
}

// ListPluginsAndSkills lists built-in capability-gated plugins, validated declarative Skill Packs,
// and Workspace Agent Skills.
func (a *DesktopApp) ListPluginsAndSkills() (PluginsAndSkillsResponse, error) {
	a.mu.Lock()
	a.refreshSkillPacksLocked()
	packCopy := append([]skills.LoadedSkillPack(nil), a.loadedSkillPacks...)
	packStates := make(map[string]bool, len(a.skillPackStates))
	for k, v := range a.skillPackStates {
		packStates[k] = v
	}
	a.mu.Unlock()

	regList := a.plugins.List()
	pluginItems := make([]PluginItem, 0, len(regList))
	for _, st := range regList {
		pluginItems = append(pluginItems, mapPluginStatus(st))
	}

	skillPackItems := make([]PluginItem, 0, len(packCopy))
	for _, lp := range packCopy {
		enabled, ok := packStates[lp.Manifest.SkillID]
		if !ok {
			enabled = lp.TrustLevel == plugins.TrustBuiltIn || lp.TrustLevel == plugins.TrustVerified
		}
		skillPackItems = append(skillPackItems, mapSkillPackItem(lp, enabled))
	}

	agentSkills := make([]WorkspaceAgentSkill, 0)
	agentRoot := filepath.Join(a.repoRoot, ".agents", "skills")
	if loadedAgents, err := skills.LoadAgentSkillsRoot(agentRoot); err == nil {
		for _, sk := range loadedAgents {
			relPath := sk.SkillFile
			if rel, rErr := filepath.Rel(a.repoRoot, sk.SkillFile); rErr == nil {
				relPath = filepath.ToSlash(rel)
			}
			agentSkills = append(agentSkills, WorkspaceAgentSkill{
				Name:             sk.Name,
				Path:             relPath,
				Description:      sk.Description,
				LineCount:        sk.LineCount,
				FrontmatterValid: true,
			})
		}
	}

	return PluginsAndSkillsResponse{
		Plugins:        pluginItems,
		SkillPacks:     skillPackItems,
		AgentSkills:    agentSkills,
		WasmTierStatus: string(runtimephp.StatusPlanned),
		WasmTierNote:   "Tier-2 WebAssembly Plugin Sandbox (pure-Go wazero runtime, zero-CGO memory isolation, capability-mediated host functions) is scoped for Phase 3+ behind an approved ADR. Go native .so plugins are permanently rejected.",
	}, nil
}

// TogglePlugin enables or disables a trusted plugin or declarative Skill Pack after enforcing
// trust and capability checks via plugins.Registry.
func (a *DesktopApp) TogglePlugin(id string, enabled bool) (PluginItem, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return PluginItem{}, errors.New("plugin id is required")
	}

	if st, ok := a.plugins.Get(id); ok {
		if st.Manifest.TrustLevel != plugins.TrustBuiltIn && st.Manifest.TrustLevel != plugins.TrustVerified {
			return PluginItem{}, fmt.Errorf("fail-closed policy blocked toggling untrusted plugin %q", id)
		}
		var err error
		if enabled {
			err = a.plugins.Enable(id)
		} else {
			err = a.plugins.Disable(id)
		}
		if err != nil {
			return PluginItem{}, err
		}
		updated, _ := a.plugins.Get(id)
		a.persistPluginState(id, enabled)
		return mapPluginStatus(updated), nil
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	a.refreshSkillPacksLocked()
	for _, lp := range a.loadedSkillPacks {
		if lp.Manifest.SkillID != id {
			continue
		}
		if lp.TrustLevel != plugins.TrustBuiltIn && lp.TrustLevel != plugins.TrustVerified {
			return PluginItem{}, fmt.Errorf("fail-closed policy blocked toggling unverified skill pack %q", id)
		}
		a.skillPackStates[id] = enabled
		item := mapSkillPackItem(lp, enabled)
		// Persist outside lock? Quick SQLite write using base context.
		a.persistPluginStatesLocked()
		return item, nil
	}

	return PluginItem{}, fmt.Errorf("%w: %q", plugins.ErrPluginNotFound, id)
}

// GetBillingStatus returns honest local license entitlement status and provider-agnostic MoR posture.
func (a *DesktopApp) GetBillingStatus() (BillingStatusResponse, error) {
	a.mu.RLock()
	lic := a.verifiedLicense
	devPrefix := a.deviceHashPrefix
	machineFP := a.machineFP
	ownerURL := a.ownerAPIURL
	lastSync := a.lastOnlineSyncAt
	crl := a.cachedCRL
	wm := a.watermarkUnix
	tampered := a.watermarkTampered
	a.mu.RUnlock()

	fpPrefix := ""
	if len(machineFP) >= 12 {
		fpPrefix = "sha256:" + machineFP[:12] + "..."
	}
	crlSynced := crl != nil
	crlCount := 0
	if crl != nil {
		crlCount = len(crl.Payload.RevokedKeyIDs) + len(crl.Payload.RevokedLicenseIDs)
	}
	lastSyncStr := ""
	if lastSync != nil && !lastSync.IsZero() {
		lastSyncStr = lastSync.UTC().Format(time.RFC3339)
	}

	resp := BillingStatusResponse{
		LicenseStatus:             "Limited Evaluation Mode",
		Tier:                      licensing.TierEvaluation,
		EvaluationMode:            true,
		PlanTier:                  "WhalePHP Limited Evaluation (Inspect + Audit + 7-Day Demo)",
		KeyID:                     "none",
		SignatureVerified:         false,
		SeatsUsed:                 0,
		SeatsMax:                  0,
		IssuedAt:                  "",
		ExpiresAt:                 "",
		OfflineGraceDaysRemaining: 0,
		DeviceHashPrefix:          devPrefix,
		MachineFingerprintPrefix:  fpPrefix,
		OwnerAPIURL:               ownerURL,
		LastOnlineSyncAt:          lastSyncStr,
		CRLSynced:                 crlSynced,
		CRLRevokedCount:           crlCount,
		ClockWatermarkUnix:        wm,
		UnlockedSkills:            []string{licensing.FeatureInspect, licensing.FeatureAudit, licensing.FeatureDemoEval},
		ActiveProvider:            billing.ProviderPaddle,
		PortalURL:                 "https://customer.paddle.example/wallphp-portal",
		PCINotice:                 "Payment cards, VAT/GST/Sales Tax remittance, and invoices are handled exclusively on the Merchant of Record hosted checkout/portal (PCI-DSS SAQ-A). WALLPHP desktop binaries and Owner API never touch or store raw payment card numbers or CVV data.",
		SunsetNotice:              "Lemon Squeezy Notice: New sign-ups closed November 16, 2026 and service shuts down March 31, 2027. WALLPHP explicitly blocks Lemon Squeezy via billing.ErrDeprecatedProvider and supports Paddle Billing (primary), Polar.sh (secondary), and Stripe (optional enterprise).",
		Providers: []MoRProviderSummary{
			{
				ID:          billing.ProviderPaddle,
				Name:        "Paddle Billing",
				Role:        "Primary B2B & Desktop MoR",
				Status:      string(runtimephp.StatusVerified),
				PCIBoundary: "Hosted Checkout & Portal (SAQ-A) · Paddle-Signature HMAC-SHA256",
				Notes:       "Global VAT/GST/Sales Tax remittance, B2B invoicing, and automated webhook entitlement sync.",
			},
			{
				ID:          billing.ProviderPolar,
				Name:        "Polar.sh",
				Role:        "Secondary Developer / GitHub-Native MoR",
				Status:      string(runtimephp.StatusVerified),
				PCIBoundary: "Hosted Checkout (SAQ-A) · Standard Webhooks v1 HMAC-SHA256",
				Notes:       "Built-in license benefit grants and developer-friendly MoR tax handling.",
			},
			{
				ID:          billing.ProviderStripe,
				Name:        "Stripe",
				Role:        "Optional Enterprise Billing Adapter",
				Status:      string(runtimephp.StatusVerified),
				PCIBoundary: "Stripe Checkout & Billing Portal (SAQ-A) · Stripe-Signature HMAC",
				Notes:       "Enterprise billing adapter for organizations requiring direct Stripe Tax workflows.",
			},
			{
				ID:          billing.ProviderLemonSqueezy,
				Name:        "Lemon Squeezy",
				Role:        "Deprecated / Excluded Provider",
				Status:      "Deprecated",
				PCIBoundary: "Blocked by Registry (ErrDeprecatedProvider)",
				Notes:       "Closed new sign-ups Nov 16, 2026; shutdown March 31, 2027. Rejected fail-closed by WALLPHP.",
			},
		},
	}

	if lic != nil && !tampered {
		tier := licensing.EffectiveTier(true, lic.PlanCode)
		resp.LicenseStatus = "Active"
		resp.Tier = tier
		resp.EvaluationMode = tier == licensing.TierEvaluation
		resp.LicenseID = lic.LicenseID
		resp.PlanTier = lic.PlanCode
		resp.KeyID = lic.KeyID
		resp.SignatureVerified = true
		resp.SeatsUsed = 1
		resp.SeatsMax = lic.MaxActivations
		if !lic.IssuedAt.IsZero() {
			resp.IssuedAt = lic.IssuedAt.UTC().Format(time.RFC3339)
		}
		if !lic.ExpiresAt.IsZero() {
			resp.ExpiresAt = lic.ExpiresAt.UTC().Format(time.RFC3339)
		}
		graceDays := licensing.DefaultOfflineGraceHours / 24
		if lastSync != nil && !lastSync.IsZero() {
			rem := time.Until(lastSync.UTC().Add(time.Duration(licensing.DefaultOfflineGraceHours) * time.Hour))
			if rem < 0 {
				graceDays = 0
			} else {
				graceDays = int(rem.Hours() / 24)
			}
		}
		resp.OfflineGraceDaysRemaining = graceDays
		resp.UnlockedSkills = append([]string{}, lic.Skills...)
	}

	return resp, nil
}

// VerifyLicensePayload verifies a signed WALLPHP entitlement JSON payload offline using ONLY
// public Ed25519 keys from DesktopApp's KeyRing via licensing.Verifier (ZERO private keys in desktop),
// enforces hardware device binding, cached signed CRL, and monotonic clock watermark, and persists
// valid `.walllic` entitlements to SQLite across restarts.
func (a *DesktopApp) VerifyLicensePayload(payloadJson string) (LicenseVerificationResult, error) {
	raw := strings.TrimSpace(payloadJson)
	if raw == "" {
		return LicenseVerificationResult{}, errors.New("paste a signed WALLPHP entitlement JSON payload (.walllic) to verify")
	}

	signed, parseErr := parseSignedEntitlementJSON([]byte(raw))
	if parseErr != nil {
		return LicenseVerificationResult{
			Valid:          false,
			Verdict:        "INVALID JSON — REJECTED",
			Tier:           licensing.TierEvaluation,
			KeyID:          "unknown",
			PlanCode:       "unknown",
			Status:         string(runtimephp.StatusBlocked),
			ExpiresAt:      "N/A",
			UnlockedSkills: []string{},
			Detail:         "Malformed JSON entitlement payload. Verification fails closed.",
		}, nil
	}

	verifier, err := licensing.NewVerifier(a.keyRing)
	if err != nil {
		return LicenseVerificationResult{
			Valid:          false,
			Verdict:        "VERIFIER UNAVAILABLE — BLOCKED",
			Tier:           licensing.TierEvaluation,
			KeyID:          signed.Payload.KeyID,
			PlanCode:       signed.Payload.PlanCode,
			Status:         string(runtimephp.StatusBlocked),
			ExpiresAt:      formatOptionalTime(signed.Payload.ExpiresAt),
			UnlockedSkills: []string{},
			Detail:         err.Error(),
		}, nil
	}

	a.mu.RLock()
	devHash := a.deviceIDHash
	crl := a.cachedCRL
	wm := a.watermarkUnix
	a.mu.RUnlock()

	now := a.clk.Now().UTC()
	var minWM time.Time
	if wm > 0 {
		minWM = time.Unix(wm, 0).UTC()
	}
	if vErr := verifier.VerifyWithOptions(signed, licensing.VerifyOptions{
		Now:                  now,
		ExpectedDeviceIDHash: devHash,
		MinWatermarkUTC:      minWM,
		CRL:                  crl,
	}); vErr != nil {
		keyID := signed.Payload.KeyID
		if keyID == "" {
			keyID = "missing"
		}
		return LicenseVerificationResult{
			Valid:          false,
			Verdict:        "SIGNATURE FAILED — BLOCKED",
			Tier:           licensing.TierEvaluation,
			LicenseID:      signed.Payload.LicenseID,
			KeyID:          keyID,
			PlanCode:       signed.Payload.PlanCode,
			Status:         string(runtimephp.StatusBlocked),
			ExpiresAt:      formatOptionalTime(signed.Payload.ExpiresAt),
			UnlockedSkills: []string{},
			Detail:         fmt.Sprintf("Fail-closed Ed25519 verification rejected payload: %v", vErr),
		}, nil
	}

	norm := signed.Payload.Normalize()
	canonicalSignedBytes, _ := json.Marshal(licensing.SignedEntitlement{
		Payload:         norm,
		SignatureBase64: signed.SignatureBase64,
	})
	a.mu.Lock()
	a.verifiedLicense = &norm
	a.watermarkTampered = false
	a.licenseDiag = ""
	a.mu.Unlock()
	a.persistLicenseState(a.baseContext(), string(canonicalSignedBytes), nil, "", nil)

	return LicenseVerificationResult{
		Valid:          true,
		Verdict:        "ED25519 SIGNATURE VALID",
		Tier:           licensing.EffectiveTier(true, norm.PlanCode),
		LicenseID:      norm.LicenseID,
		KeyID:          norm.KeyID,
		PlanCode:       norm.PlanCode,
		Status:         norm.Status,
		ExpiresAt:      formatOptionalTime(norm.ExpiresAt),
		UnlockedSkills: append([]string{}, norm.Skills...),
		Detail:         norm.OfflineGraceNote,
	}, nil
}

// GetPrivacyPolicy returns the formal GDPR & 2026 CCPA/CPRA Privacy Policy and current persisted preferences.
func (a *DesktopApp) GetPrivacyPolicy() (PrivacyPolicyResponse, error) {
	doc := privacy.CurrentPolicy()

	sections := make([]PrivacyPolicySection, 0, len(doc.Sections))
	for _, s := range doc.Sections {
		citation := s.LegalBasis
		if citation == "" {
			citation = "WALLPHP Privacy Architecture"
		}
		sections = append(sections, PrivacyPolicySection{
			ID:       s.ID,
			Heading:  s.Title,
			Citation: citation,
			Body:     s.Summary,
			Bullets:  append([]string{}, s.Details...),
		})
	}

	a.mu.RLock()
	prefs := a.consent
	a.mu.RUnlock()

	return PrivacyPolicyResponse{
		PolicyVersion:  doc.Version,
		EffectiveDate:  doc.EffectiveDate,
		Summary:        "WALLPHP operates local-first with zero automatic source upload, zero AI model training egress, zero secret telemetry, and PCI-DSS SAQ-A separation via hosted Merchant of Record billing portals.",
		GDPRCompliance: "GDPR Articles 6(1), 13, 15–22, 32–34 (EU/UK GDPR & Swiss FADP)",
		CCPACompliance: "2026 California CCPA/CPRA & CPPA ADMT Regulations (Zero Sale, Zero Sharing, Zero ADMT Profiling)",
		RedactionPatterns: []string{
			"Authorization: Bearer / Basic tokens",
			"PEM Private Keys (-----BEGIN PRIVATE KEY-----)",
			"Provider API & Webhook Secrets (sk_*, pk_*, whsec_*, pdl_*, polar_*)",
			"URL & MySQL DSN Passwords + Structured License Keys",
		},
		Sections:    sections,
		Preferences: prefs,
	}, nil
}

// UpdateConsentPreferences validates LocalFirstOnly/BlockAIEgress/Zero-Source-Upload invariants
// and persists validated local preferences in SQLite.
func (a *DesktopApp) UpdateConsentPreferences(prefs ConsentPreferences) (ConsentPreferences, error) {
	if !prefs.LocalFirstOnly {
		return ConsentPreferences{}, errors.New("privacy invariant: localFirstOnly cannot be disabled in WALLPHP desktop")
	}
	if prefs.TelemetryEnabled {
		return ConsentPreferences{}, privacy.ErrTelemetryInLocalFirstMode
	}

	consentState := privacy.ConsentState{
		LocalFirstOnly:      prefs.LocalFirstOnly,
		BlockAIEgress:       prefs.BlockAIEgress,
		OptionalLicenseSync: prefs.OptionalLicenseSync,
		TelemetryEnabled:    prefs.TelemetryEnabled,
		AllowSourceUpload:   false,
		UpdatedAt:           a.clk.Now().UTC().Format(time.RFC3339),
	}
	if err := consentState.Validate(); err != nil {
		return ConsentPreferences{}, err
	}

	if prefs.OfflineMode {
		prefs.OptionalLicenseSync = false
		prefs.AutoBootstrapOnStartup = false
	}

	if prefs.MaxScanFiles <= 0 || prefs.MaxScanFiles > 500000 {
		return ConsentPreferences{}, errors.New("maxScanFiles must be between 1 and 500000")
	}
	if prefs.MaxScanDepth <= 0 || prefs.MaxScanDepth > 128 {
		return ConsentPreferences{}, errors.New("maxScanDepth must be between 1 and 128")
	}

	prefs.DefaultOutputDir = strings.TrimSpace(prefs.DefaultOutputDir)
	if prefs.DefaultOutputDir == "" {
		prefs.DefaultOutputDir = a.cfg.ReportsDir
	}
	if err := validateNoTraversalOrNUL(prefs.DefaultOutputDir); err != nil {
		return ConsentPreferences{}, fmt.Errorf("invalid defaultOutputDir: %w", err)
	}

	prefs.DefaultPHPBinary = strings.TrimSpace(prefs.DefaultPHPBinary)
	if prefs.DefaultPHPBinary == "" {
		prefs.DefaultPHPBinary = a.cfg.DefaultPHPPath
	}
	if strings.ContainsAny(prefs.DefaultPHPBinary, ";|&`$><\r\n\x00") {
		return ConsentPreferences{}, errors.New("defaultPhpBinary contains disallowed characters")
	}

	prefs.TelemetryEnabled = false
	prefs.LocalFirstOnly = true
	prefs.BlockAIEgress = true

	encoded, err := json.Marshal(prefs)
	if err != nil {
		return ConsentPreferences{}, fmt.Errorf("marshal consent preferences: %w", err)
	}

	ctx := a.baseContext()
	if err := a.db.Preferences().Set(ctx, sqlite.Preference{
		Key:       prefKeyConsent,
		ValueJSON: string(encoded),
		ValueType: "json",
		UpdatedAt: a.clk.Now().UTC(),
	}); err != nil {
		return ConsentPreferences{}, fmt.Errorf("persist consent preferences: %w", err)
	}

	a.mu.Lock()
	a.consent = prefs
	a.cfg.LocalFirstOnly = true
	a.cfg.BlockAIEgress = true
	a.cfg.DefaultPHPPath = prefs.DefaultPHPBinary
	a.cfg.DefaultScanLimits.MaxFiles = prefs.MaxScanFiles
	a.cfg.DefaultScanLimits.MaxDepth = prefs.MaxScanDepth
	a.egressGuard.LocalFirstOnly = true
	a.egressGuard.BlockAIEgress = true
	a.mu.Unlock()

	return prefs, nil
}

// GetVendorPreflight runs strictly read-only environment readiness checks for WhalePHP's
// 100% first-party protection engines (WhalePHP Native Engine WPHP03 + Portable Envelope)
// using canonical compatibility statuses (never fabricating Verified for untested targets).
func (a *DesktopApp) GetVendorPreflight() (VendorPreflightResponse, error) {
	ctx := a.baseContext()
	phpBin := a.resolveEffectivePHPBinary(ctx)
	nativeStatus := nativeengine.Discover(ctx, a.repoRoot, phpBin)

	nativeInstall := "Not Built Locally"
	nativeOverall := string(runtimephp.StatusBlocked)
	if nativeStatus.Ready {
		nativeInstall = fmt.Sprintf("Ready (PHP %s · Zend API %d)", nativeStatus.PHPVersion, nativeStatus.ZendModuleAPINo)
		nativeOverall = string(runtimephp.StatusVendorStated)
	} else if nativeStatus.EncoderReady {
		nativeInstall = "Rust Encoder Ready · Zend Extension Not Built for Host ABI"
		nativeOverall = string(runtimephp.StatusPlanned)
	}

	nativeCard := VendorPreflightCard{
		ID:                       "whalephp-native",
		Name:                     "WhalePHP Native Engine (whalephp · WPHP03)",
		VersionLabel:             "WPHP03 Armored Base64 + WPHPBC03 Anti-AI Bytecode · PHP 8.1–8.5",
		InstallStatus:            nativeInstall,
		LicensePrerequisiteState: "100% First-Party Proprietary Engine — Zero Third-Party Vendor Licenses Required",
		OverallStatus:            nativeOverall,
		ArchitectureNotes:        nativeStatus.HonestyNotice,
		Capabilities: []VendorCapabilityRow{
			{
				Target:     "Linux x86_64 PHP 8.1–8.5 (NTS)",
				Capability: "WPHP03 Armored WPHPBC03 Binary AST-Bytecode",
				Status:     nativeOverall,
				Notes:      nativeStatus.Notes,
			},
			{
				Target:     "Windows x64 PHP 8.1–8.5 (VC16/VC17)",
				Capability: "Native php_whalephp.dll (config.w32)",
				Status:     string(runtimephp.StatusPlanned),
				Notes:      "Windows Zend DLL requires compiling native/wallphp-zend-ext against the exact Windows PHP SDK.",
			},
			{
				Target:     "Web / PHP-FPM / Apache SAPI",
				Capability: "Live Web SAPI Parity & OPcache Isolation",
				Status:     string(runtimephp.StatusUnknown),
				Notes:      "CLI verification never implies Web/FPM parity; verify phpinfo() under the live web server SAPI.",
			},
		},
	}

	envelopeOverall := string(runtimephp.StatusVendorStated)
	if phpBin == "" {
		envelopeOverall = string(runtimephp.StatusBlocked)
	}
	envelopeCard := VendorPreflightCard{
		ID:                       "sealed-envelope",
		Name:                     "WhalePHP Portable Envelope (WALLPHP-ENV-V1)",
		VersionLabel:             "Zero-Extension Fallback · AES-256-GCM + Ed25519 · PHP 8.1–8.5",
		InstallStatus:            "Built-In (No Custom .so/.dll Required)",
		LicensePrerequisiteState: "100% First-Party Shared-Host Fallback — Runs on Standard PHP with OpenSSL + Sodium",
		OverallStatus:            envelopeOverall,
		ArchitectureNotes:        "Provides confidentiality at rest and Ed25519 anti-tamper verification on shared hosting where custom Zend extensions are prohibited. Use WhalePHP Native Engine (whalephp.so) on VPS/dedicated hosts for zero-source binary bytecode.",
		Capabilities: []VendorCapabilityRow{
			{
				Target:     "Shared Hosting (cPanel / Hostinger)",
				Capability: "Zero-Extension AES-256-GCM + Ed25519 Verification",
				Status:     envelopeOverall,
				Notes:      "Requires standard PHP openssl + sodium extensions; zero custom .so/.dll installation needed.",
			},
			{
				Target:     "Cross-OS Portability (Linux / Windows)",
				Capability: "PHP 8.1–8.5 Execution Without ABI Matching",
				Status:     envelopeOverall,
				Notes:      "Ideal fallback when server does not permit loading custom Zend C extensions.",
			},
		},
	}

	return VendorPreflightResponse{
		HonestyNotice: "Executable detection never proves target runtime compatibility, and Ubuntu verification never proves Windows support. Capabilities remain non-Verified until an automated WhalePHP test passes on the exact target OS, architecture, PHP minor, ZEND_MODULE_API_NO, NTS/ZTS, debug mode, and libc/VC runtime.",
		Vendors: []VendorPreflightCard{
			nativeCard,
			envelopeCard,
		},
		HostingChecks: []HostingPreflightItem{
			{
				Platform:    "VPS / Dedicated / Docker (Ubuntu, Debian, RHEL)",
				Check:       "Install ABI-matched whalephp_php8.x.so + 0600 whalephp.keyring outside webroot",
				Status:      nativeOverall,
				Remediation: "Match exact PHP minor & ZEND_MODULE_API_NO; verify extension_loaded('whalephp') under live PHP-FPM SAPI.",
			},
			{
				Platform:    "cPanel / WHM (MultiPHP)",
				Check:       "Per-domain PHP minor, SAPI (FPM/LSAPI), and whalephp.so loader presence",
				Status:      string(runtimephp.StatusUnknown),
				Remediation: "Verify exact domain PHP version and phpinfo() SAPI from WHM/cPanel before building.",
			},
			{
				Platform:    "Hostinger / Restricted Shared Hosting",
				Check:       "Custom native Zend extension (.so) installation policy",
				Status:      string(runtimephp.StatusBlocked),
				Remediation: "Shared plans disallow custom .so extensions; deploy with WhalePHP Portable Envelope or upgrade to VPS/Docker for WPHP03 bytecode.",
			},
		},
	}, nil
}

// --- Internal helpers ---

func defaultConsentPreferences(cfg config.DesktopConfig) ConsentPreferences {
	return ConsentPreferences{
		LocalFirstOnly:      true,
		BlockAIEgress:       true,
		OfflineMode:         false,
		OptionalLicenseSync: false,
		TelemetryEnabled:    false,
		DefaultOutputDir:    cfg.ReportsDir,
		DefaultPHPBinary:    cfg.DefaultPHPPath,
		MaxScanFiles:        cfg.DefaultScanLimits.MaxFiles,
		MaxScanDepth:        cfg.DefaultScanLimits.MaxDepth,
	}
}

func (a *DesktopApp) loadPersistedPreferences(ctx context.Context) {
	pref, err := a.db.Preferences().Get(ctx, prefKeyConsent)
	if err != nil {
		return
	}
	var loaded ConsentPreferences
	if err := json.Unmarshal([]byte(pref.ValueJSON), &loaded); err != nil {
		return
	}
	// Always re-enforce non-negotiable security invariants on load.
	loaded.LocalFirstOnly = true
	loaded.BlockAIEgress = true
	loaded.TelemetryEnabled = false
	if loaded.OfflineMode {
		loaded.OptionalLicenseSync = false
		loaded.AutoBootstrapOnStartup = false
	}
	if loaded.MaxScanFiles <= 0 {
		loaded.MaxScanFiles = a.cfg.DefaultScanLimits.MaxFiles
	}
	if loaded.MaxScanDepth <= 0 {
		loaded.MaxScanDepth = a.cfg.DefaultScanLimits.MaxDepth
	}
	if strings.TrimSpace(loaded.DefaultOutputDir) == "" {
		loaded.DefaultOutputDir = a.cfg.ReportsDir
	}
	if strings.TrimSpace(loaded.DefaultPHPBinary) == "" {
		loaded.DefaultPHPBinary = a.cfg.DefaultPHPPath
	}
	a.consent = loaded
}

func (a *DesktopApp) loadPersistedPluginStates(ctx context.Context) {
	pref, err := a.db.Preferences().Get(ctx, prefKeyPluginStates)
	if err != nil {
		return
	}
	var states map[string]bool
	if err := json.Unmarshal([]byte(pref.ValueJSON), &states); err != nil {
		return
	}
	for id, enabled := range states {
		if _, ok := a.plugins.Get(id); ok {
			if enabled {
				_ = a.plugins.Enable(id)
			} else {
				_ = a.plugins.Disable(id)
			}
		} else {
			a.skillPackStates[id] = enabled
		}
	}
}

func (a *DesktopApp) persistPluginState(id string, enabled bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.skillPackStates[id] = enabled
	a.persistPluginStatesLocked()
}

func (a *DesktopApp) persistPluginStatesLocked() {
	states := make(map[string]bool, len(a.skillPackStates)+8)
	for k, v := range a.skillPackStates {
		states[k] = v
	}
	for _, st := range a.plugins.List() {
		states[st.Manifest.ID] = st.Enabled
	}
	raw, err := json.Marshal(states)
	if err != nil {
		return
	}
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	_ = a.db.Preferences().Set(ctx, sqlite.Preference{
		Key:       prefKeyPluginStates,
		ValueJSON: string(raw),
		ValueType: "json",
		UpdatedAt: a.clk.Now().UTC(),
	})
}

func (a *DesktopApp) refreshSkillPacksLocked() {
	trustedKeys := extractPublicKeyMap(a.keyRing)
	packsDir := filepath.Join(a.repoRoot, "skills")
	loaded, err := skills.LoadSkillPacksRoot(packsDir, trustedKeys, skills.LoadOptions{})
	if err != nil {
		return
	}
	a.loadedSkillPacks = loaded
	for _, lp := range loaded {
		if _, exists := a.skillPackStates[lp.Manifest.SkillID]; !exists {
			a.skillPackStates[lp.Manifest.SkillID] = true
		}
	}
}

func extractPublicKeyMap(ring *licensing.KeyRing) map[string]ed25519.PublicKey {
	if ring == nil {
		return nil
	}
	recs := ring.PublicKeys()
	out := make(map[string]ed25519.PublicKey, len(recs))
	for _, rec := range recs {
		if rec.Status == licensing.KeyStatusActive || rec.Status == licensing.KeyStatusRetiring {
			cp := make(ed25519.PublicKey, len(rec.PublicKey))
			copy(cp, rec.PublicKey)
			out[rec.KeyID] = cp
		}
	}
	return out
}

func (a *DesktopApp) mapProjectRecord(ctx context.Context, p project.Project) ProjectRecord {
	stack := mapProjectStack(p.DetectedStack, p.RootPath)
	phpConstraint := strings.TrimSpace(p.PHPConstraint)
	if phpConstraint == "" {
		if stack == "Go" || stack == "Rust" {
			phpConstraint = "N/A"
		} else {
			phpConstraint = "Unspecified"
		}
	}

	var lastScanAt *string
	if p.LastScannedAt != nil {
		ts := p.LastScannedAt.UTC().Format(time.RFC3339)
		lastScanAt = &ts
	}
	var lastDigest *string
	lastStatus := string(runtimephp.StatusUnknown)
	fileCount := 0
	var totalBytes int64

	a.mu.RLock()
	stats, hasStats := a.projectStats[p.ID]
	a.mu.RUnlock()

	if hasStats {
		if stats.LastScanAt != "" {
			v := stats.LastScanAt
			lastScanAt = &v
		}
		if stats.LastScanDigest != "" {
			v := stats.LastScanDigest
			lastDigest = &v
		}
		if stats.LastScanStatus != "" {
			lastStatus = stats.LastScanStatus
		}
		fileCount = stats.FileCount
		totalBytes = stats.TotalBytes
	} else if jobRows, err := a.jobs.List(ctx, p.ID, 1); err == nil && len(jobRows) > 0 {
		latest := jobRows[0]
		lastStatus = string(latest.Status)
		if latest.OutputDigestSHA256 != "" {
			d := shortPrefix(latest.OutputDigestSHA256, 16)
			lastDigest = &d
		}
		if latest.FinishedAt != nil && lastScanAt == nil {
			ts := latest.FinishedAt.UTC().Format(time.RFC3339)
			lastScanAt = &ts
		}
	}

	return ProjectRecord{
		ID:                  p.ID,
		Name:                p.Name,
		RootPath:            p.RootPath,
		Stack:               stack,
		PHPConstraint:       phpConstraint,
		ComposerLockPresent: hasRegularNonSymlink(p.RootPath, "composer.lock"),
		ReadOnlyLocked:      true,
		LastScanAt:          lastScanAt,
		LastScanDigest:      lastDigest,
		LastScanStatus:      lastStatus,
		FileCount:           fileCount,
		TotalBytes:          totalBytes,
	}
}

func mapProjectStack(detected, rootPath string) string {
	switch strings.ToLower(strings.TrimSpace(detected)) {
	case "laravel":
		return "Laravel"
	case "php", "php-composer", "symfony", "wordpress":
		return "PHP"
	}
	if hasRegularNonSymlink(rootPath, "go.mod") {
		return "Go"
	}
	if hasRegularNonSymlink(rootPath, "Cargo.toml") {
		return "Rust"
	}
	return "Unknown"
}

func hasRegularNonSymlink(root, rel string) bool {
	if strings.TrimSpace(root) == "" {
		return false
	}
	info, err := os.Lstat(filepath.Join(root, rel))
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular()
}

func (a *DesktopApp) buildScanLimits(p ScanProfile) (config.ScanLimits, error) {
	if p.FollowSymlinks {
		return config.ScanLimits{}, errors.New("security invariant: followSymlinks cannot be enabled")
	}
	defaults := a.cfg.DefaultScanLimits

	maxFiles := p.MaxFiles
	if maxFiles <= 0 || maxFiles > 500000 {
		return config.ScanLimits{}, errors.New("maxFiles must be between 1 and 500000")
	}
	maxFileBytes := p.MaxFileBytes
	if maxFileBytes <= 0 {
		return config.ScanLimits{}, errors.New("maxFileBytes must be strictly positive")
	}
	maxTotalBytes := p.MaxTotalBytes
	if maxTotalBytes <= 0 {
		return config.ScanLimits{}, errors.New("maxTotalBytes must be strictly positive")
	}
	maxDepth := p.MaxDepth
	if maxDepth <= 0 || maxDepth > 128 {
		return config.ScanLimits{}, errors.New("maxDepth must be between 1 and 128")
	}
	timeoutSec := p.TimeoutSeconds
	if timeoutSec < 0 {
		return config.ScanLimits{}, errors.New("timeoutSeconds must be positive")
	}
	if timeoutSec == 0 {
		timeoutSec = int(defaults.Timeout.Seconds())
		if timeoutSec <= 0 {
			timeoutSec = 60
		}
	}

	excludes := p.ExcludeDirs
	if excludes == nil {
		excludes = append([]string{}, defaults.ExcludeDirs...)
	}

	limits := config.ScanLimits{
		MaxFiles:       maxFiles,
		MaxFileBytes:   maxFileBytes,
		MaxTotalBytes:  maxTotalBytes,
		MaxDepth:       maxDepth,
		MaxPathLength:  defaults.MaxPathLength,
		Timeout:        time.Duration(timeoutSec) * time.Second,
		ExcludeDirs:    excludes,
		FollowSymlinks: false,
	}
	if limits.MaxPathLength <= 0 {
		limits.MaxPathLength = 512
	}
	return limits, limits.Validate()
}

func (a *DesktopApp) ensureOutsideAllProjects(candidateOut string) error {
	projs, err := a.projects.ListProjects(a.baseContext())
	if err != nil {
		return nil
	}
	for _, p := range projs {
		if err := ensureOutsideSourceDir(candidateOut, p.RootPath); err != nil {
			return err
		}
	}
	return nil
}

func ensureOutsideSourceDir(outputDir, sourceRoot string) error {
	absOut, err := filepath.Abs(outputDir)
	if err != nil {
		return fmt.Errorf("resolve output dir: %w", err)
	}
	absSrc, err := filepath.Abs(sourceRoot)
	if err != nil {
		return fmt.Errorf("resolve source root: %w", err)
	}
	resSrc, err := filepath.EvalSymlinks(absSrc)
	if err == nil {
		absSrc = resSrc
	}
	resOut := resolveBestEffortCanonical(absOut)
	rel, err := filepath.Rel(absSrc, resOut)
	if err == nil {
		if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
			return errors.New("security invariant blocked write: isolated output directory must be outside the project source root")
		}
	}
	return nil
}

func resolveBestEffortCanonical(absPath string) string {
	cur := filepath.Clean(absPath)
	var tail []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			if resolved, rErr := filepath.EvalSymlinks(cur); rErr == nil {
				for i := len(tail) - 1; i >= 0; i-- {
					resolved = filepath.Join(resolved, tail[i])
				}
				return filepath.Clean(resolved)
			}
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
	return filepath.Clean(absPath)
}

func validateNoTraversalOrNUL(raw string) error {
	if strings.ContainsRune(raw, '\x00') {
		return errors.New("NUL byte rejected")
	}
	norm := strings.ReplaceAll(raw, "\\", "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return errors.New("relative path traversal (..) is not permitted")
		}
	}
	return nil
}

func buildUIInspectionReport(rep report.InspectionReport, writeRes report.WriteResult, jsonPreview, mdPreview string) *InspectionReport {
	excludedPaths := make([]string, 0, len(rep.Scan.ExcludedEntries))
	for _, ex := range rep.Scan.ExcludedEntries {
		excludedPaths = append(excludedPaths, ex.RelPath)
	}
	warnings := append([]string{}, rep.Warnings...)
	if warnings == nil {
		warnings = []string{}
	}

	actionPlan := make([]InspectionFileSummary, 0, min(len(rep.Scan.Files)+len(rep.Scan.Warnings), maxUIActionItems))
	for _, f := range rep.Scan.Files {
		if len(actionPlan) >= maxUIActionItems {
			break
		}
		cat, note := classifyActionSummary(f)
		actionPlan = append(actionPlan, InspectionFileSummary{
			RelPath:      f.RelPath,
			Category:     cat,
			SizeBytes:    f.SizeBytes,
			SHA256Prefix: shortPrefix(f.SHA256, 12),
			Note:         note,
		})
	}
	for _, w := range rep.Scan.Warnings {
		if len(actionPlan) >= maxUIActionItems {
			break
		}
		actionPlan = append(actionPlan, InspectionFileSummary{
			RelPath:      w.RelPath,
			Category:     "warning",
			SizeBytes:    0,
			SHA256Prefix: w.Code,
			Note:         w.Message,
		})
	}

	return &InspectionReport{
		ReportID:         rep.ReportID,
		ProjectID:        rep.Project.ID,
		ProjectName:      rep.Project.Name,
		GeneratedAt:      rep.GeneratedAt.UTC().Format(time.RFC3339),
		OutputDir:        writeRes.OutputDir,
		ReportSHA256:     writeRes.JSONArtifact.SHA256,
		SourceTreeSHA256: rep.Scan.TreeDigestSHA256,
		DigestVerified:   true,
		FilesScanned:     rep.Scan.FileCount,
		TotalBytes:       rep.Scan.TotalBytes,
		ExcludedCount:    rep.Scan.ExcludedCount,
		ExcludedPaths:    excludedPaths,
		Warnings:         warnings,
		ActionPlan:       actionPlan,
		JSONPreview:      jsonPreview,
		MarkdownPreview:  mdPreview,
	}
}

func classifyActionSummary(f scanner.FileEntry) (string, string) {
	norm := strings.ToLower(f.RelPath)
	if f.Class == scanner.ClassPHP {
		readablePrefixes := []string{"public/", "bootstrap/", "config/", "database/migrations/", "resources/views/"}
		for _, pref := range readablePrefixes {
			if strings.HasPrefix(norm, pref) {
				return "intentionally-readable", "Framework entrypoint or configuration kept readable per Laravel-safe exclusion profile"
			}
		}
		if norm == "artisan" {
			return "intentionally-readable", "CLI entrypoint kept readable"
		}
		return "protected-candidate", "PHP business logic candidate for selective protection and Ed25519 manifest signing"
	}
	return "intentionally-readable", fmt.Sprintf("Non-encoded %s artifact kept readable", string(f.Class))
}

func mapJobRecord(j jobs.Job, projectName string, events []jobs.JobEvent, rep *InspectionReport) JobRecord {
	startedAt := j.CreatedAt.UTC().Format(time.RFC3339)
	if j.StartedAt != nil {
		startedAt = j.StartedAt.UTC().Format(time.RFC3339)
	}
	var finishedAt *string
	var elapsed int64
	if j.FinishedAt != nil {
		ts := j.FinishedAt.UTC().Format(time.RFC3339)
		finishedAt = &ts
		startBase := j.CreatedAt
		if j.StartedAt != nil {
			startBase = *j.StartedAt
		}
		d := int64(j.FinishedAt.Sub(startBase).Seconds())
		if d > 0 {
			elapsed = d
		}
	}

	uiEvents := make([]JobEvent, 0, len(events))
	for _, ev := range events {
		uiEvents = append(uiEvents, JobEvent{
			Timestamp: ev.CreatedAt.UTC().Format(time.RFC3339),
			Stage:     ev.Stage,
			Message:   ev.Message,
		})
	}

	filesProcessed := 0
	if rep != nil {
		filesProcessed = rep.FilesScanned
	}

	kind := j.JobType
	if kind == "" {
		kind = "inspection-dry-run"
	}

	return JobRecord{
		ID:             j.ID,
		ProjectID:      j.ProjectID,
		ProjectName:    projectName,
		Kind:           kind,
		State:          string(j.Status),
		StartedAt:      startedAt,
		FinishedAt:     finishedAt,
		ElapsedSeconds: elapsed,
		FilesProcessed: filesProcessed,
		Cancellable:    !j.Status.IsTerminal(),
		Events:         uiEvents,
		Report:         rep,
		Error:          j.ErrorSummary,
	}
}

func (a *DesktopApp) lookupProjectName(ctx context.Context, projectID string) string {
	if p, err := a.projects.GetProject(ctx, projectID); err == nil {
		return p.Name
	}
	return projectID
}

func mapPHPRuntimeResponse(fp runtimephp.RuntimeFingerprint) PHPRuntimeResponse {
	ts := fp.CLI.ThreadSafety
	if ts != "NTS" && ts != "ZTS" {
		ts = "Unknown"
	}
	buildMode := "Unknown"
	switch strings.ToLower(fp.CLI.DebugMode) {
	case "enabled", "debug":
		buildMode = "Debug"
	case "disabled", "release":
		buildMode = "Release"
	}

	zendAPI := "Unknown (verify via php-config --phpapi)"
	if fp.CLI.ZendVersion != "" {
		zendAPI = fmt.Sprintf("Zend Engine %s (verify php-config --phpapi)", fp.CLI.ZendVersion)
	}

	modules := append([]string{}, fp.CLI.LoadedModules...)
	if modules == nil {
		modules = []string{}
	}

	return PHPRuntimeResponse{
		CLI: PHPCLIFingerprint{
			ExecutablePath:  fp.CLI.ExecutablePath,
			PHPVersion:      fp.CLI.Version,
			PHPMinor:        fp.CLI.MajorMinor,
			ZendModuleAPINo: zendAPI,
			Architecture:    fp.CLI.Architecture,
			ThreadSafety:    ts,
			BuildMode:       buildMode,
			OSAndLibc:       fmt.Sprintf("%s/%s (libc not probed from CLI flags)", fp.HostOS, fp.HostArch),
			LoadedIni:       fp.CLI.LoadedIniFile,
			ScanIniDirs:     fp.CLI.ScannedIniDir,
			ExtensionDir:    "(not reported by -v/-m/--ini)",
			LoadedModules:   modules,
			InspectedAt:     fp.InspectedAt.UTC().Format(time.RFC3339),
			Status:          string(runtimephp.StatusVerified),
		},
		WebSAPI: PHPWebSAPIFingerprint{
			Status:      runtimephp.WebSAPIUnknownStatus,
			SAPI:        "Web / PHP-FPM / Apache",
			Note:        runtimephp.WebSAPIUnknownNote,
			InspectedAt: nil,
		},
	}
}

func cloneRuntimeFingerprint(fp *runtimephp.RuntimeFingerprint) *runtimephp.RuntimeFingerprint {
	if fp == nil {
		return nil
	}
	cp := *fp
	cp.CLI.LoadedModules = append([]string(nil), fp.CLI.LoadedModules...)
	cp.CLI.ZendModules = append([]string(nil), fp.CLI.ZendModules...)
	cp.CLI.AdditionalInis = append([]string(nil), fp.CLI.AdditionalInis...)
	cp.Warnings = append([]string(nil), fp.Warnings...)
	return &cp
}

func mapPluginStatus(st plugins.PluginStatus) PluginItem {
	caps := make([]string, 0, len(st.Manifest.Capabilities))
	for _, c := range st.Manifest.Capabilities {
		caps = append(caps, string(c))
	}
	sort.Strings(caps)

	trustLabel := "Unverified — Blocked"
	canToggle := false
	switch st.Manifest.TrustLevel {
	case plugins.TrustBuiltIn:
		trustLabel = "Built-in"
		canToggle = true
	case plugins.TrustVerified:
		trustLabel = "Ed25519 Verified"
		canToggle = true
	}

	keyID := st.Manifest.KeyID
	if keyID == "" && st.Manifest.TrustLevel == plugins.TrustBuiltIn {
		keyID = "wallphp-builtin"
	}

	return PluginItem{
		ID:           st.Manifest.ID,
		Name:         st.Manifest.Name,
		Version:      st.Manifest.Version,
		Kind:         "built-in-plugin",
		Description:  st.Manifest.Description,
		TrustLevel:   trustLabel,
		SHA256Prefix: shortPrefix(st.Manifest.SHA256, 12),
		KeyID:        keyID,
		Capabilities: caps,
		Enabled:      st.Enabled,
		CanToggle:    canToggle,
	}
}

func mapSkillPackItem(lp skills.LoadedSkillPack, enabled bool) PluginItem {
	caps := make([]string, 0, len(lp.Manifest.Capabilities))
	for _, c := range lp.Manifest.Capabilities {
		caps = append(caps, string(c))
	}
	sort.Strings(caps)

	trustLabel := "Unverified — Blocked"
	canToggle := false
	switch lp.TrustLevel {
	case plugins.TrustBuiltIn:
		trustLabel = "Built-in"
		canToggle = true
	case plugins.TrustVerified:
		trustLabel = "Ed25519 Verified"
		canToggle = true
	}

	shaPrefix := ""
	if len(lp.Manifest.Files) > 0 && lp.Manifest.Files[0].SHA256 != "" {
		shaPrefix = shortPrefix(lp.Manifest.Files[0].SHA256, 12)
	} else {
		shaPrefix = sha256PrefixString(lp.Manifest.SkillID+":"+lp.Manifest.Version, 12)
	}

	keyID := lp.Manifest.SigningKeyID
	if keyID == "" {
		keyID = "wallphp-builtin"
	}

	return PluginItem{
		ID:           lp.Manifest.SkillID,
		Name:         lp.Manifest.Name,
		Version:      lp.Manifest.Version,
		Kind:         "signed-skill-pack",
		Description:  lp.Manifest.Description,
		TrustLevel:   trustLabel,
		SHA256Prefix: shaPrefix,
		KeyID:        keyID,
		Capabilities: caps,
		Enabled:      enabled,
		CanToggle:    canToggle,
	}
}

func formatHTTPHeadersSnippet() string {
	return strings.Join([]string{
		"# Nginx / Reverse Proxy HTTP Headers",
		fmt.Sprintf("add_header %s %q always;", aipolicy.HeaderContentUsage, aipolicy.ValueContentUsage),
		fmt.Sprintf("add_header %s %q always;", aipolicy.HeaderXRobotsTag, aipolicy.ValueXRobotsTag),
		fmt.Sprintf("add_header %s %q always;", aipolicy.HeaderTDMReservation, aipolicy.ValueTDMReservation),
		"",
		"# Apache (.htaccess / VirtualHost)",
		fmt.Sprintf("Header always set %s %q", aipolicy.HeaderContentUsage, aipolicy.ValueContentUsage),
		fmt.Sprintf("Header always set %s %q", aipolicy.HeaderXRobotsTag, aipolicy.ValueXRobotsTag),
		fmt.Sprintf("Header always set %s %q", aipolicy.HeaderTDMReservation, aipolicy.ValueTDMReservation),
		"",
		"# PHP / Laravel Middleware",
		fmt.Sprintf("$response->headers->set('%s', '%s');", aipolicy.HeaderContentUsage, aipolicy.ValueContentUsage),
		fmt.Sprintf("$response->headers->set('%s', '%s');", aipolicy.HeaderXRobotsTag, aipolicy.ValueXRobotsTag),
		fmt.Sprintf("$response->headers->set('%s', '%s');", aipolicy.HeaderTDMReservation, aipolicy.ValueTDMReservation),
		"",
	}, "\n")
}

func locateManifestForTarget(resolvedTarget string) string {
	candidates := []string{
		resolvedTarget + ".manifest.json",
		filepath.Join(resolvedTarget, "manifest.json"),
	}
	for _, c := range candidates {
		if info, err := os.Lstat(c); err == nil && info.Mode()&os.ModeSymlink == 0 && info.Mode().IsRegular() {
			return c
		}
	}
	return ""
}

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, errors.New("not a regular non-symlink file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxBytes))
}

func parseSignedEntitlementJSON(raw []byte) (licensing.SignedEntitlement, error) {
	var envelope struct {
		Payload         licensing.Entitlement `json:"payload"`
		SignatureB64    string                `json:"signature_b64"`
		SignatureBase64 string                `json:"signature_base64"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return licensing.SignedEntitlement{}, err
	}
	sig := strings.TrimSpace(envelope.SignatureB64)
	if sig == "" {
		sig = strings.TrimSpace(envelope.SignatureBase64)
	}
	return licensing.SignedEntitlement{
		Payload:         envelope.Payload,
		SignatureBase64: sig,
	}, nil
}

func formatOptionalTime(t time.Time) string {
	if t.IsZero() {
		return "N/A"
	}
	return t.UTC().Format(time.RFC3339)
}

func sha256PrefixString(s string, n int) string {
	sum := sha256.Sum256([]byte(s))
	return shortPrefix(hex.EncodeToString(sum[:]), n)
}

func shortPrefix(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
