package app

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/bootstrap"
)

// EnvironmentStatusResponse mirrors frontend/src/lib/types.ts EnvironmentStatusResponse.
type EnvironmentStatusResponse = bootstrap.EnvironmentStatus

// EnvironmentBootstrapRequest mirrors frontend/src/lib/types.ts EnvironmentBootstrapRequest.
type EnvironmentBootstrapRequest = bootstrap.BootstrapRequest

// EnvironmentBootstrapPlanResponse mirrors frontend/src/lib/types.ts EnvironmentBootstrapPlanResponse.
type EnvironmentBootstrapPlanResponse = bootstrap.BootstrapPlan

// EnvironmentBootstrapResultResponse mirrors frontend/src/lib/types.ts EnvironmentBootstrapResultResponse.
type EnvironmentBootstrapResultResponse = bootstrap.BootstrapResult

// ManagedVerifyResponse mirrors frontend/src/lib/types.ts ManagedVerifyResponse.
type ManagedVerifyResponse = bootstrap.VerifyResult

// WithBootstrapManager injects a custom bootstrap.Manager for deterministic testing.
func WithBootstrapManager(mgr *bootstrap.Manager) Option {
	return func(o *desktopOptions) {
		if mgr != nil {
			o.bootstrapMgr = mgr
		}
	}
}

// WithStartupAutoBootstrap enables automatic verified download of missing portable runtimes on Startup
// (still strictly enforcing HTTPS allowlist, SHA-256 verification, and Strict Offline Mode).
func WithStartupAutoBootstrap(enabled bool) Option {
	return func(o *desktopOptions) {
		o.startupAutoBootstrap = enabled
	}
}

// GetEnvironmentStatus probes local system PATH and isolated WALLPHP managed toolchains (zero network egress).
func (a *DesktopApp) GetEnvironmentStatus() (EnvironmentStatusResponse, error) {
	ctx := a.baseContext()
	a.mu.RLock()
	offline := a.consent.OfflineMode
	autoBoot := a.consent.AutoBootstrapOnStartup || a.startupAutoBootstrap
	mgr := a.bootstrapMgr
	a.mu.RUnlock()

	if mgr == nil {
		return EnvironmentStatusResponse{}, fmt.Errorf("environment bootstrap manager is not initialized")
	}
	status := mgr.Probe(ctx, offline, autoBoot)
	a.syncManagedPHPPath(status.ActivePHPPath)
	return status, nil
}

// PlanEnvironmentBootstrap returns a non-mutating dry-run download plan with exact official origins and SHA-256 policy.
func (a *DesktopApp) PlanEnvironmentBootstrap(req EnvironmentBootstrapRequest) (EnvironmentBootstrapPlanResponse, error) {
	ctx := a.baseContext()
	a.mu.RLock()
	offline := a.consent.OfflineMode || req.OfflineMode
	mgr := a.bootstrapMgr
	a.mu.RUnlock()

	if mgr == nil {
		return EnvironmentBootstrapPlanResponse{}, fmt.Errorf("environment bootstrap manager is not initialized")
	}
	req.OfflineMode = offline
	return mgr.Plan(ctx, req), nil
}

// RunEnvironmentBootstrap downloads, SHA-256-verifies, safely extracts, and atomically installs
// official portable toolchain components into ~/.wallphp/toolchains/.
func (a *DesktopApp) RunEnvironmentBootstrap(req EnvironmentBootstrapRequest) (EnvironmentBootstrapResultResponse, error) {
	ctx := a.baseContext()
	a.mu.RLock()
	offline := a.consent.OfflineMode || req.OfflineMode
	mgr := a.bootstrapMgr
	a.mu.RUnlock()

	if mgr == nil {
		return EnvironmentBootstrapResultResponse{}, fmt.Errorf("environment bootstrap manager is not initialized")
	}
	req.OfflineMode = offline

	res, err := mgr.Bootstrap(ctx, req)
	if res.ActivePHPPath != "" {
		a.syncManagedPHPPath(res.ActivePHPPath)
	}
	return res, err
}

// VerifyManagedToolchains re-hashes all WALLPHP-managed portable toolchain binaries against their recorded SHA-256 manifests.
func (a *DesktopApp) VerifyManagedToolchains() (ManagedVerifyResponse, error) {
	ctx := a.baseContext()
	a.mu.RLock()
	mgr := a.bootstrapMgr
	a.mu.RUnlock()

	if mgr == nil {
		return ManagedVerifyResponse{}, fmt.Errorf("environment bootstrap manager is not initialized")
	}
	return mgr.VerifyManaged(ctx), nil
}

// RemoveManagedToolchain deletes a single WALLPHP-managed portable toolchain under ~/.wallphp/toolchains/
// without modifying any system-installed binaries.
func (a *DesktopApp) RemoveManagedToolchain(componentID string) (EnvironmentStatusResponse, error) {
	ctx := a.baseContext()
	a.mu.RLock()
	offline := a.consent.OfflineMode
	autoBoot := a.consent.AutoBootstrapOnStartup || a.startupAutoBootstrap
	mgr := a.bootstrapMgr
	a.mu.RUnlock()

	if mgr == nil {
		return EnvironmentStatusResponse{}, fmt.Errorf("environment bootstrap manager is not initialized")
	}
	if err := mgr.CleanManaged(componentID); err != nil {
		return EnvironmentStatusResponse{}, err
	}
	status := mgr.Probe(ctx, offline, autoBoot)
	a.syncManagedPHPPath(status.ActivePHPPath)
	return status, nil
}

func (a *DesktopApp) syncManagedPHPPath(activePHP string) {
	cleaned := strings.TrimSpace(activePHP)
	if cleaned == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg.DefaultPHPPath == "" || a.cfg.DefaultPHPPath == "php" || strings.Contains(a.cfg.DefaultPHPPath, "toolchains") {
		a.cfg.DefaultPHPPath = cleaned
		if a.consent.DefaultPHPBinary == "" || a.consent.DefaultPHPBinary == "php" || strings.Contains(a.consent.DefaultPHPBinary, "toolchains") {
			a.consent.DefaultPHPBinary = cleaned
		}
	}
}

func (a *DesktopApp) maybeStartAutoBootstrap(ctx context.Context) {
	a.mu.Lock()
	shouldRun := (a.startupAutoBootstrap || a.consent.AutoBootstrapOnStartup) && !a.consent.OfflineMode && !a.closed
	mgr := a.bootstrapMgr
	if !shouldRun || mgr == nil {
		a.mu.Unlock()
		return
	}
	bootCtx, cancel := context.WithTimeout(ctx, 8*time.Minute)
	if a.bootstrapCancel != nil {
		a.bootstrapCancel()
	}
	a.bootstrapCancel = cancel
	a.mu.Unlock()

	go func() {
		defer cancel()
		status := mgr.Probe(bootCtx, false, true)
		if status.MissingCount == 0 && status.OutdatedCount == 0 {
			a.syncManagedPHPPath(status.ActivePHPPath)
			return
		}
		res, _ := mgr.Bootstrap(bootCtx, bootstrap.BootstrapRequest{
			ExplicitConsent: true,
			OfflineMode:     false,
		})
		if res.ActivePHPPath != "" {
			a.syncManagedPHPPath(res.ActivePHPPath)
		}
	}()
}

func (a *DesktopApp) buildEnvironmentWarning(ctx context.Context) *WorkspaceWarning {
	a.mu.RLock()
	mgr := a.bootstrapMgr
	offline := a.consent.OfflineMode
	autoBoot := a.consent.AutoBootstrapOnStartup || a.startupAutoBootstrap
	a.mu.RUnlock()
	if mgr == nil {
		return nil
	}
	env := mgr.Probe(ctx, offline, autoBoot)
	if env.ActivePHPPath != "" {
		a.syncManagedPHPPath(env.ActivePHPPath)
	}
	if env.MissingCount == 0 && env.OutdatedCount == 0 {
		return nil
	}
	var missingNames []string
	for _, c := range env.Components {
		if c.Category == "vendor_encoder" {
			continue
		}
		if c.Status == bootstrap.StatusMissing || c.Status == bootstrap.StatusOutdated || c.Status == bootstrap.StatusBlockedOffline {
			missingNames = append(missingNames, c.Name)
		}
	}
	if len(missingNames) == 0 {
		return nil
	}
	severity := "info"
	if !env.AllCoreReady {
		severity = "warning"
	}
	return &WorkspaceWarning{
		ID:          "warn-env-bootstrap-missing",
		Severity:    severity,
		Title:       fmt.Sprintf("Environment Bootstrapper: %d component(s) need setup (%s)", len(missingNames), strings.Join(missingNames, ", ")),
		Detail:      "WALLPHP can auto-download SHA-256 verified portable runtimes & compilers (PHP Windows NTS, Composer, Go, Node.js LTS) into your isolated .wallphp/toolchains folder with zero system pollution.",
		ActionLabel: "Open Environment Bootstrapper",
		TargetView:  "runtime",
	}
}
