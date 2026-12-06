package bootstrap

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
)

const (
	manifestSchemaVersion = "wallphp.toolchain.manifest.v1"
	probeCmdTimeout       = 8 * time.Second
	maxProbeOutputBytes   = 128 * 1024
)

var (
	requiredPHPExtensions = []string{"openssl", "sodium", "pdo_sqlite", "mbstring", "fileinfo", "curl", "dom", "xml"}
	phpVerRegex           = regexp.MustCompile(`PHP\s+([0-9]+\.[0-9]+\.[0-9]+)`)
	goVerRegex            = regexp.MustCompile(`go([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	nodeVerRegex          = regexp.MustCompile(`v?([0-9]+\.[0-9]+\.[0-9]+)`)
	composerVerRegex      = regexp.MustCompile(`Composer(?:\s+version)?\s+([0-9]+\.[0-9]+\.[0-9]+)`)
	gitVerRegex           = regexp.MustCompile(`git\s+version\s+([0-9]+\.[0-9]+\.[0-9]+)`)
	rustVerRegex          = regexp.MustCompile(`rustc\s+([0-9]+\.[0-9]+\.[0-9]+)`)
)

// Options customizes Manager for deterministic unit tests or custom runtime wiring.
type Options struct {
	ToolchainsDir     string
	TargetOS          string
	TargetArch        string
	Endpoints         CatalogEndpoints
	HTTPClient        *http.Client
	Clock             clock.Clock
	AllowTestLoopback bool
	SkipSmokeExec     bool // Optional for cross-platform archive tests where foreign binaries cannot execute on host OS
	MaxDownloadBytes  int64
}

// Manager probes local runtimes and safely downloads/verifies portable toolchains into ~/.wallphp/toolchains.
type Manager struct {
	mu                sync.Mutex
	toolchainsDir     string
	targetOS          string
	targetArch        string
	endpoints         CatalogEndpoints
	httpClient        *http.Client
	clk               clock.Clock
	allowTestLoopback bool
	skipSmokeExec     bool
	maxDownloadBytes  int64
}

// NewManager initializes a hardened toolchain bootstrap manager under toolchainsDir.
func NewManager(opts Options) *Manager {
	targetOS := strings.TrimSpace(opts.TargetOS)
	if targetOS == "" {
		targetOS = runtime.GOOS
	}
	targetArch := strings.TrimSpace(opts.TargetArch)
	if targetArch == "" {
		targetArch = runtime.GOARCH
	}
	endpoints := opts.Endpoints
	defaults := DefaultCatalogEndpoints()
	if strings.TrimSpace(endpoints.PHPWindowsBaseURL) == "" {
		endpoints.PHPWindowsBaseURL = defaults.PHPWindowsBaseURL
	}
	if strings.TrimSpace(endpoints.ComposerBaseURL) == "" {
		endpoints.ComposerBaseURL = defaults.ComposerBaseURL
	}
	if strings.TrimSpace(endpoints.GoBaseURL) == "" {
		endpoints.GoBaseURL = defaults.GoBaseURL
	}
	if strings.TrimSpace(endpoints.NodeBaseURL) == "" {
		endpoints.NodeBaseURL = defaults.NodeBaseURL
	}
	clk := opts.Clock
	if clk == nil {
		clk = clock.SystemClock{}
	}
	client := opts.HTTPClient
	if client == nil {
		client = NewHardenedHTTPClient(5*time.Minute, opts.AllowTestLoopback, nil)
	}
	maxBytes := opts.MaxDownloadBytes
	if maxBytes <= 0 {
		maxBytes = maxDownloadPayloadBytes
	}
	tcDir := strings.TrimSpace(opts.ToolchainsDir)
	if tcDir == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			tcDir = filepath.Join(".wallphp", "toolchains")
		} else {
			tcDir = filepath.Join(home, ".wallphp", "toolchains")
		}
	}
	if abs, err := filepath.Abs(tcDir); err == nil {
		tcDir = abs
	}

	return &Manager{
		toolchainsDir:     tcDir,
		targetOS:          targetOS,
		targetArch:        targetArch,
		endpoints:         endpoints,
		httpClient:        client,
		clk:               clk,
		allowTestLoopback: opts.AllowTestLoopback,
		skipSmokeExec:     opts.SkipSmokeExec,
		maxDownloadBytes:  maxBytes,
	}
}

// ToolchainsDir returns the isolated directory where WALLPHP stores managed portable runtimes.
func (m *Manager) ToolchainsDir() string {
	return m.toolchainsDir
}

// Probe performs a strictly local, read-only inspection of system PATH and managed toolchains (zero network calls).
func (m *Manager) Probe(ctx context.Context, offlineMode, autoBootstrapOnStartup bool) EnvironmentStatus {
	now := m.clk.Now().UTC().Format(time.RFC3339)

	components := []ComponentStatus{
		m.probePHP(ctx, offlineMode),
		m.probeComposer(ctx, offlineMode),
		m.probeGo(ctx, offlineMode),
		m.probeRust(ctx),
		m.probeNode(ctx, offlineMode),
		m.probeNativeEngine(ctx),
		m.probeGit(ctx),
	}

	readyCount := 0
	missingCount := 0
	outdatedCount := 0
	allCoreReady := true
	activePHP := ""

	for _, c := range components {
		if c.ID == ComponentPHP {
			activePHP = c.ActivePath
		}
		if c.Category == "vendor_encoder" {
			continue
		}
		switch c.Status {
		case StatusReadySystem, StatusReadyManaged:
			readyCount++
		case StatusOutdated:
			outdatedCount++
			if c.Required {
				allCoreReady = false
			}
		default:
			missingCount++
			if c.Required {
				allCoreReady = false
			}
		}
	}

	return EnvironmentStatus{
		HostOS:                 m.targetOS,
		HostArch:               m.targetArch,
		ToolchainsDir:          m.toolchainsDir,
		CheckedAt:              now,
		OfflineMode:            offlineMode,
		AutoBootstrapOnStartup: autoBootstrapOnStartup,
		AllCoreReady:           allCoreReady,
		ReadyCount:             readyCount,
		MissingCount:           missingCount,
		OutdatedCount:          outdatedCount,
		ActivePHPPath:          activePHP,
		AllowedDownloadHosts:   append([]string(nil), OfficialAllowedHosts...),
		Components:             components,
		HonestyNotice:          HonestyBoundaryNotice(),
	}
}

// ResolveActivePHPPath returns the highest-priority verified PHP executable path (preferring
// WALLPHP-managed verified PHP if system PHP is absent or missing required extensions).
func (m *Manager) ResolveActivePHPPath(ctx context.Context) string {
	status := m.probePHP(ctx, true)
	return status.ActivePath
}

// Plan computes a non-mutating dry-run download plan showing exact official origins,
// verification policies, and target folders without performing network downloads.
func (m *Manager) Plan(ctx context.Context, req BootstrapRequest) BootstrapPlan {
	env := m.Probe(ctx, req.OfflineMode, false)
	requested := normalizeRequestedComponents(req.Components)
	items := make([]PlanItem, 0, len(env.Components))
	downloadCount := 0

	for _, c := range env.Components {
		if len(requested) > 0 {
			if _, wanted := requested[c.ID]; !wanted {
				continue
			}
		}
		targetDir := filepath.Join(m.toolchainsDir, c.ID)
		item := PlanItem{
			ComponentID:        c.ID,
			Name:               c.Name,
			TargetVersion:      c.RequiredVersion,
			OfficialOrigin:     c.SourceOrigin,
			VerificationMethod: "HTTPS allowlist + SHA-256 digest before safe extraction",
			TargetDir:          targetDir,
		}

		switch {
		case c.Category == "vendor_encoder":
			item.Action = "vendor_license_required"
			item.VerificationMethod = "Manual customer-licensed install only (never auto-downloaded)"
			item.Reason = "Commercial vendor binaries require an official customer license."
		case !c.AutoDownloadable:
			if c.Status == StatusReadySystem {
				item.Action = "already_ready"
				item.Reason = fmt.Sprintf("Detected system %s (%s) at %s", c.Name, c.DetectedVersion, c.ActivePath)
			} else {
				item.Action = "guided_system_install"
				item.VerificationMethod = "OS package manager"
				item.Reason = fmt.Sprintf("Install via system package manager: %s", c.GuidedCommand)
			}
		case !req.ForceReinstall && (c.Status == StatusReadySystem || c.Status == StatusReadyManaged):
			item.Action = "already_ready"
			item.Reason = fmt.Sprintf("%s %s already ready (%s)", c.Name, c.DetectedVersion, c.ActivePath)
		case req.OfflineMode:
			item.Action = "blocked_offline"
			item.Reason = "Strict Offline Mode is active; outbound HTTPS downloads are blocked fail-closed."
		default:
			item.Action = "download_install"
			item.Reason = fmt.Sprintf("Download verified official %s package from %s into isolated %s", c.Name, c.SourceOrigin, targetDir)
			downloadCount++
		}
		items = append(items, item)
	}

	return BootstrapPlan{
		HostOS:               m.targetOS,
		HostArch:             m.targetArch,
		ToolchainsDir:        m.toolchainsDir,
		PlannedAt:            m.clk.Now().UTC().Format(time.RFC3339),
		OfflineBlocked:       req.OfflineMode,
		ConsentRequired:      !req.ExplicitConsent,
		DownloadCount:        downloadCount,
		AllowedDownloadHosts: append([]string(nil), OfficialAllowedHosts...),
		Items:                items,
		HonestyNotice:        HonestyBoundaryNotice(),
	}
}

// Bootstrap downloads, verifies (SHA-256), safely extracts, smoke-tests, and atomically installs
// requested (or missing/outdated) official portable toolchain components into ToolchainsDir.
func (m *Manager) Bootstrap(ctx context.Context, req BootstrapRequest) (BootstrapResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	started := m.clk.Now().UTC()
	res := BootstrapResult{
		StartedAt:     started.Format(time.RFC3339),
		ToolchainsDir: m.toolchainsDir,
		Results:       make([]ComponentInstallResult, 0),
		HonestyNotice: HonestyBoundaryNotice(),
	}

	if req.OfflineMode {
		res.FinishedAt = m.clk.Now().UTC().Format(time.RFC3339)
		res.Status = m.Probe(ctx, true, false)
		return res, ErrOfflineBlocked
	}
	if !req.ExplicitConsent {
		res.FinishedAt = m.clk.Now().UTC().Format(time.RFC3339)
		res.Status = m.Probe(ctx, false, false)
		return res, ErrConsentRequired
	}

	if err := os.MkdirAll(m.toolchainsDir, 0o750); err != nil {
		return res, fmt.Errorf("create toolchains dir: %w", err)
	}

	envBefore := m.Probe(ctx, false, false)
	requested := normalizeRequestedComponents(req.Components)

	// Validate explicit component requests fail-closed.
	known := make(map[string]ComponentStatus, len(envBefore.Components))
	for _, c := range envBefore.Components {
		known[c.ID] = c
	}
	legacyVendors := map[string]string{
		ComponentPHPcube: "PHPcube Encoder / Loader",
		ComponentIonCube: "ionCube Encoder 15 / Loader",
	}
	for id := range requested {
		if _, ok := known[id]; !ok {
			if _, isLegacy := legacyVendors[id]; !isLegacy {
				return res, fmt.Errorf("%w: %q", ErrUnknownComponent, id)
			}
		}
	}

	overallOK := true
	for _, id := range []string{ComponentPHPcube, ComponentIonCube} {
		if _, wanted := requested[id]; wanted {
			res.Results = append(res.Results, ComponentInstallResult{
				ComponentID: id,
				Name:        legacyVendors[id],
				Status:      "vendor_blocked",
				Note:        "WALLPHP is 100% first-party; third-party commercial encoders are never auto-downloaded or bypassed.",
			})
		}
	}
	for _, comp := range envBefore.Components {
		if len(requested) > 0 {
			if _, ok := requested[comp.ID]; !ok {
				continue
			}
		} else {
			// Default auto-bootstrap targets missing/outdated auto-downloadable components only.
			if !comp.AutoDownloadable {
				continue
			}
		}

		itemStart := m.clk.Now()
		itemRes := ComponentInstallResult{
			ComponentID: comp.ID,
			Name:        comp.Name,
		}

		if comp.Category == "vendor_encoder" {
			itemRes.Status = "vendor_blocked"
			itemRes.Note = "Commercial vendor encoders are never auto-downloaded or bypassed; configure a customer-licensed installation."
			itemRes.DurationMs = m.clk.Now().Sub(itemStart).Milliseconds()
			res.Results = append(res.Results, itemRes)
			continue
		}

		if !comp.AutoDownloadable {
			if comp.Status == StatusReadySystem {
				itemRes.Status = "skipped_ready"
				itemRes.Version = comp.DetectedVersion
				itemRes.BinaryPath = comp.ActivePath
				itemRes.Note = "Already available in system PATH."
			} else {
				itemRes.Status = "guided_only"
				itemRes.Note = fmt.Sprintf("Install via system package manager: %s", comp.GuidedCommand)
			}
			itemRes.DurationMs = m.clk.Now().Sub(itemStart).Milliseconds()
			res.Results = append(res.Results, itemRes)
			continue
		}

		if !req.ForceReinstall && (comp.Status == StatusReadySystem || comp.Status == StatusReadyManaged) {
			itemRes.Status = "skipped_ready"
			itemRes.Version = comp.DetectedVersion
			itemRes.BinaryPath = comp.ActivePath
			itemRes.BinarySHA256 = comp.BinarySHA256
			itemRes.Note = "Already satisfied; skipped download."
			itemRes.DurationMs = m.clk.Now().Sub(itemStart).Milliseconds()
			res.Results = append(res.Results, itemRes)
			continue
		}

		installed, err := m.installComponent(ctx, comp.ID)
		installed.DurationMs = m.clk.Now().Sub(itemStart).Milliseconds()
		if err != nil {
			overallOK = false
			installed.Status = "failed"
			installed.Error = err.Error()
		}
		res.Results = append(res.Results, installed)
	}

	envAfter := m.Probe(ctx, false, false)
	res.FinishedAt = m.clk.Now().UTC().Format(time.RFC3339)
	res.Success = overallOK
	res.ActivePHPPath = envAfter.ActivePHPPath
	res.Status = envAfter

	if !overallOK {
		return res, errors.New("one or more toolchain bootstrap installations failed; inspect component results")
	}
	return res, nil
}

// VerifyManaged re-hashes every installed managed toolchain binary against its recorded manifest SHA-256.
func (m *Manager) VerifyManaged(ctx context.Context) VerifyResult {
	res := VerifyResult{
		CheckedAt: m.clk.Now().UTC().Format(time.RFC3339),
		AllPassed: true,
		Records:   make([]VerifiedComponentRecord, 0),
	}
	for _, id := range []string{ComponentPHP, ComponentComposer, ComponentGo, ComponentNode} {
		if ctx.Err() != nil {
			res.AllPassed = false
			break
		}
		mf, ok := m.readManagedManifest(id)
		if !ok {
			continue
		}
		binPath := filepath.Join(m.toolchainsDir, id, mf.Version, filepath.FromSlash(mf.BinaryRelPath))
		actual, err := hashFileSHA256(binPath)
		rec := VerifiedComponentRecord{
			ComponentID:    id,
			Version:        mf.Version,
			BinaryPath:     binPath,
			ExpectedSHA256: mf.BinarySHA256,
			ActualSHA256:   actual,
		}
		if err != nil {
			rec.Passed = false
			rec.Detail = fmt.Sprintf("managed binary missing or unreadable: %v", err)
			res.AllPassed = false
		} else if subtle.ConstantTimeCompare([]byte(strings.ToLower(actual)), []byte(strings.ToLower(mf.BinarySHA256))) != 1 {
			rec.Passed = false
			rec.Detail = "SHA-256 mismatch: managed binary was modified or corrupted after installation"
			res.AllPassed = false
		} else {
			rec.Passed = true
			rec.Detail = "Verified exact SHA-256 match against bootstrap manifest"
		}
		res.Records = append(res.Records, rec)
	}
	res.TotalCount = len(res.Records)
	return res
}

// CleanManaged removes a single WALLPHP-managed portable toolchain from ToolchainsDir.
// Never touches system binaries outside ToolchainsDir.
func (m *Manager) CleanManaged(componentID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	switch strings.ToLower(strings.TrimSpace(componentID)) {
	case ComponentPHP, ComponentComposer, ComponentGo, ComponentNode:
	default:
		return fmt.Errorf("%w: %q (only managed php, composer, go, or node can be removed)", ErrUnknownComponent, componentID)
	}

	target := filepath.Join(m.toolchainsDir, strings.ToLower(strings.TrimSpace(componentID)))
	if !isPathWithinRoot(m.toolchainsDir, target) || target == m.toolchainsDir {
		return errors.New("bootstrap: refusing unsafe clean target outside toolchains directory")
	}
	if _, err := os.Stat(target); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return os.RemoveAll(target)
}

func (m *Manager) installComponent(ctx context.Context, componentID string) (ComponentInstallResult, error) {
	out := ComponentInstallResult{
		ComponentID: componentID,
		Name:        componentDisplayName(componentID),
	}

	// 1. Resolve official release & mandatory SHA-256 digest.
	var rel ToolchainRelease
	var err error
	switch componentID {
	case ComponentPHP:
		rel, err = ResolvePHPWindowsRelease(ctx, m.httpClient, m.endpoints, m.targetArch, m.allowTestLoopback)
	case ComponentComposer:
		rel, err = ResolveComposerRelease(ctx, m.httpClient, m.endpoints, m.allowTestLoopback)
	case ComponentGo:
		rel, err = ResolveGoRelease(ctx, m.httpClient, m.endpoints, m.targetOS, m.targetArch, m.allowTestLoopback)
	case ComponentNode:
		rel, err = ResolveNodeRelease(ctx, m.httpClient, m.endpoints, m.targetOS, m.targetArch, m.allowTestLoopback)
	default:
		return out, fmt.Errorf("%w: %q", ErrUnknownComponent, componentID)
	}
	if err != nil {
		return out, err
	}
	out.Version = rel.Version
	out.DownloadURL = rel.DownloadURL

	// 2. Create isolated staging directory inside ToolchainsDir and guarantee cleanup on any error.
	stagingDir, err := os.MkdirTemp(m.toolchainsDir, ".staging-"+componentID+"-*")
	if err != nil {
		return out, fmt.Errorf("create staging dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(stagingDir) }()

	// 3. Stream download with hard byte cap & live SHA-256 verification.
	artifactFile := filepath.Join(stagingDir, filepath.Base(rel.Filename))
	actualSHA, err := m.downloadAndVerifySHA256(ctx, rel.DownloadURL, artifactFile, rel.ExpectedSHA256)
	if err != nil {
		return out, err
	}
	out.ArchiveSHA256 = actualSHA

	// 4. Extract safely into staging payload directory.
	extractDir := filepath.Join(stagingDir, "payload")
	if err := os.MkdirAll(extractDir, 0o750); err != nil {
		return out, fmt.Errorf("create extract dir: %w", err)
	}

	switch rel.Format {
	case "zip":
		if err := extractZIPSafe(ctx, artifactFile, extractDir); err != nil {
			return out, fmt.Errorf("safe ZIP extract %s: %w", componentID, err)
		}
	case "targz":
		if _, _, err := SafeExtractTarGz(ctx, artifactFile, extractDir, DefaultToolchainTarLimits()); err != nil {
			return out, fmt.Errorf("safe tar.gz extract %s: %w", componentID, err)
		}
	case "phar":
		dstPhar := filepath.Join(extractDir, "composer.phar")
		if err := copyFile(artifactFile, dstPhar, 0o640); err != nil {
			return out, fmt.Errorf("stage composer.phar: %w", err)
		}
	default:
		return out, fmt.Errorf("unsupported archive format %q", rel.Format)
	}

	// Unwrap single top-level directory (e.g., go/ or node-v22.23.5-win-x64/) when present.
	payloadRoot := unwrapSingleTopDir(extractDir)

	// 5. Generate portable config/shims for PHP & Composer.
	configRelPath := ""
	if componentID == ComponentPHP && m.targetOS == "windows" {
		iniPath, err := writePortablePHPIni(payloadRoot)
		if err != nil {
			return out, err
		}
		if relIni, relErr := filepath.Rel(payloadRoot, iniPath); relErr == nil {
			configRelPath = filepath.ToSlash(relIni)
		}
	}
	if componentID == ComponentComposer {
		phpPath := m.ResolveActivePHPPath(ctx)
		if err := writeComposerShims(payloadRoot, phpPath); err != nil {
			return out, err
		}
	}

	// 6. Locate primary binary inside payloadRoot & hash it.
	binRelPath, err := locatePrimaryBinary(componentID, m.targetOS, payloadRoot)
	if err != nil {
		return out, err
	}
	stagedBinPath := filepath.Join(payloadRoot, filepath.FromSlash(binRelPath))
	binSHA, err := hashFileSHA256(stagedBinPath)
	if err != nil {
		return out, fmt.Errorf("hash primary binary: %w", err)
	}

	// 7. Smoke-verify executable on matching host OS (unless explicitly skipped in cross-OS unit tests).
	smokeLine := "verified archive & binary SHA-256 (cross-platform test skip)"
	if !m.skipSmokeExec && m.targetOS == runtime.GOOS {
		smokeLine, err = m.smokeVerifyBinary(ctx, componentID, stagedBinPath)
		if err != nil {
			return out, fmt.Errorf("smoke verify %s binary: %w", componentID, err)
		}
	}

	// 8. Atomically install into <ToolchainsDir>/<component>/<version> and write manifest.json.
	compRoot := filepath.Join(m.toolchainsDir, componentID)
	if err := os.MkdirAll(compRoot, 0o750); err != nil {
		return out, fmt.Errorf("create component dir: %w", err)
	}
	finalDir := filepath.Join(compRoot, sanitizeVersionDir(rel.Version))
	backupDir := ""
	if _, statErr := os.Stat(finalDir); statErr == nil {
		backupDir = filepath.Join(compRoot, ".backup-"+randomHex(4))
		if err := os.Rename(finalDir, backupDir); err != nil {
			return out, fmt.Errorf("backup previous version: %w", err)
		}
	}
	if err := os.Rename(payloadRoot, finalDir); err != nil {
		if backupDir != "" {
			_ = os.Rename(backupDir, finalDir)
		}
		return out, fmt.Errorf("atomic install %s: %w", componentID, err)
	}
	if backupDir != "" {
		_ = os.RemoveAll(backupDir)
	}

	manifest := ManagedManifest{
		SchemaVersion:       manifestSchemaVersion,
		ComponentID:         componentID,
		Version:             sanitizeVersionDir(rel.Version),
		OS:                  m.targetOS,
		Arch:                m.targetArch,
		SourceURL:           rel.DownloadURL,
		ChecksumSourceURL:   rel.ChecksumSourceURL,
		ArchiveSHA256:       actualSHA,
		BinaryRelPath:       binRelPath,
		BinarySHA256:        binSHA,
		ConfigRelPath:       configRelPath,
		InstalledAtUTC:      m.clk.Now().UTC().Format(time.RFC3339),
		VerifiedVersionLine: smokeLine,
	}
	if err := writeJSONAtomic(filepath.Join(compRoot, "manifest.json"), manifest); err != nil {
		return out, fmt.Errorf("write bootstrap manifest: %w", err)
	}

	finalBinPath := filepath.Join(finalDir, filepath.FromSlash(binRelPath))
	out.Status = "installed"
	out.BinaryPath = finalBinPath
	out.BinarySHA256 = binSHA
	if configRelPath != "" {
		out.ConfigPath = filepath.Join(finalDir, filepath.FromSlash(configRelPath))
	}
	out.SmokeVerifyOutput = smokeLine
	out.Note = fmt.Sprintf("Verified SHA-256 and installed into isolated %s", finalDir)
	return out, nil
}

func (m *Manager) downloadAndVerifySHA256(ctx context.Context, rawURL, dstPath, expectedSHA string) (string, error) {
	expectedNorm := normalizeSHA256(expectedSHA)
	if expectedNorm == "" {
		return "", fmt.Errorf("%w: expected SHA-256 digest is missing or malformed", ErrChecksumMismatch)
	}
	if _, err := ValidateDownloadURL(rawURL, m.allowTestLoopback); err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", fmt.Errorf("build download request: %w", err)
	}
	req.Header.Set("User-Agent", "WALLPHP-Bootstrapper/0.1 (SHA256-Verified)")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %q: %w", rawURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %q: HTTP status %d", rawURL, resp.StatusCode)
	}
	if resp.ContentLength > m.maxDownloadBytes {
		return "", fmt.Errorf("%w: content-length %d exceeds cap %d", ErrDownloadTooLarge, resp.ContentLength, m.maxDownloadBytes)
	}

	outFile, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return "", fmt.Errorf("create download staging file: %w", err)
	}

	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(outFile, hasher), io.LimitReader(resp.Body, m.maxDownloadBytes+1))
	closeErr := outFile.Close()
	if copyErr != nil {
		_ = os.Remove(dstPath)
		return "", fmt.Errorf("stream download %q: %w", rawURL, copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return "", fmt.Errorf("close download file: %w", closeErr)
	}
	if written > m.maxDownloadBytes {
		_ = os.Remove(dstPath)
		return "", fmt.Errorf("%w: download exceeded cap %d bytes", ErrDownloadTooLarge, m.maxDownloadBytes)
	}

	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expectedNorm)) != 1 {
		_ = os.Remove(dstPath)
		return "", fmt.Errorf("%w: expected %s, got %s", ErrChecksumMismatch, expectedNorm, actualSHA)
	}
	return actualSHA, nil
}

func (m *Manager) probePHP(ctx context.Context, offlineMode bool) ComponentStatus {
	autoDL := m.targetOS == "windows" && m.targetArch == "amd64"
	guided := "sudo apt-get update && sudo apt-get install -y php8.3-cli php8.3-sqlite3 php8.3-mbstring php8.3-xml php8.3-curl"
	if m.targetOS == "darwin" {
		guided = "brew install php"
	} else if m.targetOS == "windows" {
		guided = "Auto-download official portable PHP 8.4 NTS x64 via WALLPHP Bootstrapper"
	}

	cs := ComponentStatus{
		ID:               ComponentPHP,
		Name:             "PHP CLI Runtime",
		Category:         "runtime",
		Required:         true,
		Status:           StatusMissing,
		RequiredVersion:  ">=8.3 (with openssl, sodium, pdo_sqlite, mbstring)",
		SourceOrigin:     "https://downloads.php.net/~windows/releases",
		AutoDownloadable: autoDL,
		CanInstallNow:    autoDL && !offlineMode,
		GuidedCommand:    guided,
	}

	// Check managed portable PHP first.
	if mf, binPath, verified := m.lookupManagedBinary(ComponentPHP); mf != nil {
		cs.ManagedPath = binPath
		cs.BinarySHA256 = mf.BinarySHA256
		cs.SHA256Verified = verified
		cs.InstalledAt = mf.InstalledAtUTC
		if verified {
			ver, missingExts := inspectPHPBinary(ctx, binPath)
			if ver != "" {
				cs.DetectedVersion = ver
				cs.ActivePath = binPath
				cs.MissingExtensions = missingExts
				if maj, min, _, ok := parseSemver(ver); ok && phpVersionSatisfiesWALLPHP(maj, min) && len(missingExts) == 0 {
					cs.Status = StatusReadyManaged
					cs.Notes = "Verified WALLPHP-managed portable PHP CLI ready for live encryption & Laravel labs."
					return cs
				}
			}
		}
	}

	// Check system PATH PHP.
	if sysPath, err := exec.LookPath("php"); err == nil {
		ver, missingExts := inspectPHPBinary(ctx, sysPath)
		if ver != "" {
			cs.ActivePath = sysPath
			cs.DetectedVersion = ver
			cs.MissingExtensions = missingExts
			maj, min, _, ok := parseSemver(ver)
			if ok && phpVersionSatisfiesWALLPHP(maj, min) && len(missingExts) == 0 {
				cs.Status = StatusReadySystem
				cs.Notes = "System PHP CLI satisfies version and required crypto/Laravel extensions."
				return cs
			}
			cs.Status = StatusOutdated
			if len(missingExts) > 0 {
				cs.Notes = fmt.Sprintf("System PHP %s is missing extensions: %s", ver, strings.Join(missingExts, ", "))
			} else {
				cs.Notes = fmt.Sprintf("System PHP %s is older than required >=8.3.", ver)
			}
			return cs
		}
	}

	if !autoDL {
		cs.Status = StatusGuidedSystem
		cs.Notes = "Linux/macOS PHP is distributed via OS package manager to match system glibc/OpenSSL ABI."
	} else if offlineMode {
		cs.Status = StatusBlockedOffline
		cs.Notes = "PHP CLI not detected; disable Strict Offline Mode to auto-download official portable PHP 8.4 NTS x64."
	} else {
		cs.Status = StatusMissing
		cs.Notes = "PHP CLI not detected. WALLPHP can auto-download verified portable PHP 8.4 NTS x64 into .wallphp/toolchains/php."
	}
	return cs
}

func (m *Manager) probeComposer(ctx context.Context, offlineMode bool) ComponentStatus {
	cs := ComponentStatus{
		ID:               ComponentComposer,
		Name:             "Composer 2",
		Category:         "package_manager",
		Required:         false,
		Status:           StatusMissing,
		RequiredVersion:  ">=2.7 (PHAR)",
		SourceOrigin:     "https://getcomposer.org",
		AutoDownloadable: true,
		CanInstallNow:    !offlineMode,
		GuidedCommand:    "Auto-download official composer.phar via WALLPHP Bootstrapper",
	}

	if mf, binPath, verified := m.lookupManagedBinary(ComponentComposer); mf != nil {
		cs.ManagedPath = binPath
		cs.BinarySHA256 = mf.BinarySHA256
		cs.SHA256Verified = verified
		cs.InstalledAt = mf.InstalledAtUTC
		if verified {
			cs.ActivePath = binPath
			cs.DetectedVersion = mf.Version
			cs.Status = StatusReadyManaged
			cs.Notes = "Verified WALLPHP-managed portable composer.phar ready."
			return cs
		}
	}

	if sysPath, err := exec.LookPath("composer"); err == nil {
		if out, err := runBoundedProbe(ctx, sysPath, "--version", "--no-ansi"); err == nil {
			cs.ActivePath = sysPath
			if match := composerVerRegex.FindStringSubmatch(out); len(match) > 1 {
				cs.DetectedVersion = match[1]
			} else {
				cs.DetectedVersion = firstLine(out)
			}
			cs.Status = StatusReadySystem
			cs.Notes = "System Composer detected in PATH."
			return cs
		}
	}

	if offlineMode {
		cs.Status = StatusBlockedOffline
		cs.Notes = "Composer not detected; disable Strict Offline Mode to auto-download verified composer.phar."
	} else {
		cs.Status = StatusMissing
		cs.Notes = "Composer not detected. WALLPHP can auto-download SHA-256 verified composer.phar."
	}
	return cs
}

func (m *Manager) probeGo(ctx context.Context, offlineMode bool) ComponentStatus {
	cs := ComponentStatus{
		ID:               ComponentGo,
		Name:             "Go Compiler & Toolchain",
		Category:         "compiler",
		Required:         false,
		Status:           StatusMissing,
		RequiredVersion:  ">=1.24",
		SourceOrigin:     "https://go.dev/dl",
		AutoDownloadable: true,
		CanInstallNow:    !offlineMode,
		GuidedCommand:    "Auto-download official Go portable archive via WALLPHP Bootstrapper",
	}

	if mf, binPath, verified := m.lookupManagedBinary(ComponentGo); mf != nil {
		cs.ManagedPath = binPath
		cs.BinarySHA256 = mf.BinarySHA256
		cs.SHA256Verified = verified
		cs.InstalledAt = mf.InstalledAtUTC
		if verified {
			cs.ActivePath = binPath
			cs.DetectedVersion = mf.Version
			if out, err := runBoundedProbe(ctx, binPath, "version"); err == nil {
				if match := goVerRegex.FindStringSubmatch(out); len(match) > 1 {
					cs.DetectedVersion = match[1]
				}
			}
			cs.Status = StatusReadyManaged
			cs.Notes = "Verified WALLPHP-managed portable Go compiler ready."
			return cs
		}
	}

	if sysPath, err := exec.LookPath("go"); err == nil {
		if out, err := runBoundedProbe(ctx, sysPath, "version"); err == nil {
			cs.ActivePath = sysPath
			if match := goVerRegex.FindStringSubmatch(out); len(match) > 1 {
				cs.DetectedVersion = match[1]
				if maj, min, _, ok := parseSemver(match[1]); ok && goVersionSatisfiesWALLPHP(maj, min) {
					cs.Status = StatusReadySystem
					cs.Notes = "System Go compiler satisfies >=1.24."
					return cs
				}
				cs.Status = StatusOutdated
				cs.Notes = fmt.Sprintf("System Go %s is older than required >=1.24.", match[1])
				return cs
			}
		}
	}

	if offlineMode {
		cs.Status = StatusBlockedOffline
		cs.Notes = "Go compiler not detected; disable Strict Offline Mode to auto-download verified Go toolchain."
	} else {
		cs.Status = StatusMissing
		cs.Notes = "Go compiler not detected. WALLPHP can auto-download official SHA-256 verified Go portable toolchain."
	}
	return cs
}

func (m *Manager) probeNode(ctx context.Context, offlineMode bool) ComponentStatus {
	cs := ComponentStatus{
		ID:               ComponentNode,
		Name:             "Node.js LTS & npm",
		Category:         "compiler",
		Required:         false,
		Status:           StatusMissing,
		RequiredVersion:  "^22.22.2 || ^24.15.0 || >=26.0.0",
		SourceOrigin:     "https://nodejs.org/dist",
		AutoDownloadable: true,
		CanInstallNow:    !offlineMode,
		GuidedCommand:    "Auto-download official Node.js LTS portable archive via WALLPHP Bootstrapper",
	}

	if mf, binPath, verified := m.lookupManagedBinary(ComponentNode); mf != nil {
		cs.ManagedPath = binPath
		cs.BinarySHA256 = mf.BinarySHA256
		cs.SHA256Verified = verified
		cs.InstalledAt = mf.InstalledAtUTC
		if verified {
			cs.ActivePath = binPath
			cs.DetectedVersion = mf.Version
			if out, err := runBoundedProbe(ctx, binPath, "-v"); err == nil {
				if match := nodeVerRegex.FindStringSubmatch(out); len(match) > 1 {
					cs.DetectedVersion = match[1]
				}
			}
			cs.Status = StatusReadyManaged
			cs.Notes = "Verified WALLPHP-managed portable Node.js LTS runtime ready."
			return cs
		}
	}

	if sysPath, err := exec.LookPath("node"); err == nil {
		if out, err := runBoundedProbe(ctx, sysPath, "-v"); err == nil {
			cs.ActivePath = sysPath
			if match := nodeVerRegex.FindStringSubmatch(out); len(match) > 1 {
				cs.DetectedVersion = match[1]
				if maj, min, pat, ok := parseSemver(match[1]); ok && nodeVersionSatisfiesWALLPHP(maj, min, pat) {
					cs.Status = StatusReadySystem
					cs.Notes = "System Node.js satisfies Vite 8 & Vitest 5 requirements."
					return cs
				}
				cs.Status = StatusOutdated
				cs.Notes = fmt.Sprintf("System Node.js v%s is older than recommended >=22.22.2 for full UI/test tooling.", match[1])
				return cs
			}
		}
	}

	if offlineMode {
		cs.Status = StatusBlockedOffline
		cs.Notes = "Node.js not detected; disable Strict Offline Mode to auto-download verified Node.js LTS."
	} else {
		cs.Status = StatusMissing
		cs.Notes = "Node.js not detected. WALLPHP can auto-download official SHA-256 verified Node.js LTS."
	}
	return cs
}

func (m *Manager) probeGit(ctx context.Context) ComponentStatus {
	guided := "sudo apt-get install -y git"
	if m.targetOS == "windows" {
		guided = "winget install Git.Git"
	} else if m.targetOS == "darwin" {
		guided = "xcode-select --install"
	}
	cs := ComponentStatus{
		ID:               ComponentGit,
		Name:             "Git VCS",
		Category:         "vcs",
		Required:         false,
		Status:           StatusGuidedSystem,
		RequiredVersion:  ">=2.30",
		SourceOrigin:     "System package manager",
		AutoDownloadable: false,
		CanInstallNow:    false,
		GuidedCommand:    guided,
	}
	if sysPath, err := exec.LookPath("git"); err == nil {
		if out, err := runBoundedProbe(ctx, sysPath, "--version"); err == nil {
			cs.ActivePath = sysPath
			if match := gitVerRegex.FindStringSubmatch(out); len(match) > 1 {
				cs.DetectedVersion = match[1]
			} else {
				cs.DetectedVersion = firstLine(out)
			}
			cs.Status = StatusReadySystem
			cs.Notes = "System Git detected in PATH."
			return cs
		}
	}
	cs.Notes = "Optional for standalone GUI use; install via OS package manager if cloning repositories."
	return cs
}

func (m *Manager) probeRust(ctx context.Context) ComponentStatus {
	guided := "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
	if m.targetOS == "windows" {
		guided = "winget install Rustlang.Rustup"
	}
	cs := ComponentStatus{
		ID:               ComponentRust,
		Name:             "Rust Compiler (rustc + cargo)",
		Category:         "compiler",
		Required:         false,
		Status:           StatusGuidedSystem,
		RequiredVersion:  ">=1.75",
		SourceOrigin:     "https://rustup.rs",
		AutoDownloadable: false,
		CanInstallNow:    false,
		GuidedCommand:    guided,
	}
	if rustcPath, err := exec.LookPath("rustc"); err == nil {
		if out, err := runBoundedProbe(ctx, rustcPath, "--version"); err == nil {
			cs.ActivePath = rustcPath
			if match := rustVerRegex.FindStringSubmatch(out); len(match) > 1 {
				cs.DetectedVersion = match[1]
			} else {
				cs.DetectedVersion = firstLine(out)
			}
			cargoReady := ""
			if cargoPath, cErr := exec.LookPath("cargo"); cErr == nil {
				if cOut, cErr2 := runBoundedProbe(ctx, cargoPath, "--version"); cErr2 == nil {
					cargoReady = " + " + firstLine(cOut)
				}
			}
			cs.Status = StatusReadySystem
			cs.Notes = "System Rust compiler detected for building WALLPHP Native Crypto Core & Rust Code Studio targets" + cargoReady + "."
			return cs
		}
	}
	cs.Notes = "Required to compile WALLPHP's first-party Rust cryptographic core (native/wallphp-crypto-rs) from source."
	return cs
}

func (m *Manager) probeNativeEngine(ctx context.Context) ComponentStatus {
	guided := "make build-native"
	if m.targetOS == "windows" {
		guided = "cargo build --manifest-path native/wallphp-crypto-rs/Cargo.toml --release"
	}
	cs := ComponentStatus{
		ID:               ComponentNativeEngine,
		Name:             "WALLPHP Native Engine (WPHP01)",
		Category:         "native_engine",
		Required:         false,
		Status:           StatusGuidedSystem,
		RequiredVersion:  "0.1.0 (First-Party)",
		SourceOrigin:     "Built locally (100% WALLPHP proprietary — zero third-party license)",
		AutoDownloadable: false,
		CanInstallNow:    false,
		GuidedCommand:    guided,
	}
	exeName := "wallphp-encoder"
	loaderName := "wallphp_loader.so"
	if m.targetOS == "windows" {
		exeName = "wallphp-encoder.exe"
		loaderName = "php_wallphp.dll"
	}
	searchDirs := make([]string, 0, 6)
	if cwd, err := os.Getwd(); err == nil {
		searchDirs = append(searchDirs,
			filepath.Join(cwd, "bin", "native"),
			filepath.Join(cwd, "native", "wallphp-crypto-rs", "target", "release"),
		)
	}
	if self, err := os.Executable(); err == nil {
		dir := filepath.Dir(self)
		searchDirs = append(searchDirs, filepath.Join(dir, "native"), dir)
	}
	var encPath, loaderPath string
	for _, d := range searchDirs {
		if encPath == "" {
			p := filepath.Join(d, exeName)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				encPath = p
			}
		}
		if loaderPath == "" {
			p := filepath.Join(d, loaderName)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				loaderPath = p
			}
		}
	}
	if encPath == "" {
		if p, err := exec.LookPath(exeName); err == nil {
			encPath = p
		}
	}
	if encPath != "" {
		verOut, err := runBoundedProbe(ctx, encPath, "version")
		if err == nil {
			cs.ActivePath = encPath
			cs.DetectedVersion = firstLine(verOut)
			cs.Status = StatusReadySystem
			if loaderPath != "" {
				cs.Notes = fmt.Sprintf("100%% first-party encoder & Zend loader ready (%s). Zero PHPcube/ionCube licenses required.", filepath.Base(loaderPath))
			} else {
				cs.Notes = "100% first-party Rust encoder ready. Compile native/wallphp-zend-ext for target PHP minor ABI to enable native Zend loading."
			}
			return cs
		}
	}
	cs.Notes = "100% first-party WALLPHP Rust encoder + native PHP Zend extension (zero third-party licenses). Build locally with: " + guided
	return cs
}

func (m *Manager) vendorBoundaryComponent(id, name, origin, note string) ComponentStatus {
	return ComponentStatus{
		ID:               id,
		Name:             name,
		Category:         "vendor_encoder",
		Required:         false,
		Status:           StatusVendorLicensed,
		RequiredVersion:  "Customer-licensed vendor release",
		SourceOrigin:     origin,
		AutoDownloadable: false,
		CanInstallNow:    false,
		Notes:            note,
	}
}

func (m *Manager) readManagedManifest(componentID string) (*ManagedManifest, bool) {
	mfPath := filepath.Join(m.toolchainsDir, componentID, "manifest.json")
	raw, err := os.ReadFile(mfPath)
	if err != nil {
		return nil, false
	}
	var mf ManagedManifest
	if err := json.Unmarshal(raw, &mf); err != nil {
		return nil, false
	}
	if mf.ComponentID != componentID || mf.Version == "" || mf.BinaryRelPath == "" {
		return nil, false
	}
	return &mf, true
}

func (m *Manager) lookupManagedBinary(componentID string) (*ManagedManifest, string, bool) {
	mf, ok := m.readManagedManifest(componentID)
	if !ok {
		return nil, "", false
	}
	binPath := filepath.Join(m.toolchainsDir, componentID, mf.Version, filepath.FromSlash(mf.BinaryRelPath))
	actual, err := hashFileSHA256(binPath)
	if err != nil {
		return mf, binPath, false
	}
	verified := subtle.ConstantTimeCompare([]byte(strings.ToLower(actual)), []byte(strings.ToLower(mf.BinarySHA256))) == 1
	return mf, binPath, verified
}

func inspectPHPBinary(ctx context.Context, phpPath string) (string, []string) {
	vOut, err := runBoundedProbe(ctx, phpPath, "-v")
	if err != nil {
		return "", nil
	}
	ver := ""
	if match := phpVerRegex.FindStringSubmatch(vOut); len(match) > 1 {
		ver = match[1]
	} else {
		ver = firstLine(vOut)
	}
	mOut, err := runBoundedProbe(ctx, phpPath, "-m")
	if err != nil {
		return ver, nil
	}
	loaded := make(map[string]struct{})
	for _, line := range strings.Split(strings.ReplaceAll(mOut, "\r\n", "\n"), "\n") {
		mod := strings.ToLower(strings.TrimSpace(line))
		if mod != "" && !strings.HasPrefix(mod, "[") {
			loaded[mod] = struct{}{}
		}
	}
	var missing []string
	for _, req := range requiredPHPExtensions {
		if _, ok := loaded[req]; !ok {
			missing = append(missing, req)
		}
	}
	return ver, missing
}

func (m *Manager) smokeVerifyBinary(ctx context.Context, componentID, binPath string) (string, error) {
	switch componentID {
	case ComponentPHP:
		out, err := runBoundedProbe(ctx, binPath, "-v")
		if err != nil {
			return "", err
		}
		return firstLine(out), nil
	case ComponentGo:
		out, err := runBoundedProbe(ctx, binPath, "version")
		if err != nil {
			return "", err
		}
		return firstLine(out), nil
	case ComponentNode:
		out, err := runBoundedProbe(ctx, binPath, "-v")
		if err != nil {
			return "", err
		}
		return firstLine(out), nil
	case ComponentComposer:
		phpPath := m.ResolveActivePHPPath(ctx)
		if phpPath == "" {
			return "composer.phar SHA-256 verified (install PHP CLI to execute Composer)", nil
		}
		out, err := runBoundedProbe(ctx, phpPath, binPath, "--version", "--no-ansi")
		if err != nil {
			return "", err
		}
		return firstLine(out), nil
	default:
		return "", fmt.Errorf("unknown component %q", componentID)
	}
}

func locatePrimaryBinary(componentID, targetOS, rootDir string) (string, error) {
	var candidates []string
	switch componentID {
	case ComponentPHP:
		if targetOS == "windows" {
			candidates = []string{"php.exe", "bin/php.exe"}
		} else {
			candidates = []string{"bin/php", "php"}
		}
	case ComponentComposer:
		candidates = []string{"composer.phar"}
	case ComponentGo:
		if targetOS == "windows" {
			candidates = []string{"bin/go.exe", "go/bin/go.exe"}
		} else {
			candidates = []string{"bin/go", "go/bin/go"}
		}
	case ComponentNode:
		if targetOS == "windows" {
			candidates = []string{"node.exe", "bin/node.exe"}
		} else {
			candidates = []string{"bin/node", "node"}
		}
	default:
		return "", fmt.Errorf("unknown component %q", componentID)
	}
	for _, rel := range candidates {
		full := filepath.Join(rootDir, filepath.FromSlash(rel))
		if info, err := os.Stat(full); err == nil && !info.IsDir() {
			return rel, nil
		}
	}
	return "", fmt.Errorf("expected primary binary for %s not found in extracted archive (checked: %s)", componentID, strings.Join(candidates, ", "))
}

func unwrapSingleTopDir(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || !entries[0].IsDir() {
		return dir
	}
	return filepath.Join(dir, entries[0].Name())
}

func runBoundedProbe(ctx context.Context, bin string, args ...string) (string, error) {
	probeCtx, cancel := context.WithTimeout(ctx, probeCmdTimeout)
	defer cancel()

	cmd := exec.CommandContext(probeCtx, bin, args...)
	var buf limitedBuffer
	buf.limit = maxProbeOutputBytes
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Run(); err != nil {
		return buf.String(), err
	}
	return buf.String(), nil
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len() < l.limit {
		remain := l.limit - l.buf.Len()
		if len(p) > remain {
			_, _ = l.buf.Write(p[:remain])
		} else {
			_, _ = l.buf.Write(p)
		}
	}
	return len(p), nil
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func writeJSONAtomic(path string, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := path + ".tmp-" + randomHex(4)
	if err := os.WriteFile(tmp, raw, 0o640); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func sanitizeVersionDir(v string) string {
	cleaned := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, strings.TrimSpace(v))
	if cleaned == "" || cleaned == "." || cleaned == ".." {
		return "latest"
	}
	return cleaned
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "0000"
	}
	return hex.EncodeToString(b)
}

func firstLine(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n"))
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		return strings.TrimSpace(s[:idx])
	}
	return s
}

func normalizeRequestedComponents(list []string) map[string]struct{} {
	out := make(map[string]struct{})
	for _, raw := range list {
		id := strings.ToLower(strings.TrimSpace(raw))
		if id != "" {
			out[id] = struct{}{}
		}
	}
	return out
}

func componentDisplayName(id string) string {
	switch id {
	case ComponentPHP:
		return "PHP CLI Runtime"
	case ComponentComposer:
		return "Composer 2"
	case ComponentGo:
		return "Go Compiler & Toolchain"
	case ComponentRust:
		return "Rust Compiler (rustc + cargo)"
	case ComponentNode:
		return "Node.js LTS & npm"
	case ComponentNativeEngine:
		return "WALLPHP Native Engine (WPHP01)"
	case ComponentGit:
		return "Git VCS"
	case ComponentPHPcube:
		return "PHPcube Encoder / Loader"
	case ComponentIonCube:
		return "ionCube Encoder 15 / Loader"
	default:
		return id
	}
}

// SortedComponentIDs returns the deterministic component display order.
func SortedComponentIDs() []string {
	ids := []string{ComponentPHP, ComponentComposer, ComponentGo, ComponentRust, ComponentNode, ComponentNativeEngine, ComponentGit}
	sort.Strings(ids[:0])
	return ids
}
