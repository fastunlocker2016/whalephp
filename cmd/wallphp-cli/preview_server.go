package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/aipolicy"
	"github.com/fastunlocker2016/whalephp/internal/app"
	"github.com/fastunlocker2016/whalephp/internal/config"
)

const (
	defaultPreviewAddr     = "127.0.0.1:4173"
	defaultPreviewDistDir  = "frontend/dist"
	maxPreviewRPCBodyBytes = 1 << 20 // 1 MiB strict RPC payload cap
)

func cmdServePreview(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("serve-preview", flag.ContinueOnError)
	fs.SetOutput(stderr)

	addr := fs.String("addr", defaultPreviewAddr, "Loopback listen address (127.0.0.1 or localhost ONLY)")
	distDir := fs.String("dist", defaultPreviewDistDir, "Directory containing built Svelte SPA static assets")
	dataDir := fs.String("data-dir", "", "WALLPHP local data directory (uses isolated temporary dir if omitted)")

	if err := fs.Parse(args); err != nil {
		return exitError
	}

	if err := validateLoopbackAddr(*addr); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}
	if strings.TrimSpace(*distDir) == "" {
		fmt.Fprintln(stderr, "error: --dist must not be empty")
		return exitError
	}
	if err := rejectTraversalOrNUL(*distDir); err != nil {
		fmt.Fprintf(stderr, "error: invalid --dist: %v\n", err)
		return exitError
	}

	absDist, err := filepath.Abs(strings.TrimSpace(*distDir))
	if err != nil {
		fmt.Fprintf(stderr, "error: resolve --dist: %v\n", err)
		return exitError
	}
	distInfo, err := os.Lstat(absDist)
	if err != nil {
		fmt.Fprintf(stderr, "error: inspect --dist %q: %v\n", absDist, err)
		return exitError
	}
	if distInfo.Mode()&os.ModeSymlink != 0 || !distInfo.IsDir() {
		fmt.Fprintf(stderr, "error: --dist %q must be an existing regular non-symlink directory\n", absDist)
		return exitError
	}

	effectiveDataDir := strings.TrimSpace(*dataDir)
	cleanupDataDir := false
	if effectiveDataDir == "" {
		tmpDir, tmpErr := os.MkdirTemp("", "wallphp-preview-data-*")
		if tmpErr != nil {
			fmt.Fprintf(stderr, "error: create temporary data dir: %v\n", tmpErr)
			return exitError
		}
		effectiveDataDir = tmpDir
		cleanupDataDir = true
	} else if err := rejectTraversalOrNUL(effectiveDataDir); err != nil {
		fmt.Fprintf(stderr, "error: invalid --data-dir: %v\n", err)
		return exitError
	}
	if cleanupDataDir {
		defer func() { _ = os.RemoveAll(effectiveDataDir) }()
	}

	repoRoot, _ := os.Getwd()
	cfg := config.DefaultDesktopConfig(effectiveDataDir)
	desktop, err := app.NewDesktopApp(cfg, repoRoot)
	if err != nil {
		fmt.Fprintf(stderr, "error: initialize WALLPHP desktop core: %v\n", err)
		return exitError
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	desktop.Startup(ctx)
	defer desktop.Shutdown(context.Background())

	ln, err := net.Listen("tcp", strings.TrimSpace(*addr))
	if err != nil {
		fmt.Fprintf(stderr, "error: bind loopback %s: %v\n", *addr, err)
		return exitError
	}

	srv := &http.Server{
		Handler:           newPreviewHandler(desktop, absDist),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      240 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	fmt.Fprintf(stdout, "WALLPHP Local Preview RPC Server listening on http://%s (loopback-only, dist=%s)\n", ln.Addr().String(), absDist)

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		return exitOK
	case serveErr := <-errCh:
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			fmt.Fprintf(stderr, "error: preview server failed: %v\n", serveErr)
			return exitError
		}
		return exitOK
	}
}

// validateLoopbackAddr enforces strict loopback-only binding (127.0.0.1 or localhost ONLY).
// Binding to 0.0.0.0, ::, wildcard, or external interfaces is unconditionally refused.
func validateLoopbackAddr(rawAddr string) error {
	trimmed := strings.TrimSpace(rawAddr)
	if trimmed == "" {
		return errors.New("listen address must not be empty")
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", rawAddr, err)
	}
	hostLower := strings.ToLower(strings.TrimSpace(host))
	if hostLower != "127.0.0.1" && hostLower != "localhost" {
		return fmt.Errorf("security invariant: serve-preview permits loopback addresses (127.0.0.1 or localhost) ONLY; refusing %q", rawAddr)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid port %q in listen address %q", portStr, rawAddr)
	}
	return nil
}

// newPreviewHandler constructs the hardened HTTP handler serving GET /api/health,
// POST /api/rpc/<MethodName> for all 48 DesktopApp methods, and static SPA assets from distDir.
func newPreviewHandler(desktop *app.DesktopApp, distDir string) http.Handler {
	canonicalDist := distDir
	if abs, err := filepath.Abs(distDir); err == nil {
		if eval, evalErr := filepath.EvalSymlinks(abs); evalErr == nil {
			canonicalDist = filepath.Clean(eval)
		} else {
			canonicalDist = filepath.Clean(abs)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed; use GET")
			return
		}
		writeRPCJSON(w, http.StatusOK, map[string]any{
			"ok":      true,
			"mode":    "live-rpc",
			"methods": 48,
		})
	})

	mux.HandleFunc("/api/export/", func(w http.ResponseWriter, r *http.Request) {
		handlePreviewZipExport(w, r, desktop)
	})

	mux.HandleFunc("/api/rpc/", func(w http.ResponseWriter, r *http.Request) {
		handlePreviewRPC(w, r, desktop)
	})

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		writeRPCError(w, http.StatusNotFound, "api endpoint not found")
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		servePreviewSPA(w, r, canonicalDist)
	})

	return aipolicy.AIPolicyHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	}))
}

func handlePreviewZipExport(w http.ResponseWriter, r *http.Request, desktop *app.DesktopApp) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed; use GET")
		return
	}
	if desktop == nil {
		writeRPCError(w, http.StatusServiceUnavailable, "desktop core is not initialized")
		return
	}
	batchID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/export/"), ".zip")
	dto, err := desktop.ExportEncryptedBatchZip(batchID)
	if err != nil {
		writeRPCError(w, http.StatusBadRequest, err.Error())
		return
	}
	raw, err := base64.StdEncoding.DecodeString(dto.ContentBase64)
	if err != nil {
		writeRPCError(w, http.StatusInternalServerError, "failed to decode export archive")
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", dto.FileName))
	w.Header().Set("X-WALLPHP-SHA256", dto.SHA256)
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func handlePreviewRPC(w http.ResponseWriter, r *http.Request, desktop *app.DesktopApp) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed; use POST")
		return
	}
	if desktop == nil {
		writeRPCError(w, http.StatusServiceUnavailable, "desktop core is not initialized")
		return
	}

	method := strings.TrimPrefix(r.URL.Path, "/api/rpc/")
	if method == "" || strings.Contains(method, "/") {
		writeRPCError(w, http.StatusNotFound, "unknown rpc method")
		return
	}

	bodyCap := int64(maxPreviewRPCBodyBytes)
	if method == "AutoImportAndEncrypt" {
		bodyCap = 48 << 20 // 48 MiB cap strictly for multi-file base64 PHP uploads
	}
	r.Body = http.MaxBytesReader(w, r.Body, bodyCap)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeRPCError(w, http.StatusRequestEntityTooLarge, "request body exceeds size limit")
			return
		}
		writeRPCError(w, http.StatusBadRequest, "failed to read request body")
		return
	}

	result, status, callErr := dispatchPreviewRPC(desktop, method, body)
	if callErr != nil {
		writeRPCError(w, status, callErr.Error())
		return
	}
	writeRPCJSON(w, http.StatusOK, result)
}

func dispatchPreviewRPC(desktop *app.DesktopApp, method string, body []byte) (any, int, error) {
	switch method {
	// Zero-argument methods (8)
	case "GetOverview":
		if err := validateZeroArgBody(body); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.GetOverview()
		return res, http.StatusBadRequest, err

	case "ListProjects":
		if err := validateZeroArgBody(body); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.ListProjects()
		return res, http.StatusBadRequest, err

	case "ListJobs":
		if err := validateZeroArgBody(body); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.ListJobs()
		return res, http.StatusBadRequest, err

	case "ListPluginsAndSkills":
		if err := validateZeroArgBody(body); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.ListPluginsAndSkills()
		return res, http.StatusBadRequest, err

	case "GetBillingStatus":
		if err := validateZeroArgBody(body); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.GetBillingStatus()
		return res, http.StatusBadRequest, err

	case "GetPrivacyPolicy":
		if err := validateZeroArgBody(body); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.GetPrivacyPolicy()
		return res, http.StatusBadRequest, err

	case "GetVendorPreflight":
		if err := validateZeroArgBody(body); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.GetVendorPreflight()
		return res, http.StatusBadRequest, err

	case "RunLiveProtectionDemo":
		if err := validateZeroArgBody(body); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.RunLiveProtectionDemo()
		return res, http.StatusBadRequest, err

	// Single-DTO struct methods (12)
	case "AddProject":
		var req app.AddProjectRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.AddProject(req)
		return res, http.StatusBadRequest, err

	case "RunInspection":
		var req app.RunInspectionRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.RunInspection(req)
		return res, http.StatusBadRequest, err

	case "GenerateAIDirectives":
		var req app.AIDirectiveProfile
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.GenerateAIDirectives(req)
		return res, http.StatusBadRequest, err

	case "RunAntiNullingAudit":
		var payload struct {
			app.AntiNullingAuditRequest
			RootPath string `json:"rootPath"`
		}
		if err := decodeRPCJSON(body, &payload); err != nil {
			return nil, http.StatusBadRequest, err
		}
		req := payload.AntiNullingAuditRequest
		if strings.TrimSpace(req.TargetPath) == "" {
			req.TargetPath = payload.RootPath
		}
		res, err := desktop.RunAntiNullingAudit(req)
		return res, http.StatusBadRequest, err

	case "UpdateConsentPreferences":
		var req app.ConsentPreferences
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.UpdateConsentPreferences(req)
		return res, http.StatusBadRequest, err

	case "PlanProtection":
		var req app.ProtectionPlanRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.PlanProtection(req)
		return res, http.StatusBadRequest, err

	case "ExecuteProtection":
		var req app.ProtectionExecuteRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.ExecuteProtection(req)
		return res, http.StatusBadRequest, err

	case "RunLivePHPValidation":
		var req app.LivePHPValidationRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.RunLivePHPValidation(req)
		return res, http.StatusBadRequest, err

	case "PlanLaravelGeneration":
		var req app.LaravelGenerateRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.PlanLaravelGeneration(req)
		return res, http.StatusBadRequest, err

	case "GenerateLaravelApp":
		var req app.LaravelGenerateRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.GenerateLaravelApp(req)
		return res, http.StatusBadRequest, err

	case "AuditLaravelSecurity":
		var payload struct {
			app.LaravelSecurityAuditRequest
			RootPath string `json:"rootPath"`
			Path     string `json:"path"`
		}
		if err := decodeRPCJSON(body, &payload); err != nil {
			return nil, http.StatusBadRequest, err
		}
		req := payload.LaravelSecurityAuditRequest
		if strings.TrimSpace(req.TargetPath) == "" {
			if strings.TrimSpace(payload.RootPath) != "" {
				req.TargetPath = payload.RootPath
			} else {
				req.TargetPath = payload.Path
			}
		}
		res, err := desktop.AuditLaravelSecurity(req)
		return res, http.StatusBadRequest, err

	case "RunLiveLaravelProtectionDemo":
		var req app.LiveLaravelDemoRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.RunLiveLaravelProtectionDemo(req)
		return res, http.StatusBadRequest, err

	case "GetEnvironmentStatus":
		if err := validateZeroArgBody(body); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.GetEnvironmentStatus()
		return res, http.StatusBadRequest, err

	case "VerifyManagedToolchains":
		if err := validateZeroArgBody(body); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.VerifyManagedToolchains()
		return res, http.StatusBadRequest, err

	case "PlanEnvironmentBootstrap":
		var req app.EnvironmentBootstrapRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.PlanEnvironmentBootstrap(req)
		return res, http.StatusBadRequest, err

	case "RunEnvironmentBootstrap":
		var req app.EnvironmentBootstrapRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.RunEnvironmentBootstrap(req)
		return res, http.StatusBadRequest, err

	case "RemoveManagedToolchain":
		var p struct {
			ComponentID string `json:"componentId"`
			ID          string `json:"id"`
		}
		if err := decodeRPCJSON(body, &p); err != nil {
			return nil, http.StatusBadRequest, err
		}
		compID := strings.TrimSpace(p.ComponentID)
		if compID == "" {
			compID = strings.TrimSpace(p.ID)
		}
		res, err := desktop.RemoveManagedToolchain(compID)
		return res, http.StatusBadRequest, err

	// Primitive / multi-argument methods (6)
	case "RenameProject":
		var p struct {
			ID      string `json:"id"`
			NewName string `json:"newName"`
			Name    string `json:"name"`
		}
		if err := decodeRPCJSON(body, &p); err != nil {
			return nil, http.StatusBadRequest, err
		}
		newName := p.NewName
		if strings.TrimSpace(newName) == "" {
			newName = p.Name
		}
		res, err := desktop.RenameProject(p.ID, newName)
		return res, http.StatusBadRequest, err

	case "RemoveProject":
		var p struct {
			ID string `json:"id"`
		}
		if err := decodeRPCJSON(body, &p); err != nil {
			return nil, http.StatusBadRequest, err
		}
		if err := desktop.RemoveProject(p.ID); err != nil {
			return nil, http.StatusBadRequest, err
		}
		return map[string]any{}, http.StatusOK, nil

	case "CancelJob":
		var p struct {
			JobID string `json:"jobId"`
			ID    string `json:"id"`
		}
		if err := decodeRPCJSON(body, &p); err != nil {
			return nil, http.StatusBadRequest, err
		}
		jobID := p.JobID
		if strings.TrimSpace(jobID) == "" {
			jobID = p.ID
		}
		res, err := desktop.CancelJob(jobID)
		return res, http.StatusBadRequest, err

	case "InspectPHPRuntime":
		var p struct {
			BinaryPath string `json:"binaryPath"`
			PHPPath    string `json:"phpPath"`
		}
		if err := decodeRPCJSON(body, &p); err != nil {
			return nil, http.StatusBadRequest, err
		}
		bin := p.BinaryPath
		if strings.TrimSpace(bin) == "" {
			bin = p.PHPPath
		}
		res, err := desktop.InspectPHPRuntime(bin)
		return res, http.StatusBadRequest, err

	case "TogglePlugin":
		var p struct {
			ID       string `json:"id"`
			PluginID string `json:"pluginId"`
			Enabled  bool   `json:"enabled"`
		}
		if err := decodeRPCJSON(body, &p); err != nil {
			return nil, http.StatusBadRequest, err
		}
		id := p.ID
		if strings.TrimSpace(id) == "" {
			id = p.PluginID
		}
		res, err := desktop.TogglePlugin(id, p.Enabled)
		return res, http.StatusBadRequest, err

	case "VerifyLicensePayload":
		var p struct {
			PayloadJSON string `json:"payloadJson"`
		}
		if err := decodeRPCJSON(body, &p); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.VerifyLicensePayload(p.PayloadJSON)
		return res, http.StatusBadRequest, err

	case "ActivateLicenseOnline":
		var req app.OnlineActivateRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.ActivateLicenseOnline(req)
		return res, http.StatusBadRequest, err

	case "RefreshLicenseOnline":
		var req app.OnlineRefreshRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.RefreshLicenseOnline(req)
		return res, http.StatusBadRequest, err

	case "DeactivateLicenseOnline":
		var req app.OnlineDeactivateRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.DeactivateLicenseOnline(req)
		return res, http.StatusBadRequest, err

	case "SyncRevocationList":
		var p struct {
			OwnerAPIURL string `json:"ownerApiUrl"`
		}
		if err := decodeRPCJSON(body, &p); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.SyncRevocationList(p.OwnerAPIURL)
		return res, http.StatusBadRequest, err

	case "IssueRuntimeAppLicense":
		var req app.RuntimeAppLicenseRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.IssueRuntimeAppLicense(req)
		return res, http.StatusBadRequest, err

	case "SignRevocationListLocal":
		var req app.SignCRLRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.SignRevocationListLocal(req)
		return res, http.StatusBadRequest, err

	case "CheckFeatureGate":
		var p struct {
			Feature string `json:"feature"`
		}
		if err := decodeRPCJSON(body, &p); err != nil {
			return nil, http.StatusBadRequest, err
		}
		return desktop.CheckFeatureGate(p.Feature), http.StatusOK, nil

	case "GetNativeEngineStatus":
		if err := validateZeroArgBody(body); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.GetNativeEngineStatus()
		return res, http.StatusInternalServerError, err

	case "RunLiveNativeProtectionDemo":
		if err := validateZeroArgBody(body); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.RunLiveNativeProtectionDemo()
		return res, http.StatusBadRequest, err

	case "GetAutoWorkspaceInfo":
		if err := validateZeroArgBody(body); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.GetAutoWorkspaceInfo()
		return res, http.StatusInternalServerError, err

	case "PickLocalPHPFiles":
		var p struct {
			Mode string `json:"mode"`
		}
		if err := decodeRPCJSON(body, &p); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.PickLocalPHPFiles(p.Mode)
		return res, http.StatusBadRequest, err

	case "AutoImportAndEncrypt":
		var req app.AutoEncryptRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.AutoImportAndEncrypt(req)
		return res, http.StatusBadRequest, err

	case "ListAutoEncryptHistory":
		if err := validateZeroArgBody(body); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.ListAutoEncryptHistory()
		return res, http.StatusInternalServerError, err

	case "ExportEncryptedBatchZip":
		var p struct {
			BatchID string `json:"batchId"`
			ID      string `json:"id"`
		}
		if err := decodeRPCJSON(body, &p); err != nil {
			return nil, http.StatusBadRequest, err
		}
		id := strings.TrimSpace(p.BatchID)
		if id == "" {
			id = strings.TrimSpace(p.ID)
		}
		res, err := desktop.ExportEncryptedBatchZip(id)
		return res, http.StatusBadRequest, err

	case "PlanProjectGeneration":
		var req app.MultiLangGenerateRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.PlanProjectGeneration(req)
		return res, http.StatusBadRequest, err

	case "GenerateMultiLangProject":
		var req app.MultiLangGenerateRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.GenerateMultiLangProject(req)
		return res, http.StatusBadRequest, err

	case "VerifyGeneratedProject":
		var req app.MultiLangVerifyRequest
		if err := decodeRPCJSON(body, &req); err != nil {
			return nil, http.StatusBadRequest, err
		}
		res, err := desktop.VerifyGeneratedProject(req)
		return res, http.StatusBadRequest, err

	default:
		return nil, http.StatusNotFound, fmt.Errorf("unknown rpc method %q", method)
	}
}

func validateZeroArgBody(body []byte) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil
	}
	var obj map[string]any
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return errors.New("invalid JSON request body")
	}
	return nil
}

func decodeRPCJSON(body []byte, dst any) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		trimmed = []byte("{}")
	}
	if err := json.Unmarshal(trimmed, dst); err != nil {
		return errors.New("invalid JSON request body")
	}
	return nil
}

func writeRPCJSON(w http.ResponseWriter, status int, payload any) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"failed to encode response"}` + "\n"))
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func writeRPCError(w http.ResponseWriter, status int, msg string) {
	writeRPCJSON(w, status, map[string]string{"error": msg})
}

func servePreviewSPA(w http.ResponseWriter, r *http.Request, canonicalDist string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeRPCError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	rawPath := r.URL.Path
	rawEscapedLower := strings.ToLower(r.URL.RawPath)
	if strings.ContainsRune(rawPath, '\x00') || strings.Contains(rawPath, "\\") ||
		strings.Contains(rawEscapedLower, "%00") || strings.Contains(rawEscapedLower, "%5c") || strings.Contains(rawEscapedLower, "%2e%2e") {
		http.Error(w, "invalid path", http.StatusBadRequest)
		return
	}
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == ".." {
			http.Error(w, "invalid path", http.StatusBadRequest)
			return
		}
	}

	cleanPath := path.Clean("/" + rawPath)
	rel := strings.TrimPrefix(cleanPath, "/")

	if rel != "" {
		candidate := filepath.Join(canonicalDist, filepath.FromSlash(rel))
		if safeTarget, ok := resolveContainedRegularFile(canonicalDist, candidate); ok {
			http.ServeFile(w, r, safeTarget)
			return
		}
	}

	indexCandidate := filepath.Join(canonicalDist, "index.html")
	safeIndex, ok := resolveContainedRegularFile(canonicalDist, indexCandidate)
	if !ok {
		http.NotFound(w, r)
		return
	}
	http.ServeFile(w, r, safeIndex)
}

func resolveContainedRegularFile(canonicalRoot, candidate string) (string, bool) {
	info, err := os.Lstat(candidate)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", false
	}
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(canonicalRoot, resolved)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", false
	}
	return resolved, true
}
