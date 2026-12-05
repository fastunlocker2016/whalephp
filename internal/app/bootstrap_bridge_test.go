package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/bootstrap"
	"github.com/fastunlocker2016/whalephp/internal/config"
)

func TestDesktopAppEnvironmentBootstrapBridge(t *testing.T) {
	composerBytes := []byte("#!/usr/bin/env php\n<?php echo 'Composer 2.11.3'; __HALT_COMPILER(); ?>")
	sum := sha256.Sum256(composerBytes)
	composerSHA := hex.EncodeToString(sum[:])

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/versions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"stable": []map[string]any{{"path": "/download/2.11.3/composer.phar", "version": "2.11.3"}},
			})
		case "/download/2.11.3/composer.phar.sha256sum":
			_, _ = w.Write([]byte(composerSHA + "  composer.phar\n"))
		case "/download/2.11.3/composer.phar":
			_, _ = w.Write(composerBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dataDir := t.TempDir()
	mgr := bootstrap.NewManager(bootstrap.Options{
		ToolchainsDir:     filepath.Join(dataDir, "toolchains"),
		Endpoints:         bootstrap.CatalogEndpoints{ComposerBaseURL: srv.URL},
		HTTPClient:        bootstrap.NewHardenedHTTPClient(15*time.Second, true, srv.Client().Transport),
		AllowTestLoopback: true,
		SkipSmokeExec:     true,
	})

	desktop, err := NewDesktopAppWithOptions(
		config.DefaultDesktopConfig(dataDir),
		t.TempDir(),
		WithBootstrapManager(mgr),
	)
	if err != nil {
		t.Fatalf("NewDesktopAppWithOptions failed: %v", err)
	}
	defer desktop.Shutdown(context.Background())
	desktop.Startup(context.Background())

	// 1. GetEnvironmentStatus probes locally without network calls.
	st, err := desktop.GetEnvironmentStatus()
	if err != nil {
		t.Fatalf("GetEnvironmentStatus failed: %v", err)
	}
	if len(st.Components) < 7 {
		t.Fatalf("expected >=7 components (5 toolchains + 2 vendor boundaries), got %d", len(st.Components))
	}

	// 2. PlanEnvironmentBootstrap dry-run plan.
	plan, err := desktop.PlanEnvironmentBootstrap(EnvironmentBootstrapRequest{
		Components:     []string{bootstrap.ComponentComposer},
		ForceReinstall: true,
	})
	if err != nil {
		t.Fatalf("PlanEnvironmentBootstrap failed: %v", err)
	}
	if plan.DownloadCount != 1 || !plan.ConsentRequired {
		t.Fatalf("expected downloadCount=1 consentRequired=true, got %+v", plan)
	}

	// 3. Negative: RunEnvironmentBootstrap without consent fails closed.
	if _, err := desktop.RunEnvironmentBootstrap(EnvironmentBootstrapRequest{
		Components:      []string{bootstrap.ComponentComposer},
		ForceReinstall:  true,
		ExplicitConsent: false,
	}); err == nil {
		t.Fatal("expected missing consent to fail closed")
	}

	// 4. Positive: RunEnvironmentBootstrap with explicit consent installs & verifies SHA-256.
	bootRes, err := desktop.RunEnvironmentBootstrap(EnvironmentBootstrapRequest{
		Components:      []string{bootstrap.ComponentComposer},
		ForceReinstall:  true,
		ExplicitConsent: true,
	})
	if err != nil || !bootRes.Success {
		t.Fatalf("RunEnvironmentBootstrap failed: err=%v res=%+v", err, bootRes)
	}

	// 5. VerifyManagedToolchains confirms SHA-256 match.
	vr, err := desktop.VerifyManagedToolchains()
	if err != nil || !vr.AllPassed || vr.TotalCount != 1 {
		t.Fatalf("VerifyManagedToolchains unexpected result: err=%v vr=%+v", err, vr)
	}

	// 6. Toggle OfflineMode ON -> forces AutoBootstrapOnStartup OFF and blocks downloads.
	policy, err := desktop.GetPrivacyPolicy()
	if err != nil {
		t.Fatalf("GetPrivacyPolicy failed: %v", err)
	}
	nextPrefs := policy.Preferences
	nextPrefs.OfflineMode = true
	nextPrefs.AutoBootstrapOnStartup = true
	saved, err := desktop.UpdateConsentPreferences(nextPrefs)
	if err != nil {
		t.Fatalf("UpdateConsentPreferences failed: %v", err)
	}
	if saved.AutoBootstrapOnStartup {
		t.Fatal("expected OfflineMode=true to force AutoBootstrapOnStartup=false")
	}
	if _, err := desktop.RunEnvironmentBootstrap(EnvironmentBootstrapRequest{
		Components:      []string{bootstrap.ComponentComposer},
		ForceReinstall:  true,
		ExplicitConsent: true,
	}); err == nil {
		t.Fatal("expected OfflineMode=true to block RunEnvironmentBootstrap")
	}

	// 7. RemoveManagedToolchain cleans isolated composer directory safely.
	afterRemove, err := desktop.RemoveManagedToolchain(bootstrap.ComponentComposer)
	if err != nil {
		t.Fatalf("RemoveManagedToolchain failed: %v", err)
	}
	if afterRemove.ToolchainsDir != filepath.Join(dataDir, "toolchains") {
		t.Fatalf("unexpected toolchainsDir %q", afterRemove.ToolchainsDir)
	}
	vrAfter, err := desktop.VerifyManagedToolchains()
	if err != nil || vrAfter.TotalCount != 0 {
		t.Fatalf("expected 0 managed toolchains after removal, got %+v err=%v", vrAfter, err)
	}
}
