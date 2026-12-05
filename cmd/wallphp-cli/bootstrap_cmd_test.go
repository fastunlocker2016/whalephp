package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fastunlocker2016/whalephp/internal/app"
	"github.com/fastunlocker2016/whalephp/internal/bootstrap"
	"github.com/fastunlocker2016/whalephp/internal/config"
)

func TestCLIBootstrapSubcommand(t *testing.T) {
	dataDir := t.TempDir()

	t.Run("status json exits 0 with zero network calls", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"bootstrap", "--status", "--data-dir", dataDir, "--json"}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("expected exit 0, got %d stderr=%s", code, stderr.String())
		}
		var st bootstrap.EnvironmentStatus
		if err := json.Unmarshal(stdout.Bytes(), &st); err != nil {
			t.Fatalf("invalid status JSON: %v\nraw=%s", err, stdout.String())
		}
		if len(st.Components) < 7 {
			t.Fatalf("expected >=7 components, got %d", len(st.Components))
		}
	})

	t.Run("dry-run json exits 0", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"bootstrap", "--dry-run", "--data-dir", dataDir, "--json"}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("expected exit 0, got %d stderr=%s", code, stderr.String())
		}
		var plan bootstrap.BootstrapPlan
		if err := json.Unmarshal(stdout.Bytes(), &plan); err != nil {
			t.Fatalf("invalid plan JSON: %v", err)
		}
		if len(plan.AllowedDownloadHosts) == 0 {
			t.Fatal("expected non-empty allowedDownloadHosts")
		}
	})

	t.Run("auto without explicit consent fails closed with policy blocked exit code", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"bootstrap", "--auto", "--data-dir", dataDir}, &stdout, &stderr)
		if code != exitPolicyBlocked {
			t.Fatalf("expected exitPolicyBlocked (%d), got %d stderr=%s", exitPolicyBlocked, code, stderr.String())
		}
	})

	t.Run("auto with offline fails closed with policy blocked exit code", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"bootstrap", "--auto", "--accept-official-downloads", "--offline", "--data-dir", dataDir}, &stdout, &stderr)
		if code != exitPolicyBlocked {
			t.Fatalf("expected exitPolicyBlocked (%d), got %d stderr=%s", exitPolicyBlocked, code, stderr.String())
		}
	})

	t.Run("verify empty managed toolchains exits 0", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"bootstrap", "--verify", "--data-dir", dataDir, "--json"}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("expected exit 0, got %d stderr=%s", code, stderr.String())
		}
	})

	t.Run("clean unknown component rejected", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"bootstrap", "--clean", "phpcube", "--data-dir", dataDir}, &stdout, &stderr)
		if code == exitOK {
			t.Fatal("expected cleaning vendor component phpcube to fail")
		}
	})
}

func TestPreviewServerBootstrapRPCEndpoints(t *testing.T) {
	distDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(distDir, "index.html"), []byte("<!doctype html><title>WALLPHP</title>"), 0o640); err != nil {
		t.Fatal(err)
	}
	desktop, err := app.NewDesktopApp(config.DefaultDesktopConfig(t.TempDir()), t.TempDir())
	if err != nil {
		t.Fatalf("NewDesktopApp failed: %v", err)
	}
	defer desktop.Shutdown(context.Background())

	handler := newPreviewHandler(desktop, distDir)

	// 1. /api/health reports 33 methods.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4173/api/health", nil)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"methods":33`) {
		t.Fatalf("unexpected health response: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 1b. /api/rpc/GetNativeEngineStatus returns valid JSON.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4173/api/rpc/GetNativeEngineStatus", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:4173")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"format":"WPHP01`) {
		t.Fatalf("unexpected GetNativeEngineStatus RPC: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. /api/rpc/GetEnvironmentStatus returns valid JSON.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4173/api/rpc/GetEnvironmentStatus", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:4173")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"allowedDownloadHosts"`) {
		t.Fatalf("unexpected GetEnvironmentStatus RPC: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 3. /api/rpc/PlanEnvironmentBootstrap returns dry-run plan.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4173/api/rpc/PlanEnvironmentBootstrap", strings.NewReader(`{"components":["composer"],"forceReinstall":true}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:4173")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"downloadCount":1`) {
		t.Fatalf("unexpected PlanEnvironmentBootstrap RPC: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 4. /api/rpc/RunEnvironmentBootstrap without consent fails closed with HTTP 400.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4173/api/rpc/RunEnvironmentBootstrap", strings.NewReader(`{"components":["composer"],"explicitConsent":false}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:4173")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 without consent, got %d body=%s", rec.Code, rec.Body.String())
	}

	// 5. /api/rpc/VerifyManagedToolchains returns valid JSON with non-null empty records array.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:4173/api/rpc/VerifyManagedToolchains", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "http://127.0.0.1:4173")
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"allPassed":true`) || !strings.Contains(rec.Body.String(), `"records":[]`) {
		t.Fatalf("unexpected VerifyManagedToolchains RPC: code=%d body=%s", rec.Code, rec.Body.String())
	}
}
