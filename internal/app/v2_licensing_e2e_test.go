package app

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
	"time"

	"github.com/fastunlocker2016/whalephp/internal/billing"
	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/config"
	"github.com/fastunlocker2016/whalephp/internal/licensing"
	"github.com/fastunlocker2016/whalephp/internal/ownerapi"
)

// grantTestProLicense mints a genuine Ed25519 device-bound Pro `.walllic` entitlement,
// registers its public key on desktop.keyRing, and verifies it via VerifyLicensePayload
// so production-flow tests exercise the real cryptographic licensing path end-to-end.
func grantTestProLicense(t *testing.T, desktop *DesktopApp) {
	t.Helper()
	signer, pub, err := licensing.GenerateEphemeralSigner("k-test-pro")
	if err != nil {
		t.Fatalf("GenerateEphemeralSigner: %v", err)
	}
	if err := desktop.keyRing.AddPublicKey("k-test-pro", pub, licensing.KeyStatusActive); err != nil {
		t.Fatalf("AddPublicKey: %v", err)
	}
	now := desktop.clk.Now().UTC()
	signed, err := signer.Sign(licensing.Entitlement{
		LicenseID:      "LIC-TEST-PRO-001",
		ProductCode:    "wallphp-desktop",
		PlanCode:       "pro_yearly",
		CustomerHash:   licensing.HashCustomer("ci-test@whalephp.example", licensing.DefaultDeviceSalt),
		DeviceIDHash:   desktop.DeviceIDHash(),
		Skills:         []string{"*"},
		MaxActivations: 3,
		IssuedAt:       now.Add(-time.Minute),
		ExpiresAt:      now.Add(365 * 24 * time.Hour),
		Status:         licensing.StatusActive,
	})
	if err != nil {
		t.Fatalf("Sign test pro entitlement: %v", err)
	}
	raw, err := json.Marshal(signed)
	if err != nil {
		t.Fatalf("Marshal signed entitlement: %v", err)
	}
	res, err := desktop.VerifyLicensePayload(string(raw))
	if err != nil || !res.Valid {
		t.Fatalf("VerifyLicensePayload(test pro) failed: res=%+v err=%v", res, err)
	}
}

func TestV2LimitedEvaluationModeBlocksProductionAndAllowsDemo(t *testing.T) {
	desktop, dataDir := newTestDesktopApp(t)

	// 1. Fresh unlicensed app reports Limited Evaluation Mode honestly
	bs, err := desktop.GetBillingStatus()
	if err != nil {
		t.Fatalf("GetBillingStatus: %v", err)
	}
	if !bs.EvaluationMode || bs.Tier != licensing.TierEvaluation || bs.SignatureVerified {
		t.Fatalf("expected Limited Evaluation Mode by default, got: %+v", bs)
	}

	srcDir := t.TempDir()
	srcFile := filepath.Join(srcDir, "app.php")
	if err := os.WriteFile(srcFile, []byte("<?php\necho 'eval-check';\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Read-only PlanProtection stays FREE in Evaluation Mode
	if _, err := desktop.PlanProtection(ProtectionPlanRequest{
		SourcePath: srcFile,
		InputMode:  "single_file",
		Engine:     "sealed-envelope",
		ProductID:  "eval-app",
	}); err != nil {
		t.Fatalf("expected read-only PlanProtection to succeed in Evaluation Mode, got: %v", err)
	}

	// 3. Unlicensed production ExecuteProtection MUST FAIL CLOSED
	if _, err := desktop.ExecuteProtection(ProtectionExecuteRequest{
		SourcePath: srcFile,
		OutputDir:  filepath.Join(dataDir, "blocked-prod"),
		InputMode:  "single_file",
		Engine:     "sealed-envelope",
		ProductID:  "prod-app",
	}); err == nil || !strings.Contains(err.Error(), "Limited Evaluation Mode") {
		t.Fatalf("expected unlicensed production ExecuteProtection to fail closed, got: %v", err)
	}

	// 4. Unlicensed production AutoImportAndEncrypt MUST FAIL CLOSED
	if _, err := desktop.AutoImportAndEncrypt(AutoEncryptRequest{
		BatchLabel: "Unlicensed Batch",
		LocalPaths: []string{srcFile},
	}); err == nil || !strings.Contains(err.Error(), "Limited Evaluation Mode") {
		t.Fatalf("expected unlicensed AutoImportAndEncrypt to fail closed, got: %v", err)
	}

	// 5. Unlicensed GenerateMultiLangProject MUST FAIL CLOSED
	if _, err := desktop.GenerateMultiLangProject(MultiLangGenerateRequest{
		Language:    "go",
		ProjectName: "Unlicensed App",
	}); err == nil || !strings.Contains(err.Error(), "Limited Evaluation Mode") {
		t.Fatalf("expected unlicensed GenerateMultiLangProject to fail closed, got: %v", err)
	}

	// 6. Unlicensed IssueRuntimeAppLicense MUST FAIL CLOSED
	if _, err := desktop.IssueRuntimeAppLicense(RuntimeAppLicenseRequest{
		ProductID: "acme-erp",
		PlanCode:  "enterprise",
	}); err == nil || !strings.Contains(err.Error(), "Limited Evaluation Mode") {
		t.Fatalf("expected unlicensed IssueRuntimeAppLicense to fail closed, got: %v", err)
	}

	// 7. 7-day EvaluationDemo build IS ALLOWED in Evaluation Mode
	evalRes, err := desktop.ExecuteProtection(ProtectionExecuteRequest{
		SourcePath:     srcFile,
		OutputDir:      filepath.Join(dataDir, "eval-demo-out"),
		InputMode:      "single_file",
		Engine:         "sealed-envelope",
		ProductID:      "eval-demo",
		EvaluationDemo: true,
	})
	if err != nil || evalRes.ProtectedCount != 1 {
		t.Fatalf("expected 7-day EvaluationDemo build to succeed in Evaluation Mode, got res=%+v err=%v", evalRes, err)
	}
}

func TestV2DesktopOwnerAPIOnlineLifecyclePersistenceCRLAndWatermarkTamper(t *testing.T) {
	// Spin up a real in-process Owner API HTTP server
	signer, pub, err := licensing.GenerateEphemeralSigner("k-e2e-owner-1")
	if err != nil {
		t.Fatal(err)
	}
	apiRing := licensing.NewKeyRing()
	_ = apiRing.AddPublicKey("k-e2e-owner-1", pub, licensing.KeyStatusActive)
	fixedNow := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	clk := clock.FixedClock{Current: fixedNow}

	licSvc, err := licensing.NewService(licensing.ServiceConfig{
		Store:      licensing.NewMemoryStore(),
		Signer:     signer,
		KeyRing:    apiRing,
		Clock:      clk,
		KeyPepper:  "e2e-pepper",
		DeviceSalt: "e2e-salt",
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := billing.NewRegistry()
	proc, err := billing.NewWebhookProcessor(reg, billing.NewMemoryEventStore(), ownerapi.NewLicenseBridge(licSvc), clk)
	if err != nil {
		t.Fatal(err)
	}
	apiSrv, err := ownerapi.NewServer(ownerapi.ServerConfig{
		AdminToken:      "e2e-admin-tok",
		Licensing:       licSvc,
		Webhooks:        proc,
		BillingRegistry: reg,
		Clock:           clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(apiSrv.Handler())
	defer ts.Close()

	// Admin issues a Pro workstation license on the Owner API
	issueReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/admin/licenses", bytes.NewBufferString(`{
		"product_code":"wallphp-desktop","plan_code":"pro_yearly","customer_email":"lead@acme.test","max_activations":2
	}`))
	issueReq.Header.Set("Authorization", "Bearer e2e-admin-tok")
	resp, err := http.DefaultClient.Do(issueReq)
	if err != nil || resp.StatusCode != http.StatusCreated {
		t.Fatalf("admin issue failed: resp=%v err=%v", resp, err)
	}
	var issued licensing.IssuedLicense
	_ = json.NewDecoder(resp.Body).Decode(&issued)
	_ = resp.Body.Close()

	// 1. Activate workstation online via DesktopApp -> SQLite persists verified `.walllic`
	dataDir := t.TempDir()
	cfg := config.DefaultDesktopConfig(dataDir)
	d1, err := NewDesktopAppWithOptions(cfg, t.TempDir(), WithClock(clk))
	if err != nil {
		t.Fatal(err)
	}

	actRes, err := d1.ActivateLicenseOnline(OnlineActivateRequest{
		OwnerAPIURL: ts.URL,
		LicenseKey:  issued.RawLicenseKey,
		DeviceLabel: "Lead Security Workstation",
	})
	if err != nil || !actRes.Valid || actRes.Tier != licensing.TierPro {
		t.Fatalf("ActivateLicenseOnline failed: res=%+v err=%v", actRes, err)
	}

	// Mint customer `.whalelic` & CRL now that workstation is licensed
	appLic, err := d1.IssueRuntimeAppLicense(RuntimeAppLicenseRequest{
		ProductID:      "acme-erp",
		PlanCode:       "enterprise",
		AllowedDomains: []string{"erp.acme.test"},
		Features:       []string{"billing-engine"},
		ValidDays:      90,
		OutputPath:     filepath.Join(dataDir, "customer.whalelic"),
	})
	if err != nil || appLic.LicenseID == "" || !strings.Contains(appLic.SignedJSON, "signature_b64") {
		t.Fatalf("IssueRuntimeAppLicense failed: res=%+v err=%v", appLic, err)
	}
	d1.Shutdown(context.Background())

	// 2. Restart DesktopApp on the SAME SQLite file: license MUST persist across restart!
	d2, err := NewDesktopAppWithOptions(cfg, t.TempDir(), WithClock(clk))
	if err != nil {
		t.Fatal(err)
	}
	bs2, err := d2.GetBillingStatus()
	if err != nil || bs2.EvaluationMode || !bs2.SignatureVerified || bs2.LicenseID != issued.License.ID {
		t.Fatalf("expected persisted Pro license after restart, got: %+v err=%v", bs2, err)
	}

	// 3. Refresh license online succeeds
	refRes, err := d2.RefreshLicenseOnline(OnlineRefreshRequest{})
	if err != nil || !refRes.Valid {
		t.Fatalf("RefreshLicenseOnline failed: res=%+v err=%v", refRes, err)
	}

	// 4. Admin revokes license on Owner API -> SyncRevocationList immediately revokes local workstation!
	revReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/admin/licenses/revoke", bytes.NewBufferString(`{"license_id":"`+issued.License.ID+`","reason":"chargeback"}`))
	revReq.Header.Set("Authorization", "Bearer e2e-admin-tok")
	revResp, err := http.DefaultClient.Do(revReq)
	if err != nil || revResp.StatusCode != http.StatusOK {
		t.Fatalf("admin revoke failed: %v", err)
	}
	_ = revResp.Body.Close()

	crlRes, err := d2.SyncRevocationList("")
	if err != nil || !crlRes.Verified || crlRes.ActiveLicenseValid {
		t.Fatalf("expected SyncRevocationList to verify CRL and revoke active workstation license, got: %+v err=%v", crlRes, err)
	}
	bsAfterRev, _ := d2.GetBillingStatus()
	if !bsAfterRev.EvaluationMode || bsAfterRev.SignatureVerified {
		t.Fatalf("expected workstation reverted to Limited Evaluation Mode after CRL revocation, got: %+v", bsAfterRev)
	}
	d2.Shutdown(context.Background())

	// 5. Tamper SQLite monotonic watermark directly without valid HMAC -> restart MUST fail closed!
	d3, err := NewDesktopAppWithOptions(cfg, t.TempDir(), WithClock(clk))
	if err != nil {
		t.Fatal(err)
	}
	grantTestProLicense(t, d3)
	if _, execErr := d3.db.SQL().ExecContext(context.Background(), `UPDATE license_state SET monotonic_watermark_unix = 100 WHERE singleton_id = 1`); execErr != nil {
		t.Fatal(execErr)
	}
	d3.Shutdown(context.Background())

	d4, err := NewDesktopAppWithOptions(cfg, t.TempDir(), WithClock(clk))
	if err != nil {
		t.Fatal(err)
	}
	defer d4.Shutdown(context.Background())
	bsTampered, _ := d4.GetBillingStatus()
	if !bsTampered.EvaluationMode || bsTampered.SignatureVerified {
		t.Fatalf("expected tampered SQLite watermark MAC to force Limited Evaluation Mode, got: %+v", bsTampered)
	}
}
