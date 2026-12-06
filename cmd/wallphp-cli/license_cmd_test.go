package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fastunlocker2016/whalephp/internal/app"
	"github.com/fastunlocker2016/whalephp/internal/billing"
	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/licensing"
	"github.com/fastunlocker2016/whalephp/internal/ownerapi"
)

func TestCLILicenseLifecycleOnlineActivateCRLAndCustomerMinting(t *testing.T) {
	clk := clock.SystemClock{}

	signer, pub, err := licensing.GenerateEphemeralSigner("k-owner-cli-v2")
	if err != nil {
		t.Fatalf("GenerateEphemeralSigner: %v", err)
	}
	ring := licensing.NewKeyRing()
	if err := ring.AddPublicKey("k-owner-cli-v2", pub, licensing.KeyStatusActive); err != nil {
		t.Fatalf("AddPublicKey: %v", err)
	}
	licSvc, err := licensing.NewService(licensing.ServiceConfig{
		Store:      licensing.NewMemoryStore(),
		Signer:     signer,
		KeyRing:    ring,
		Clock:      clk,
		KeyPepper:  "cli-e2e-pepper",
		DeviceSalt: licensing.DefaultDeviceSalt,
	})
	if err != nil {
		t.Fatalf("licensing.NewService: %v", err)
	}

	reg := billing.NewRegistry()
	proc, err := billing.NewWebhookProcessor(reg, billing.NewMemoryEventStore(), ownerapi.NewLicenseBridge(licSvc), clk)
	if err != nil {
		t.Fatalf("NewWebhookProcessor: %v", err)
	}
	srv, err := ownerapi.NewServer(ownerapi.ServerConfig{
		AdminToken:      "cli-test-admin-token-0123456789abcdef",
		Licensing:       licSvc,
		Webhooks:        proc,
		BillingRegistry: reg,
		Clock:           clk,
	})
	if err != nil {
		t.Fatalf("ownerapi.NewServer: %v", err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	issueReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/admin/licenses", bytes.NewBufferString(`{
		"product_code":"wallphp-desktop","plan_code":"pro_yearly","customer_email":"cli-e2e@whalephp.example","max_activations":3
	}`))
	issueReq.Header.Set("Authorization", "Bearer cli-test-admin-token-0123456789abcdef")
	issueResp, err := http.DefaultClient.Do(issueReq)
	if err != nil || issueResp.StatusCode != http.StatusCreated {
		t.Fatalf("admin issue failed: resp=%v err=%v", issueResp, err)
	}
	var licRec licensing.IssuedLicense
	if err := json.NewDecoder(issueResp.Body).Decode(&licRec); err != nil {
		t.Fatalf("decode issued license: %v", err)
	}
	_ = issueResp.Body.Close()

	dataDir := t.TempDir()

	// 1. Fresh CLI starts in Limited Evaluation Mode.
	{
		var stdout, stderr bytes.Buffer
		code := run([]string{"license", "status", "--data-dir", dataDir, "--json"}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("license status failed: exit=%d stderr=%s", code, stderr.String())
		}
		var bs app.BillingStatusResponse
		if err := json.Unmarshal(stdout.Bytes(), &bs); err != nil {
			t.Fatalf("decode status json: %v", err)
		}
		if !bs.EvaluationMode || bs.Tier != licensing.TierEvaluation {
			t.Fatalf("expected Limited Evaluation Mode initially, got %+v", bs)
		}
	}

	// 2. Online activation against Owner API succeeds and persists into SQLite.
	{
		var stdout, stderr bytes.Buffer
		code := run([]string{
			"license", "activate",
			"--api-url", ts.URL,
			"--key", licRec.RawLicenseKey,
			"--label", "cli-test-box",
			"--data-dir", dataDir,
			"--json",
		}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("license activate failed: exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
		var res app.LicenseVerificationResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("decode activate json: %v", err)
		}
		if !res.Valid || res.Tier != licensing.TierPro {
			t.Fatalf("expected valid Pro activation, got %+v", res)
		}
	}

	// 3. Subsequent process `license status` restores Active Pro state from SQLite.
	{
		var stdout, stderr bytes.Buffer
		code := run([]string{"license", "status", "--data-dir", dataDir, "--json"}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("license status after activate failed: exit=%d stderr=%s", code, stderr.String())
		}
		var bs app.BillingStatusResponse
		if err := json.Unmarshal(stdout.Bytes(), &bs); err != nil {
			t.Fatalf("decode status json: %v", err)
		}
		if bs.EvaluationMode || bs.Tier != licensing.TierPro || !bs.SignatureVerified || !bs.CRLSynced {
			t.Fatalf("expected persisted Pro license with synced CRL, got %+v", bs)
		}
	}

	// 4. Online refresh & CRL sync succeed.
	{
		var stdout, stderr bytes.Buffer
		if code := run([]string{"license", "refresh", "--api-url", ts.URL, "--data-dir", dataDir, "--json"}, &stdout, &stderr); code != exitOK {
			t.Fatalf("license refresh failed: exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{"license", "sync-crl", "--api-url", ts.URL, "--data-dir", dataDir, "--json"}, &stdout, &stderr); code != exitOK {
			t.Fatalf("license sync-crl failed: exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
	}

	// 5. Pro workstation can mint customer .whalelic and signed revocations.sig.json!
	seedHex := strings.Repeat("5a", 32)
	whalelicPath := filepath.Join(t.TempDir(), "customer.whalelic")
	{
		var stdout, stderr bytes.Buffer
		code := run([]string{
			"license", "issue-app-license",
			"--product", "acme-saas",
			"--plan", "enterprise",
			"--domains", "localhost,*.acme.example",
			"--features", "billing,reports",
			"--key-id", "acme-k1",
			"--signing-seed-hex", seedHex,
			"--out", whalelicPath,
			"--data-dir", dataDir,
			"--json",
		}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("license issue-app-license failed: exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
		var res app.RuntimeAppLicenseResult
		if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
			t.Fatalf("decode issue-app-license json: %v", err)
		}
		if res.ProductID != "acme-saas" || res.KeyID != "acme-k1" || res.PublicKeyHex == "" {
			t.Fatalf("unexpected issue-app-license result: %+v", res)
		}
		if _, err := os.Stat(whalelicPath); err != nil {
			t.Fatalf("expected .whalelic written to %s: %v", whalelicPath, err)
		}
	}

	crlPath := filepath.Join(t.TempDir(), "revocations.sig.json")
	{
		var stdout, stderr bytes.Buffer
		code := run([]string{
			"license", "sign-crl",
			"--key-id", "acme-k1",
			"--signing-seed-hex", seedHex,
			"--revoked-licenses", "LIC-BAD-001",
			"--out", crlPath,
			"--data-dir", dataDir,
			"--json",
		}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("license sign-crl failed: exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
		if _, err := os.Stat(crlPath); err != nil {
			t.Fatalf("expected CRL written to %s: %v", crlPath, err)
		}
	}

	// 6. Licensed auto-encrypt succeeds cleanly without --eval-demo.
	phpSample := filepath.Join(t.TempDir(), "hello.php")
	if err := os.WriteFile(phpSample, []byte("<?php\necho 'licensed-cli-ok';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	{
		var stdout, stderr bytes.Buffer
		code := run([]string{
			"auto-encrypt",
			"--engine", "sealed-envelope",
			"--no-live-test",
			"--data-dir", dataDir,
			"--json",
			phpSample,
		}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("licensed auto-encrypt failed: exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
	}

	// 7. Deactivate workstation -> returns to Evaluation Mode -> production auto-encrypt FAILS CLOSED, while --eval-demo succeeds!
	{
		var stdout, stderr bytes.Buffer
		if code := run([]string{"license", "deactivate", "--api-url", ts.URL, "--data-dir", dataDir, "--json"}, &stdout, &stderr); code != exitOK {
			t.Fatalf("license deactivate failed: exit=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
		stdout.Reset()
		stderr.Reset()
		code := run([]string{
			"auto-encrypt",
			"--engine", "sealed-envelope",
			"--no-live-test",
			"--data-dir", dataDir,
			phpSample,
		}, &stdout, &stderr)
		if code == exitOK || !strings.Contains(stderr.String(), "Limited Evaluation Mode") {
			t.Fatalf("expected auto-encrypt after deactivate to fail closed, got code=%d stderr=%s", code, stderr.String())
		}

		stdout.Reset()
		stderr.Reset()
		code = run([]string{
			"auto-encrypt",
			"--engine", "sealed-envelope",
			"--no-live-test",
			"--eval-demo",
			"--data-dir", dataDir,
			"--json",
			phpSample,
		}, &stdout, &stderr)
		if code != exitOK {
			t.Fatalf("expected --eval-demo auto-encrypt to succeed in Evaluation Mode, got code=%d stderr=%s", code, stderr.String())
		}
	}
}
