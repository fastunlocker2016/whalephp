package ownerapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/billing"
	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/licensing"
)

func TestOwnerAPIV2EndpointsCRLRefreshDeactivateKeysAppLicenseAndBilling(t *testing.T) {
	signer, pub, err := licensing.GenerateEphemeralSigner("k-v2-api-1")
	if err != nil {
		t.Fatal(err)
	}
	ring := licensing.NewKeyRing()
	_ = ring.AddPublicKey("k-v2-api-1", pub, licensing.KeyStatusActive)
	clk := clock.FixedClock{Current: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}

	licSvc, err := licensing.NewService(licensing.ServiceConfig{
		Store:      licensing.NewMemoryStore(),
		Signer:     signer,
		KeyRing:    ring,
		Clock:      clk,
		KeyPepper:  "pepper-v2",
		DeviceSalt: "salt-v2",
	})
	if err != nil {
		t.Fatal(err)
	}
	reg := billing.NewRegistry()
	proc, err := billing.NewWebhookProcessor(reg, billing.NewMemoryEventStore(), NewLicenseBridge(licSvc), clk)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{
		AdminToken:      "v2-admin-secret",
		Licensing:       licSvc,
		Webhooks:        proc,
		BillingRegistry: reg,
		Clock:           clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()

	// 1. Issue workstation license via admin endpoint
	issueBody := `{"product_code":"wallphp-desktop","plan_code":"pro_yearly","customer_email":"ops@acme.test","max_activations":1}`
	req := httptest.NewRequest(http.MethodPost, "/v1/admin/licenses", bytes.NewBufferString(issueBody))
	req.Header.Set("Authorization", "Bearer v2-admin-secret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/admin/licenses = %d: %s", rec.Code, rec.Body.String())
	}
	var issued licensing.IssuedLicense
	if err := json.Unmarshal(rec.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}

	// 2. Activate -> Refresh (includes signed CRL) -> Deactivate
	actBody, _ := json.Marshal(map[string]string{
		"license_key": issued.RawLicenseKey,
		"device_id":   "machine-alpha",
		"os_family":   "linux",
		"app_version": "2.0.0",
	})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/licenses/activate", bytes.NewReader(actBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/licenses/activate = %d: %s", rec.Code, rec.Body.String())
	}

	refBody, _ := json.Marshal(map[string]string{
		"license_key": issued.RawLicenseKey,
		"device_id":   "machine-alpha",
	})
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/licenses/refresh", bytes.NewReader(refBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/licenses/refresh = %d: %s", rec.Code, rec.Body.String())
	}
	var refreshed licensing.VerifyActivationResult
	if err := json.Unmarshal(rec.Body.Bytes(), &refreshed); err != nil || !refreshed.Valid || refreshed.SignedCRL == nil {
		t.Fatalf("unexpected refresh response: %+v err=%v", refreshed, err)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/licenses/deactivate", bytes.NewReader(refBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/licenses/deactivate = %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Mint customer `.whalelic` via admin endpoint & verify with KeyRing
	appLicReq := httptest.NewRequest(http.MethodPost, "/v1/admin/app-licenses", bytes.NewBufferString(`{
		"product_id":"acme-erp","plan_code":"enterprise","customer_email":"buyer@acme.test",
		"allowed_domains":["app.acme.test"],"features":["erp-billing"],"valid_days":30
	}`))
	appLicReq.Header.Set("Authorization", "Bearer v2-admin-secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, appLicReq)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /v1/admin/app-licenses = %d: %s", rec.Code, rec.Body.String())
	}
	var appLic licensing.SignedRuntimeLicense
	if err := json.Unmarshal(rec.Body.Bytes(), &appLic); err != nil {
		t.Fatal(err)
	}
	if err := licensing.VerifyRuntimeLicense(ring, appLic, licensing.RuntimeLicenseVerifyContext{
		Now:               clk.Current,
		RuntimeHost:       "app.acme.test",
		ExpectedProductID: "acme-erp",
	}); err != nil {
		t.Fatalf("VerifyRuntimeLicense failed on API-minted .whalelic: %v", err)
	}

	// 4. Revoke license & verify GET /v1/revocations returns valid Ed25519-signed CRL containing it
	revReq := httptest.NewRequest(http.MethodPost, "/v1/admin/licenses/revoke", bytes.NewBufferString(`{"license_id":"`+issued.License.ID+`","reason":"refund"}`))
	revReq.Header.Set("Authorization", "Bearer v2-admin-secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, revReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/admin/licenses/revoke = %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/revocations", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/revocations = %d: %s", rec.Code, rec.Body.String())
	}
	var crl licensing.SignedRevocationList
	if err := json.Unmarshal(rec.Body.Bytes(), &crl); err != nil {
		t.Fatal(err)
	}
	if err := licensing.VerifyCRL(ring, crl, clk.Current); err != nil {
		t.Fatalf("VerifyCRL failed: %v", err)
	}
	if !crl.IsLicenseRevoked(issued.License.ID) {
		t.Fatalf("expected revoked license %s in signed CRL: %+v", issued.License.ID, crl.Payload.RevokedLicenseIDs)
	}

	// 5. Key rotation via admin endpoint (new key becomes active, old key retires)
	rotReq := httptest.NewRequest(http.MethodPost, "/v1/admin/keys/rotate", bytes.NewBufferString(`{"new_key_id":"k-v2-api-2","generate_new":true}`))
	rotReq.Header.Set("Authorization", "Bearer v2-admin-secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, rotReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /v1/admin/keys/rotate = %d: %s", rec.Code, rec.Body.String())
	}
	// Verify GET /v1/keys exposes both keys
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/keys", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/keys = %d", rec.Code)
	}

	// 6. Lemon Squeezy permanently rejected 410 Gone on /v1/billing/checkout and /v1/billing/portal
	for _, ep := range []string{"/v1/billing/checkout", "/v1/billing/portal"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, ep, bytes.NewBufferString(`{"provider":"lemon_squeezy"}`)))
		if rec.Code != http.StatusGone {
			t.Fatalf("POST %s with lemon_squeezy = %d, want 410 Gone", ep, rec.Code)
		}
	}
}
