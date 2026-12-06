package ownerapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/billing"
	"github.com/fastunlocker2016/whalephp/internal/clock"
	"github.com/fastunlocker2016/whalephp/internal/config"
	"github.com/fastunlocker2016/whalephp/internal/licensing"
)

type apiMutableClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *apiMutableClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *apiMutableClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func assertMandatoryAIAndSecurityHeaders(t *testing.T, rec *httptest.ResponseRecorder, contextLabel string) {
	t.Helper()
	required := map[string]string{
		HeaderContentUsage:       ValueContentUsage,
		HeaderXRobotsTag:         ValueXRobotsTag,
		HeaderTDMReservation:     ValueTDMReservation,
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
		"Cache-Control":          "no-store",
	}
	for k, want := range required {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("[%s] status=%d header %s = %q, want %q", contextLabel, rec.Code, k, got, want)
		}
	}
}

func newDynamicTestHarness(t *testing.T, rateLimit, burst int, maxBody int64, adminToken string) *testHarness {
	t.Helper()
	now := time.Date(2026, 12, 5, 18, 0, 0, 0, time.UTC)
	clk := clock.FixedClock{Current: now}

	signer, _, err := licensing.GenerateEphemeralSigner("wallphp_algo_ed25519_2026")
	if err != nil {
		t.Fatalf("GenerateEphemeralSigner: %v", err)
	}
	ring := licensing.NewKeyRing()
	licSvc, err := licensing.NewService(licensing.ServiceConfig{
		Store:      licensing.NewMemoryStore(),
		Signer:     signer,
		KeyRing:    ring,
		Clock:      clk,
		KeyPepper:  strings.Repeat("p", 16),
		DeviceSalt: strings.Repeat("d", 16),
	})
	if err != nil {
		t.Fatalf("licensing.NewService: %v", err)
	}

	paddleSecret := strings.Join([]string{"test", "paddle", strings.Repeat("a", 16)}, "_")
	polarSecret := strings.Join([]string{"wh", "sec_", base64.StdEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))}, "")
	stripeSecret := strings.Join([]string{"test", "stripe", strings.Repeat("c", 16)}, "_")

	reg := billing.NewRegistry()
	pdl, _ := billing.NewPaddleProvider(billing.PaddleConfig{WebhookSecret: paddleSecret})
	pol, _ := billing.NewPolarProvider(billing.PolarConfig{WebhookSecret: polarSecret})
	strp, _ := billing.NewStripeProvider(billing.StripeConfig{WebhookSecret: stripeSecret})
	_ = reg.Register(pdl)
	_ = reg.Register(pol)
	_ = reg.Register(strp)

	proc, err := billing.NewWebhookProcessor(reg, billing.NewMemoryEventStore(), NewLicenseBridge(licSvc), clk)
	if err != nil {
		t.Fatalf("NewWebhookProcessor: %v", err)
	}

	apiCfg := config.DefaultOwnerAPIConfig()
	if rateLimit > 0 {
		apiCfg.RateLimitPerMinute = rateLimit
	}
	if maxBody > 0 {
		apiCfg.MaxBodyBytes = maxBody
	}
	srv, err := NewServer(ServerConfig{
		APIConfig:      apiCfg,
		AdminToken:     adminToken,
		RateLimitBurst: burst,
		Licensing:      licSvc,
		Webhooks:       proc,
		Clock:          clk,
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}

	return &testHarness{
		server:       srv,
		licenses:     licSvc,
		keyRing:      ring,
		now:          now,
		adminToken:   adminToken,
		paddleSecret: paddleSecret,
		polarSecret:  polarSecret,
		stripeSecret: stripeSecret,
	}
}

func TestHTTPEdgeCaseMatrixAndMandatoryAIOptOutHeaders(t *testing.T) {
	t.Parallel()

	dynAdmin := strings.Join([]string{"test", "admin", "bearer", strings.Repeat("z", 16)}, "_")
	h := newDynamicTestHarness(t, 1000, 1000, 512, dynAdmin)

	// Pre-issue and activate one valid license for happy-path and error-path tests.
	issued, err := h.licenses.IssueLicense(context.Background(), licensing.IssueLicenseRequest{
		ProductCode:        "wallphp-desktop",
		PlanCode:           "pro-annual",
		CustomerIdentifier: "matrix@example.com",
		MaxActivations:     2,
		ValidFor:           30 * 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("IssueLicense: %v", err)
	}
	if _, err := h.licenses.ActivateDevice(context.Background(), licensing.ActivateDeviceRequest{
		RawLicenseKey: issued.RawLicenseKey,
		RawDeviceID:   "matrix-device-1",
	}); err != nil {
		t.Fatalf("ActivateDevice: %v", err)
	}

	oversizedJSON := []byte(`{"padding":"` + strings.Repeat("A", 1024) + `"}`)
	validPaddleBody := []byte(`{"event_id":"evt_mat_1","event_type":"transaction.completed","occurred_at":"2026-12-05T18:00:00Z","data":{"id":"txn_mat_1","customer_id":"ctm_m1","custom_data":{"product_code":"wallphp-desktop","plan_code":"team-annual"}}}`)
	badPaddleJSON := []byte(`{"event_id":`)

	cases := []struct {
		name       string
		method     string
		path       string
		body       []byte
		headers    map[string]string
		wantStatus int
	}{
		// 1. Disallowed HTTP methods (405 Method Not Allowed) across GET-only and POST-only routes.
		{"405_post_robots", http.MethodPost, "/robots.txt", nil, nil, http.StatusMethodNotAllowed},
		{"405_put_ai_txt", http.MethodPut, "/.well-known/ai.txt", nil, nil, http.StatusMethodNotAllowed},
		{"405_delete_ai_json", http.MethodDelete, "/.well-known/ai.json", nil, nil, http.StatusMethodNotAllowed},
		{"405_post_tdmrep", http.MethodPost, "/.well-known/tdmrep.json", nil, nil, http.StatusMethodNotAllowed},
		{"405_post_healthz", http.MethodPost, "/healthz", nil, nil, http.StatusMethodNotAllowed},
		{"405_delete_public_keys", http.MethodDelete, "/v1/keys/public", nil, nil, http.StatusMethodNotAllowed},
		{"405_get_webhook_paddle", http.MethodGet, "/v1/webhooks/paddle", nil, nil, http.StatusMethodNotAllowed},
		{"405_get_webhook_polar", http.MethodGet, "/v1/webhooks/polar", nil, nil, http.StatusMethodNotAllowed},
		{"405_get_webhook_stripe", http.MethodGet, "/v1/webhooks/stripe", nil, nil, http.StatusMethodNotAllowed},
		{"405_get_webhook_ls", http.MethodGet, "/v1/webhooks/lemon_squeezy", nil, nil, http.StatusMethodNotAllowed},
		{"405_get_activate", http.MethodGet, "/v1/licenses/activate", nil, nil, http.StatusMethodNotAllowed},
		{"405_put_verify", http.MethodPut, "/v1/licenses/verify", nil, nil, http.StatusMethodNotAllowed},
		{"405_get_admin_issue", http.MethodGet, "/v1/admin/licenses", nil, nil, http.StatusMethodNotAllowed},
		{"405_delete_admin_revoke", http.MethodDelete, "/v1/admin/licenses/revoke", nil, nil, http.StatusMethodNotAllowed},

		// 2. Unknown routes (404 Not Found).
		{"404_unknown_get", http.MethodGet, "/v1/nonexistent", nil, nil, http.StatusNotFound},
		{"404_unknown_webhook", http.MethodPost, "/v1/webhooks/unknown_psp", []byte(`{}`), nil, http.StatusNotFound},
		{"404_unknown_root", http.MethodGet, "/secret-admin-panel", nil, nil, http.StatusNotFound},

		// 3. Oversized payloads (413 Request Entity Too Large).
		{"413_webhook_paddle", http.MethodPost, "/v1/webhooks/paddle", oversizedJSON, nil, http.StatusRequestEntityTooLarge},
		{"413_webhook_polar", http.MethodPost, "/v1/webhooks/polar", oversizedJSON, nil, http.StatusRequestEntityTooLarge},
		{"413_webhook_stripe", http.MethodPost, "/v1/webhooks/stripe", oversizedJSON, nil, http.StatusRequestEntityTooLarge},
		{"413_activate", http.MethodPost, "/v1/licenses/activate", oversizedJSON, nil, http.StatusRequestEntityTooLarge},
		{"413_verify", http.MethodPost, "/v1/licenses/verify", oversizedJSON, nil, http.StatusRequestEntityTooLarge},
		{"413_admin_issue", http.MethodPost, "/v1/admin/licenses", oversizedJSON, map[string]string{"Authorization": "Bearer " + dynAdmin}, http.StatusRequestEntityTooLarge},
		{"413_admin_revoke", http.MethodPost, "/v1/admin/licenses/revoke", oversizedJSON, map[string]string{"Authorization": "Bearer " + dynAdmin}, http.StatusRequestEntityTooLarge},

		// 4. Malformed JSON & unknown JSON fields & invalid inputs (400 Bad Request).
		{"400_activate_malformed_json", http.MethodPost, "/v1/licenses/activate", []byte(`{"license_key":`), nil, http.StatusBadRequest},
		{"400_activate_unknown_field", http.MethodPost, "/v1/licenses/activate", []byte(`{"license_key":"k","unexpected_field":true}`), nil, http.StatusBadRequest},
		{"400_activate_empty_body", http.MethodPost, "/v1/licenses/activate", nil, nil, http.StatusBadRequest},
		{"400_verify_malformed_json", http.MethodPost, "/v1/licenses/verify", []byte(`not-json`), nil, http.StatusBadRequest},
		{"400_verify_missing_inputs", http.MethodPost, "/v1/licenses/verify", []byte(`{}`), nil, http.StatusBadRequest},
		{"400_admin_issue_malformed", http.MethodPost, "/v1/admin/licenses", []byte(`{bad`), map[string]string{"Authorization": "Bearer " + dynAdmin}, http.StatusBadRequest},
		{"400_admin_revoke_missing_id", http.MethodPost, "/v1/admin/licenses/revoke", []byte(`{"reason":"test"}`), map[string]string{"Authorization": "Bearer " + dynAdmin}, http.StatusBadRequest},
		{"400_signed_malformed_paddle_webhook", http.MethodPost, "/v1/webhooks/paddle", badPaddleJSON, map[string]string{"Paddle-Signature": signPaddleHeader(h.paddleSecret, h.now, badPaddleJSON)}, http.StatusBadRequest},

		// 5. Missing license / activation (404 Not Found), deprecated provider (410 Gone), missing auth (401).
		{"404_verify_unknown_license", http.MethodPost, "/v1/licenses/verify", []byte(`{"license_id":"lic_does_not_exist","device_id":"d1"}`), nil, http.StatusNotFound},
		{"410_lemon_squeezy_webhook", http.MethodPost, "/v1/webhooks/lemon_squeezy", []byte(`{}`), nil, http.StatusGone},
		{"401_missing_webhook_sig", http.MethodPost, "/v1/webhooks/stripe", []byte(`{}`), nil, http.StatusUnauthorized},
		{"401_admin_no_bearer", http.MethodPost, "/v1/admin/licenses/revoke", []byte(`{"license_id":"x"}`), map[string]string{"Authorization": "Basic abc"}, http.StatusUnauthorized},

		// 6. Valid endpoints (200 OK).
		{"200_healthz", http.MethodGet, "/healthz", nil, nil, http.StatusOK},
		{"200_robots", http.MethodGet, "/robots.txt", nil, nil, http.StatusOK},
		{"200_ai_txt", http.MethodGet, "/.well-known/ai.txt", nil, nil, http.StatusOK},
		{"200_ai_json", http.MethodGet, "/.well-known/ai.json", nil, nil, http.StatusOK},
		{"200_tdmrep", http.MethodGet, "/.well-known/tdmrep.json", nil, nil, http.StatusOK},
		{"200_public_keys", http.MethodGet, "/v1/keys/public", nil, nil, http.StatusOK},
		{
			"200_valid_paddle_webhook",
			http.MethodPost,
			"/v1/webhooks/paddle",
			validPaddleBody,
			map[string]string{"Paddle-Signature": signPaddleHeader(h.paddleSecret, h.now, validPaddleBody)},
			http.StatusOK,
		},
		{
			"200_valid_license_verify",
			http.MethodPost,
			"/v1/licenses/verify",
			[]byte(fmt.Sprintf(`{"license_key":%q,"device_id":"matrix-device-1"}`, issued.RawLicenseKey)),
			nil,
			http.StatusOK,
		},
	}

	for _, tc := range cases {
		req := httptest.NewRequest(tc.method, tc.path, bytes.NewReader(tc.body))
		req.RemoteAddr = "198.51.100.77:41000"
		for k, v := range tc.headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.server.Handler().ServeHTTP(rec, req)
		if rec.Code != tc.wantStatus {
			t.Errorf("[%s] %s %s: status = %d, want %d (body=%s)", tc.name, tc.method, tc.path, rec.Code, tc.wantStatus, rec.Body.String())
		}
		assertMandatoryAIAndSecurityHeaders(t, rec, tc.name)
	}
}

func TestOwnerAPIConfigGuardsBridgeLifecycleAndRateLimiterAlgorithms(t *testing.T) {
	t.Parallel()

	t.Run("NewServer validation and unconfigured admin token", func(t *testing.T) {
		if _, err := NewServer(ServerConfig{}); err == nil {
			t.Fatalf("expected error when Licensing is nil")
		}
		signer, _, _ := licensing.GenerateEphemeralSigner("kid-cfg")
		licSvc, _ := licensing.NewService(licensing.ServiceConfig{
			Store:  licensing.NewMemoryStore(),
			Signer: signer,
		})
		if _, err := NewServer(ServerConfig{Licensing: licSvc}); err == nil {
			t.Fatalf("expected error when Webhooks is nil")
		}

		// Empty AdminToken fails closed with 401 and AI headers.
		hNoAdmin := newDynamicTestHarness(t, 120, 120, 0, "")
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/admin/licenses", strings.NewReader(`{"product_code":"a","plan_code":"b"}`))
		req.Header.Set("Authorization", "Bearer anything")
		hNoAdmin.server.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unconfigured admin token expected 401, got %d", rec.Code)
		}
		assertMandatoryAIAndSecurityHeaders(t, rec, "unconfigured_admin")

		// Disabled provider returns 404 Not Found with AI headers.
		emptyReg := billing.NewRegistry()
		procEmpty, _ := billing.NewWebhookProcessor(emptyReg, billing.NewMemoryEventStore(), nil, nil)
		srvEmpty, err := NewServer(ServerConfig{
			Licensing: licSvc,
			Webhooks:  procEmpty,
		})
		if err != nil {
			t.Fatal(err)
		}
		recDis := httptest.NewRecorder()
		srvEmpty.Handler().ServeHTTP(recDis, httptest.NewRequest(http.MethodPost, "/v1/webhooks/paddle", strings.NewReader(`{}`)))
		if recDis.Code != http.StatusNotFound {
			t.Fatalf("disabled provider expected 404, got %d", recDis.Code)
		}
		assertMandatoryAIAndSecurityHeaders(t, recDis, "disabled_provider")
	})

	t.Run("LicenseBridge suspend, out-of-order revoke guard, and nil safety", func(t *testing.T) {
		// Nil bridge / nil service must be no-op.
		var nilBridge *LicenseBridge
		evDummy := billing.NormalizedEvent{Provider: billing.ProviderPaddle, EventID: "e0", OrderID: "o0"}
		if err := nilBridge.GrantEntitlement(context.Background(), evDummy); err != nil {
			t.Fatalf("nilBridge.GrantEntitlement: %v", err)
		}
		if err := nilBridge.RevokeEntitlement(context.Background(), evDummy, "r"); err != nil {
			t.Fatalf("nilBridge.RevokeEntitlement: %v", err)
		}
		if err := nilBridge.SuspendEntitlement(context.Background(), evDummy, "s"); err != nil {
			t.Fatalf("nilBridge.SuspendEntitlement: %v", err)
		}

		h := newDynamicTestHarness(t, 120, 120, 0, "tok")
		bridge := NewLicenseBridge(h.licenses)

		// Suspend/revoke for unknown external ref is idempotent no-op.
		if err := bridge.SuspendEntitlement(context.Background(), evDummy, "past_due"); err != nil {
			t.Fatalf("suspend unknown ref: %v", err)
		}
		if err := bridge.RevokeEntitlement(context.Background(), evDummy, "refund"); err != nil {
			t.Fatalf("revoke unknown ref: %v", err)
		}

		// Grant enterprise plan -> 5 activations, 4 skills.
		grantEv := billing.NormalizedEvent{
			Provider:       billing.ProviderStripe,
			EventID:        "evt_ent_1",
			SubscriptionID: "sub_ent_1",
			PlanCode:       "enterprise-annual",
		}
		if err := bridge.GrantEntitlement(context.Background(), grantEv); err != nil {
			t.Fatalf("GrantEntitlement: %v", err)
		}
		lic, err := h.licenses.FindByExternalRefs(context.Background(), grantEv.ExternalRefs())
		if err != nil || lic.MaxActivations != 5 || len(lic.Skills) != 4 || lic.ProductCode != "wallphp-desktop" {
			t.Fatalf("unexpected enterprise license: %+v err=%v", lic, err)
		}

		// Suspend via past_due webhook bridge.
		if err := bridge.SuspendEntitlement(context.Background(), grantEv, billing.EventSubscriptionPastDue); err != nil {
			t.Fatalf("SuspendEntitlement: %v", err)
		}
		licSusp, _ := h.licenses.GetLicense(context.Background(), lic.ID)
		if licSusp.Status != licensing.StatusSuspended {
			t.Fatalf("expected suspended, got %s", licSusp.Status)
		}

		// Revoke, then replay a stale GrantEntitlement for same ref: MUST NOT resurrect!
		if err := bridge.RevokeEntitlement(context.Background(), grantEv, "chargeback_dispute"); err != nil {
			t.Fatalf("RevokeEntitlement: %v", err)
		}
		if err := bridge.GrantEntitlement(context.Background(), grantEv); err != nil {
			t.Fatalf("stale GrantEntitlement after revoke: %v", err)
		}
		licFinal, _ := h.licenses.GetLicense(context.Background(), lic.ID)
		if licFinal.Status != licensing.StatusRevoked {
			t.Fatalf("stale grant resurrected revoked license to %s", licFinal.Status)
		}
	})

	t.Run("RateLimiter refill, stale/oldest eviction, ClientIP, and concurrency", func(t *testing.T) {
		clk := &apiMutableClock{now: time.Date(2026, 12, 5, 19, 0, 0, 0, time.UTC)}
		rl := NewRateLimiter(60, 2, clk, true) // 1 req/sec, burst 2
		rl.maxBuckets = 3

		// Burst of 2 allowed, 3rd denied with retryAfter >= 1s.
		if ok, _ := rl.Allow("10.0.0.1"); !ok {
			t.Fatalf("1st request should pass")
		}
		if ok, _ := rl.Allow("10.0.0.1"); !ok {
			t.Fatalf("2nd request should pass")
		}
		if ok, wait := rl.Allow("10.0.0.1"); ok || wait < time.Second {
			t.Fatalf("3rd request: ok=%v wait=%s, want denied with >=1s", ok, wait)
		}

		// Advance clock by 2 seconds -> token refills.
		clk.Advance(2 * time.Second)
		if ok, _ := rl.Allow("10.0.0.1"); !ok {
			t.Fatalf("request after 2s refill should pass")
		}

		// Fill maxBuckets=3 and trigger oldest eviction without growing unbounded.
		_, _ = rl.Allow("10.0.0.2")
		clk.Advance(time.Second)
		_, _ = rl.Allow("10.0.0.3")
		clk.Advance(time.Second)
		_, _ = rl.Allow("10.0.0.4")
		if len(rl.buckets) > rl.maxBuckets {
			t.Fatalf("buckets exceeded maxBuckets: %d > %d", len(rl.buckets), rl.maxBuckets)
		}

		// Advance past staleBucketTTL (15m) -> stale eviction cleans old buckets.
		clk.Advance(20 * time.Minute)
		_, _ = rl.Allow("10.0.0.5")
		if len(rl.buckets) != 1 {
			t.Fatalf("expected stale buckets evicted leaving 1, got %d", len(rl.buckets))
		}

		// ClientIP extraction with trustProxy=true vs trustProxy=false.
		reqXFF := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		reqXFF.RemoteAddr = "127.0.0.1:1234"
		reqXFF.Header.Set("X-Forwarded-For", "203.0.113.5, 10.0.0.1")
		if got := rl.ClientIP(reqXFF); got != "203.0.113.5" {
			t.Fatalf("trustProxy=true ClientIP = %q, want 203.0.113.5", got)
		}
		reqBadXFF := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		reqBadXFF.RemoteAddr = "198.51.100.9"
		reqBadXFF.Header.Set("X-Forwarded-For", "not-an-ip")
		if got := rl.ClientIP(reqBadXFF); got != "198.51.100.9" {
			t.Fatalf("invalid XFF fallback ClientIP = %q, want 198.51.100.9", got)
		}
		reqEmpty := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		reqEmpty.RemoteAddr = ""
		if got := rl.ClientIP(reqEmpty); got != "unknown" {
			t.Fatalf("empty RemoteAddr ClientIP = %q, want unknown", got)
		}

		// Untrusted proxy ignores spoofed X-Forwarded-For.
		rlNoTrust := NewRateLimiter(0, 0, nil, false)
		if got := rlNoTrust.ClientIP(reqXFF); got != "127.0.0.1" {
			t.Fatalf("trustProxy=false ClientIP = %q, want 127.0.0.1", got)
		}

		// Concurrent Allow stress under -race.
		var wg sync.WaitGroup
		for i := 0; i < 20; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				rlNoTrust.Allow(fmt.Sprintf("192.0.2.%d", idx%5))
			}(i)
		}
		wg.Wait()
	})
}

func TestJSONResponseFormatting(t *testing.T) {
	t.Parallel()

	h := newDynamicTestHarness(t, 120, 120, 0, "tok")
	rec := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/webhooks/paddle", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", rec.Code)
	}
	assertMandatoryAIAndSecurityHeaders(t, rec, "405_check")

	// Verify 400 error body is structured JSON with error.code and error.message.
	recBad := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recBad, httptest.NewRequest(http.MethodPost, "/v1/licenses/verify", strings.NewReader(`{invalid`)))
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", recBad.Code)
	}
	var errResp struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(recBad.Body.Bytes(), &errResp); err != nil || errResp.Error.Code != "invalid_json" {
		t.Fatalf("unexpected error JSON: %s (err=%v)", recBad.Body.String(), err)
	}
}
