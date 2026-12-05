package ownerapi

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
)

type testHarness struct {
	server       *Server
	licenses     *licensing.Service
	keyRing      *licensing.KeyRing
	now          time.Time
	adminToken   string
	paddleSecret string
	polarSecret  string
	stripeSecret string
}

func newTestHarness(t *testing.T, rateLimit, burst int, maxBody int64) *testHarness {
	t.Helper()
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	clk := clock.FixedClock{Current: now}

	signer, _, err := licensing.GenerateEphemeralSigner("wallphp_lic_ed25519_2026q4")
	if err != nil {
		t.Fatalf("GenerateEphemeralSigner: %v", err)
	}
	ring := licensing.NewKeyRing()
	licSvc, err := licensing.NewService(licensing.ServiceConfig{
		Store:      licensing.NewMemoryStore(),
		Signer:     signer,
		KeyRing:    ring,
		Clock:      clk,
		KeyPepper:  "test-pepper",
		DeviceSalt: "test-salt",
	})
	if err != nil {
		t.Fatalf("licensing.NewService: %v", err)
	}

	paddleSecret := "pdl_test_secret_abc123"
	polarSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("polar-test-secret-bytes-32-chars"))
	stripeSecret := "whsec_stripe_test_secret_abc123"

	reg := billing.NewRegistry()
	pdl, err := billing.NewPaddleProvider(billing.PaddleConfig{WebhookSecret: paddleSecret})
	if err != nil {
		t.Fatal(err)
	}
	pol, err := billing.NewPolarProvider(billing.PolarConfig{WebhookSecret: polarSecret})
	if err != nil {
		t.Fatal(err)
	}
	strp, err := billing.NewStripeProvider(billing.StripeConfig{WebhookSecret: stripeSecret})
	if err != nil {
		t.Fatal(err)
	}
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
	adminToken := "admin_super_secret_token_2026"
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

func assertSecurityAndAIHeaders(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	want := map[string]string{
		"Content-Usage":          "train-ai=n, ai-use=n",
		"X-Robots-Tag":           "noai, noimageai, noindex",
		"X-Content-Type-Options": "nosniff",
		"X-Frame-Options":        "DENY",
		"Referrer-Policy":        "no-referrer",
	}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("header %s = %q, want %q", k, got, v)
		}
	}
}

func signPaddleHeader(secret string, ts time.Time, body []byte) string {
	tsStr := fmt.Sprintf("%d", ts.Unix())
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsStr + ":"))
	mac.Write(body)
	return fmt.Sprintf("ts=%s;h1=%s", tsStr, hex.EncodeToString(mac.Sum(nil)))
}

func signPolarHeaders(secret, id string, ts time.Time, body []byte) (string, string, string) {
	rawKey, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil {
		panic(err)
	}
	tsStr := fmt.Sprintf("%d", ts.Unix())
	mac := hmac.New(sha256.New, rawKey)
	mac.Write([]byte(id + "." + tsStr + "."))
	mac.Write(body)
	return id, tsStr, "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func signStripeHeader(secret string, ts time.Time, body []byte) string {
	tsStr := fmt.Sprintf("%d", ts.Unix())
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsStr + "."))
	mac.Write(body)
	return fmt.Sprintf("t=%s,v1=%s", tsStr, hex.EncodeToString(mac.Sum(nil)))
}

func TestStaticAIPolicyAndDiscoveryEndpoints(t *testing.T) {
	h := newTestHarness(t, 120, 120, 0)

	// /robots.txt
	rec := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/robots.txt", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /robots.txt = %d", rec.Code)
	}
	assertSecurityAndAIHeaders(t, rec)
	robots := rec.Body.String()
	for _, token := range []string{"User-agent: __usage_ai-training", "GPTBot", "ClaudeBot", "Google-Extended", "Bytespider", "cohere-ai"} {
		if !strings.Contains(robots, token) {
			t.Errorf("/robots.txt missing %q", token)
		}
	}

	// /.well-known/ai.txt
	rec = httptest.NewRecorder()
	h.server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/ai.txt", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Training: deny") {
		t.Fatalf("GET /.well-known/ai.txt unexpected response: %d", rec.Code)
	}
	assertSecurityAndAIHeaders(t, rec)

	// /.well-known/ai.json
	rec = httptest.NewRecorder()
	h.server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/ai.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /.well-known/ai.json = %d", rec.Code)
	}
	assertSecurityAndAIHeaders(t, rec)
	var aiJSON map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &aiJSON); err != nil {
		t.Fatalf("/.well-known/ai.json invalid JSON: %v", err)
	}

	// /.well-known/tdmrep.json
	rec = httptest.NewRecorder()
	h.server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/tdmrep.json", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /.well-known/tdmrep.json = %d", rec.Code)
	}
	assertSecurityAndAIHeaders(t, rec)
	var tdm []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &tdm); err != nil || len(tdm) == 0 {
		t.Fatalf("/.well-known/tdmrep.json invalid JSON: %v", err)
	}

	// /healthz
	rec = httptest.NewRecorder()
	h.server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /healthz = %d", rec.Code)
	}
	assertSecurityAndAIHeaders(t, rec)

	// /v1/keys/public — MUST expose ONLY public keys, NEVER private keys!
	rec = httptest.NewRecorder()
	h.server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/keys/public", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/keys/public = %d", rec.Code)
	}
	assertSecurityAndAIHeaders(t, rec)
	if strings.Contains(strings.ToLower(rec.Body.String()), "private") {
		t.Fatalf("/v1/keys/public leaked private key reference: %s", rec.Body.String())
	}
	var keysResp struct {
		Keys []licensing.PublicKeyRecord `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &keysResp); err != nil || len(keysResp.Keys) != 1 {
		t.Fatalf("unexpected /v1/keys/public payload: %s (err=%v)", rec.Body.String(), err)
	}
	if keysResp.Keys[0].KeyID != "wallphp_lic_ed25519_2026q4" || keysResp.Keys[0].PublicKeyBase64 == "" {
		t.Fatalf("unexpected key metadata: %+v", keysResp.Keys[0])
	}
}

func TestWebhookEndToEndValidTamperedReplayedIdempotentAndRefundRevocation(t *testing.T) {
	h := newTestHarness(t, 120, 120, 0)

	// 1. Valid Paddle payment auto-issues license.
	paidBody := []byte(`{"event_id":"evt_pdl_100","event_type":"transaction.completed","occurred_at":"2026-12-05T12:00:00Z","data":{"id":"txn_100","customer_id":"ctm_1","currency_code":"USD","custom_data":{"customer_email":"buyer@example.com","product_code":"wallphp-desktop","plan_code":"pro-annual"},"details":{"totals":{"total":"9900","currency_code":"USD"}}}}`)
	req := httptest.NewRequest(http.MethodPost, "/v1/webhooks/paddle", bytes.NewReader(paidBody))
	req.Header.Set("Paddle-Signature", signPaddleHeader(h.paddleSecret, h.now, paidBody))
	rec := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid paddle webhook: status=%d body=%s", rec.Code, rec.Body.String())
	}
	assertSecurityAndAIHeaders(t, rec)

	lic, err := h.licenses.FindByExternalRefs(context.Background(), []string{"paddle:ord:txn_100"})
	if err != nil || lic.Status != licensing.StatusActive {
		t.Fatalf("expected auto-issued active license, got lic=%+v err=%v", lic, err)
	}

	// 2. Duplicate delivery returns 200 OK with duplicate=true (idempotent).
	reqDup := httptest.NewRequest(http.MethodPost, "/v1/webhooks/paddle", bytes.NewReader(paidBody))
	reqDup.Header.Set("Paddle-Signature", signPaddleHeader(h.paddleSecret, h.now, paidBody))
	recDup := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recDup, reqDup)
	if recDup.Code != http.StatusOK || !strings.Contains(recDup.Body.String(), `"duplicate":true`) {
		t.Fatalf("duplicate webhook expected 200 duplicate=true, got %d %s", recDup.Code, recDup.Body.String())
	}

	// 3. Tampered signature -> 401 Unauthorized.
	reqTamp := httptest.NewRequest(http.MethodPost, "/v1/webhooks/paddle", bytes.NewReader(append(paidBody, ' ')))
	reqTamp.Header.Set("Paddle-Signature", signPaddleHeader(h.paddleSecret, h.now, paidBody))
	recTamp := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recTamp, reqTamp)
	if recTamp.Code != http.StatusUnauthorized {
		t.Fatalf("tampered webhook expected 401, got %d", recTamp.Code)
	}
	assertSecurityAndAIHeaders(t, recTamp)

	// 4. Replayed Paddle timestamp (10s old vs 5s tolerance) -> 401 Unauthorized.
	reqReplay := httptest.NewRequest(http.MethodPost, "/v1/webhooks/paddle", bytes.NewReader(paidBody))
	reqReplay.Header.Set("Paddle-Signature", signPaddleHeader(h.paddleSecret, h.now.Add(-10*time.Second), paidBody))
	recReplay := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recReplay, reqReplay)
	if recReplay.Code != http.StatusUnauthorized {
		t.Fatalf("replayed paddle webhook expected 401, got %d", recReplay.Code)
	}

	// 5. Paddle refund automatically revokes the issued license!
	refundBody := []byte(`{"event_id":"evt_pdl_101","event_type":"adjustment.created","occurred_at":"2026-12-05T12:00:00Z","data":{"id":"adj_1","transaction_id":"txn_100","action":"refund"}}`)
	reqRef := httptest.NewRequest(http.MethodPost, "/v1/webhooks/paddle", bytes.NewReader(refundBody))
	reqRef.Header.Set("Paddle-Signature", signPaddleHeader(h.paddleSecret, h.now, refundBody))
	recRef := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recRef, reqRef)
	if recRef.Code != http.StatusOK || !strings.Contains(recRef.Body.String(), `"action":"revoked"`) {
		t.Fatalf("refund webhook failed: %d %s", recRef.Code, recRef.Body.String())
	}

	updatedLic, err := h.licenses.GetLicense(context.Background(), lic.ID)
	if err != nil || updatedLic.Status != licensing.StatusRevoked {
		t.Fatalf("expected license revoked after refund webhook, got status=%q err=%v", updatedLic.Status, err)
	}

	// 6. Polar valid order.paid -> auto-issues, then order.refunded -> revokes.
	polarPaid := []byte(`{"type":"order.paid","timestamp":"2026-12-05T12:00:00Z","data":{"id":"ord_polar_1","customer":{"id":"cus_p1","email":"polar@example.com"},"amount":4900,"currency":"usd","metadata":{"product_code":"wallphp-desktop","plan_code":"pro-annual"}}}`)
	pid, pts, psig := signPolarHeaders(h.polarSecret, "msg_polar_paid_1", h.now, polarPaid)
	reqPol := httptest.NewRequest(http.MethodPost, "/v1/webhooks/polar", bytes.NewReader(polarPaid))
	reqPol.Header.Set("webhook-id", pid)
	reqPol.Header.Set("webhook-timestamp", pts)
	reqPol.Header.Set("webhook-signature", psig)
	recPol := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recPol, reqPol)
	if recPol.Code != http.StatusOK {
		t.Fatalf("polar paid webhook failed: %d %s", recPol.Code, recPol.Body.String())
	}
	polLic, err := h.licenses.FindByExternalRefs(context.Background(), []string{"polar:ord:ord_polar_1"})
	if err != nil || polLic.Status != licensing.StatusActive {
		t.Fatalf("expected polar active license, got %+v err=%v", polLic, err)
	}

	// 7. Stripe valid checkout.session.completed -> auto-issues, then charge.dispute.created -> revokes.
	stripePaid := []byte(`{"id":"evt_strp_1","type":"checkout.session.completed","created":1796472000,"data":{"object":{"id":"cs_1","payment_intent":"pi_strp_1","customer":"cus_s1","customer_email":"stripe@example.com","currency":"usd","amount_total":12900,"metadata":{"product_code":"wallphp-desktop","plan_code":"team-annual"}}}}`)
	reqStrp := httptest.NewRequest(http.MethodPost, "/v1/webhooks/stripe", bytes.NewReader(stripePaid))
	reqStrp.Header.Set("Stripe-Signature", signStripeHeader(h.stripeSecret, h.now, stripePaid))
	recStrp := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recStrp, reqStrp)
	if recStrp.Code != http.StatusOK {
		t.Fatalf("stripe paid webhook failed: %d %s", recStrp.Code, recStrp.Body.String())
	}
	strpLic, err := h.licenses.FindByExternalRefs(context.Background(), []string{"stripe:ord:pi_strp_1"})
	if err != nil || strpLic.Status != licensing.StatusActive {
		t.Fatalf("expected stripe active license, got %+v err=%v", strpLic, err)
	}

	stripeDispute := []byte(`{"id":"evt_strp_2","type":"charge.dispute.created","created":1796472001,"data":{"object":{"id":"dp_1","payment_intent":"pi_strp_1","amount":12900,"currency":"usd"}}}`)
	reqDisp := httptest.NewRequest(http.MethodPost, "/v1/webhooks/stripe", bytes.NewReader(stripeDispute))
	reqDisp.Header.Set("Stripe-Signature", signStripeHeader(h.stripeSecret, h.now, stripeDispute))
	recDisp := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recDisp, reqDisp)
	if recDisp.Code != http.StatusOK {
		t.Fatalf("stripe dispute webhook failed: %d %s", recDisp.Code, recDisp.Body.String())
	}
	strpLicAfter, _ := h.licenses.GetLicense(context.Background(), strpLic.ID)
	if strpLicAfter.Status != licensing.StatusRevoked {
		t.Fatalf("expected stripe license revoked on chargeback dispute, got %s", strpLicAfter.Status)
	}

	// 8. Deprecated Lemon Squeezy route returns 410 Gone.
	reqLS := httptest.NewRequest(http.MethodPost, "/v1/webhooks/lemon_squeezy", bytes.NewReader([]byte(`{}`)))
	recLS := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recLS, reqLS)
	if recLS.Code != http.StatusGone {
		t.Fatalf("lemon_squeezy expected 410 Gone, got %d", recLS.Code)
	}
}

func TestAdminAuthLicensingActivateVerifyAndRevoke(t *testing.T) {
	h := newTestHarness(t, 120, 120, 0)

	issuePayload := `{"product_code":"wallphp-desktop","plan_code":"pro-annual","customer_email":"admin-buyer@example.com","max_activations":1,"valid_days":365}`

	// Missing Authorization -> 401
	recNoAuth := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recNoAuth, httptest.NewRequest(http.MethodPost, "/v1/admin/licenses", strings.NewReader(issuePayload)))
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("missing admin auth expected 401, got %d", recNoAuth.Code)
	}
	assertSecurityAndAIHeaders(t, recNoAuth)

	// Wrong Bearer token -> 401
	reqWrongAuth := httptest.NewRequest(http.MethodPost, "/v1/admin/licenses", strings.NewReader(issuePayload))
	reqWrongAuth.Header.Set("Authorization", "Bearer wrong_token")
	recWrongAuth := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recWrongAuth, reqWrongAuth)
	if recWrongAuth.Code != http.StatusUnauthorized {
		t.Fatalf("wrong admin auth expected 401, got %d", recWrongAuth.Code)
	}

	// Valid Bearer token -> 201 Created
	reqIssue := httptest.NewRequest(http.MethodPost, "/v1/admin/licenses", strings.NewReader(issuePayload))
	reqIssue.Header.Set("Authorization", "Bearer "+h.adminToken)
	recIssue := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recIssue, reqIssue)
	if recIssue.Code != http.StatusCreated {
		t.Fatalf("admin issue expected 201, got %d body=%s", recIssue.Code, recIssue.Body.String())
	}
	var issued licensing.IssuedLicense
	if err := json.Unmarshal(recIssue.Body.Bytes(), &issued); err != nil {
		t.Fatalf("decode issued license: %v", err)
	}

	// Activate device 1 -> 200 OK + desktop-verifiable Ed25519 SignedEntitlement
	actReqBody := fmt.Sprintf(`{"license_key":%q,"device_id":"device-alpha","device_label":"Dev Box","os_family":"linux","app_version":"1.0.0"}`, issued.RawLicenseKey)
	recAct := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recAct, httptest.NewRequest(http.MethodPost, "/v1/licenses/activate", strings.NewReader(actReqBody)))
	if recAct.Code != http.StatusOK {
		t.Fatalf("activate device 1 expected 200, got %d body=%s", recAct.Code, recAct.Body.String())
	}
	var actRes licensing.ActivationResult
	if err := json.Unmarshal(recAct.Body.Bytes(), &actRes); err != nil {
		t.Fatalf("decode activation result: %v", err)
	}
	verifier, _ := licensing.NewVerifier(h.keyRing)
	if err := verifier.Verify(actRes.SignedEntitlement, h.now); err != nil {
		t.Fatalf("desktop Ed25519 verification of activated entitlement failed: %v", err)
	}

	// Activate device 2 exceeds max_activations=1 -> 409 Conflict
	actReq2 := fmt.Sprintf(`{"license_key":%q,"device_id":"device-beta"}`, issued.RawLicenseKey)
	recAct2 := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recAct2, httptest.NewRequest(http.MethodPost, "/v1/licenses/activate", strings.NewReader(actReq2)))
	if recAct2.Code != http.StatusConflict {
		t.Fatalf("activate device 2 expected 409 Conflict, got %d", recAct2.Code)
	}

	// Verify device 1 -> 200 OK
	verReqBody := fmt.Sprintf(`{"license_key":%q,"device_id":"device-alpha"}`, issued.RawLicenseKey)
	recVer := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recVer, httptest.NewRequest(http.MethodPost, "/v1/licenses/verify", strings.NewReader(verReqBody)))
	if recVer.Code != http.StatusOK {
		t.Fatalf("verify device 1 expected 200, got %d body=%s", recVer.Code, recVer.Body.String())
	}

	// Admin revoke -> 200 OK
	revokeBody := fmt.Sprintf(`{"license_id":%q,"reason":"manual_abuse_revocation"}`, issued.License.ID)
	reqRev := httptest.NewRequest(http.MethodPost, "/v1/admin/licenses/revoke", strings.NewReader(revokeBody))
	reqRev.Header.Set("Authorization", "Bearer "+h.adminToken)
	recRev := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recRev, reqRev)
	if recRev.Code != http.StatusOK {
		t.Fatalf("admin revoke expected 200, got %d body=%s", recRev.Code, recRev.Body.String())
	}

	// Subsequent verify -> 403 Forbidden
	recVerAfter := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recVerAfter, httptest.NewRequest(http.MethodPost, "/v1/licenses/verify", strings.NewReader(verReqBody)))
	if recVerAfter.Code != http.StatusForbidden {
		t.Fatalf("verify after revocation expected 403, got %d", recVerAfter.Code)
	}
}

func TestRateLimitingAndOversizedBodyProtection(t *testing.T) {
	// Burst of 3 requests per IP, 256-byte max request body.
	h := newTestHarness(t, 60, 3, 256)

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.RemoteAddr = "203.0.113.10:50000"
		rec := httptest.NewRecorder()
		h.server.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d expected 200, got %d", i+1, rec.Code)
		}
	}

	// 4th request from same IP hits 429 Too Many Requests WITH security + AI headers!
	req4 := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req4.RemoteAddr = "203.0.113.10:50001"
	rec4 := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(rec4, req4)
	if rec4.Code != http.StatusTooManyRequests {
		t.Fatalf("4th request expected 429 Too Many Requests, got %d", rec4.Code)
	}
	if rec4.Header().Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 response")
	}
	assertSecurityAndAIHeaders(t, rec4)

	// Different IP is unaffected and hits 413 Request Entity Too Large on oversized body.
	oversized := bytes.Repeat([]byte("A"), 512)
	reqBig := httptest.NewRequest(http.MethodPost, "/v1/webhooks/paddle", bytes.NewReader(oversized))
	reqBig.RemoteAddr = "198.51.100.25:50002"
	recBig := httptest.NewRecorder()
	h.server.Handler().ServeHTTP(recBig, reqBig)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body expected 413, got %d body=%s", recBig.Code, recBig.Body.String())
	}
	assertSecurityAndAIHeaders(t, recBig)
}

func TestMySQLInitialMigrationCompletenessAndSecurity(t *testing.T) {
	schemaPath := filepath.Join("..", "..", "migrations", "mysql", "001_initial_owner_schema.sql")
	raw, err := os.ReadFile(schemaPath)
	if err != nil {
		t.Fatalf("read MySQL migration %s: %v", schemaPath, err)
	}
	sqlText := string(raw)
	requiredTables := []string{
		"schema_migrations",
		"users",
		"products",
		"plans",
		"signing_keys",
		"orders",
		"subscriptions",
		"payment_events",
		"licenses",
		"activations",
		"audit_logs",
	}
	for _, tbl := range requiredTables {
		if !strings.Contains(sqlText, "CREATE TABLE IF NOT EXISTS "+tbl) {
			t.Errorf("migration missing required table %q", tbl)
		}
	}
	// Ensure signing_keys never has a private_key column.
	if strings.Contains(strings.ToLower(sqlText), "private_key_pem") || strings.Contains(strings.ToLower(sqlText), "private_key_b64") {
		t.Fatalf("MySQL schema must never define private key storage columns")
	}
}
