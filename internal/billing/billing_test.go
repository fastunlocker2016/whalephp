package billing

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
)

func signPaddle(secret string, ts time.Time, body []byte) http.Header {
	tsStr := fmt.Sprintf("%d", ts.Unix())
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsStr + ":"))
	mac.Write(body)
	h := http.Header{}
	h.Set("Paddle-Signature", fmt.Sprintf("ts=%s;h1=%s", tsStr, hex.EncodeToString(mac.Sum(nil))))
	return h
}

func signPolar(secret string, id string, ts time.Time, body []byte) http.Header {
	key, err := decodePolarWebhookSecret(secret)
	if err != nil {
		panic(err)
	}
	tsStr := fmt.Sprintf("%d", ts.Unix())
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(id + "." + tsStr + "."))
	mac.Write(body)
	h := http.Header{}
	h.Set("webhook-id", id)
	h.Set("webhook-timestamp", tsStr)
	h.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	return h
}

func signStripe(secret string, ts time.Time, body []byte) http.Header {
	tsStr := fmt.Sprintf("%d", ts.Unix())
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(tsStr + "."))
	mac.Write(body)
	h := http.Header{}
	h.Set("Stripe-Signature", fmt.Sprintf("t=%s,v1=%s", tsStr, hex.EncodeToString(mac.Sum(nil))))
	return h
}

type fakeFulfiller struct {
	mu      sync.Mutex
	grants  []NormalizedEvent
	revokes []struct {
		ev     NormalizedEvent
		reason string
	}
	suspends []struct {
		ev     NormalizedEvent
		reason string
	}
	grantCount atomic.Int64
}

func (f *fakeFulfiller) GrantEntitlement(_ context.Context, ev NormalizedEvent) error {
	f.grantCount.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.grants = append(f.grants, ev)
	return nil
}

func (f *fakeFulfiller) RevokeEntitlement(_ context.Context, ev NormalizedEvent, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revokes = append(f.revokes, struct {
		ev     NormalizedEvent
		reason string
	}{ev: ev, reason: reason})
	return nil
}

func (f *fakeFulfiller) SuspendEntitlement(_ context.Context, ev NormalizedEvent, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.suspends = append(f.suspends, struct {
		ev     NormalizedEvent
		reason string
	}{ev: ev, reason: reason})
	return nil
}

func TestRegistryLemonSqueezyDeprecation(t *testing.T) {
	reg := NewRegistry()

	for _, alias := range []string{"lemon_squeezy", "LEMON_SQUEEZY", "lemonsqueezy", "lemon-squeezy"} {
		_, err := reg.Provider(alias)
		if !errors.Is(err, ErrDeprecatedProvider) {
			t.Fatalf("Provider(%q) error = %v, want ErrDeprecatedProvider", alias, err)
		}
		if !strings.Contains(err.Error(), "November 16, 2026") || !strings.Contains(err.Error(), "March 31, 2027") {
			t.Fatalf("Provider(%q) error message missing sunset dates: %v", alias, err)
		}
	}

	if _, err := reg.Provider("unknown_psp"); !errors.Is(err, ErrUnknownProvider) {
		t.Fatalf("expected ErrUnknownProvider, got %v", err)
	}

	if err := reg.Register(nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for nil provider, got %v", err)
	}
}

func TestPaddleWebhookVerificationAndParsing(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	secret := "pdl_ntfset_test_secret_0123456789"
	p, err := NewPaddleProvider(PaddleConfig{WebhookSecret: secret})
	if err != nil {
		t.Fatalf("NewPaddleProvider: %v", err)
	}

	tests := []struct {
		name      string
		body      string
		wantType  string
		wantOrder string
		wantSub   string
	}{
		{
			name:      "transaction.completed",
			body:      `{"event_id":"evt_pdl_1","event_type":"transaction.completed","occurred_at":"2026-12-05T09:59:58Z","data":{"id":"txn_100","customer_id":"ctm_1","currency_code":"USD","custom_data":{"user_id":"usr_1","customer_email":"alice@example.com","product_code":"wallphp-desktop","plan_code":"pro-annual"},"details":{"totals":{"total":"9900","currency_code":"USD"}}}}`,
			wantType:  EventOrderPaid,
			wantOrder: "txn_100",
		},
		{
			name:     "subscription.activated",
			body:     `{"event_id":"evt_pdl_2","event_type":"subscription.activated","occurred_at":"2026-12-05T09:59:59Z","data":{"id":"sub_200","customer_id":"ctm_1","currency_code":"USD","custom_data":{"product_code":"wallphp-desktop","plan_code":"pro-monthly"}}}`,
			wantType: EventSubscriptionActive,
			wantSub:  "sub_200",
		},
		{
			name:     "subscription.canceled",
			body:     `{"event_id":"evt_pdl_3","event_type":"subscription.canceled","occurred_at":"2026-12-05T09:59:59Z","data":{"id":"sub_200","customer_id":"ctm_1"}}`,
			wantType: EventSubscriptionCanceled,
			wantSub:  "sub_200",
		},
		{
			name:      "adjustment.created refund",
			body:      `{"event_id":"evt_pdl_4","event_type":"adjustment.created","occurred_at":"2026-12-05T09:59:59Z","data":{"id":"adj_1","transaction_id":"txn_100","action":"refund","customer_id":"ctm_1","currency_code":"USD","totals":{"total":"9900"}}}`,
			wantType:  EventOrderRefunded,
			wantOrder: "txn_100",
		},
		{
			name:      "adjustment.created chargeback",
			body:      `{"event_id":"evt_pdl_5","event_type":"adjustment.created","occurred_at":"2026-12-05T09:59:59Z","data":{"id":"adj_2","transaction_id":"txn_100","action":"chargeback","customer_id":"ctm_1"}}`,
			wantType:  EventDisputeCreated,
			wantOrder: "txn_100",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.body)
			hdr := signPaddle(secret, now.Add(-2*time.Second), raw)
			ev, err := p.VerifyAndParseWebhook(hdr, raw, now)
			if err != nil {
				t.Fatalf("VerifyAndParseWebhook unexpected err: %v", err)
			}
			if ev.Provider != ProviderPaddle || ev.Type != tc.wantType {
				t.Fatalf("got provider=%s type=%s, want paddle/%s", ev.Provider, ev.Type, tc.wantType)
			}
			if tc.wantOrder != "" && ev.OrderID != tc.wantOrder {
				t.Fatalf("OrderID = %q, want %q", ev.OrderID, tc.wantOrder)
			}
			if tc.wantSub != "" && ev.SubscriptionID != tc.wantSub {
				t.Fatalf("SubscriptionID = %q, want %q", ev.SubscriptionID, tc.wantSub)
			}
			// Redacted audit JSON must not leak customer email.
			if strings.Contains(string(ev.RedactedPayloadJSON), "alice@example.com") {
				t.Fatalf("RedactedPayloadJSON leaked customer email: %s", string(ev.RedactedPayloadJSON))
			}
		})
	}

	// Negative tests
	validBody := []byte(`{"event_id":"evt_neg","event_type":"transaction.completed","data":{"id":"txn_neg"}}`)
	t.Run("missing header", func(t *testing.T) {
		_, err := p.VerifyAndParseWebhook(http.Header{}, validBody, now)
		if !errors.Is(err, ErrMissingSignature) {
			t.Fatalf("got %v, want ErrMissingSignature", err)
		}
	})
	t.Run("tampered 1 byte", func(t *testing.T) {
		hdr := signPaddle(secret, now, validBody)
		tampered := append([]byte(nil), validBody...)
		tampered[len(tampered)-2] = 'X'
		_, err := p.VerifyAndParseWebhook(hdr, tampered, now)
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})
	t.Run("wrong secret", func(t *testing.T) {
		hdr := signPaddle("wrong_secret", now, validBody)
		_, err := p.VerifyAndParseWebhook(hdr, validBody, now)
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("got %v, want ErrInvalidSignature", err)
		}
	})
	t.Run("replay outside default 5s window", func(t *testing.T) {
		hdr := signPaddle(secret, now.Add(-6*time.Second), validBody)
		_, err := p.VerifyAndParseWebhook(hdr, validBody, now)
		if !errors.Is(err, ErrReplayAttack) {
			t.Fatalf("got %v, want ErrReplayAttack", err)
		}
	})
	t.Run("future timestamp outside default 5s window", func(t *testing.T) {
		hdr := signPaddle(secret, now.Add(6*time.Second), validBody)
		_, err := p.VerifyAndParseWebhook(hdr, validBody, now)
		if !errors.Is(err, ErrReplayAttack) {
			t.Fatalf("got %v, want ErrReplayAttack", err)
		}
	})
	t.Run("configurable 5m window", func(t *testing.T) {
		p5m, err := NewPaddleProvider(PaddleConfig{WebhookSecret: secret, ReplayTolerance: 5 * time.Minute})
		if err != nil {
			t.Fatalf("NewPaddleProvider: %v", err)
		}
		hdr := signPaddle(secret, now.Add(-60*time.Second), validBody)
		if _, err := p5m.VerifyAndParseWebhook(hdr, validBody, now); err != nil {
			t.Fatalf("expected 60s old webhook to pass 5m window: %v", err)
		}
		hdrOld := signPaddle(secret, now.Add(-301*time.Second), validBody)
		if _, err := p5m.VerifyAndParseWebhook(hdrOld, validBody, now); !errors.Is(err, ErrReplayAttack) {
			t.Fatalf("expected 301s old webhook to fail with ErrReplayAttack, got %v", err)
		}
	})
	t.Run("malformed JSON with valid signature", func(t *testing.T) {
		badJSON := []byte(`{"event_id":`)
		hdr := signPaddle(secret, now, badJSON)
		_, err := p.VerifyAndParseWebhook(hdr, badJSON, now)
		if !errors.Is(err, ErrMalformedPayload) {
			t.Fatalf("got %v, want ErrMalformedPayload", err)
		}
	})
}

func TestPolarWebhookVerificationAndParsing(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	whsecSecret := "whsec_" + base64.StdEncoding.EncodeToString([]byte("polar-super-secret-key-32-bytes!"))
	rawSecret := "polar-raw-secret-string"

	for _, secret := range []string{whsecSecret, rawSecret} {
		t.Run("secret_format_"+secret[:5], func(t *testing.T) {
			p, err := NewPolarProvider(PolarConfig{WebhookSecret: secret})
			if err != nil {
				t.Fatalf("NewPolarProvider: %v", err)
			}

			events := []struct {
				id       string
				body     string
				wantType string
			}{
				{
					id:       "msg_polar_1",
					body:     `{"type":"order.paid","timestamp":"2026-12-05T09:59:00Z","data":{"id":"ord_p1","customer":{"id":"cus_p1","email":"dev@example.com"},"amount":4900,"currency":"usd","metadata":{"product_code":"wallphp-desktop","plan_code":"pro-annual"}}}`,
					wantType: EventOrderPaid,
				},
				{
					id:       "msg_polar_2",
					body:     `{"type":"subscription.active","timestamp":"2026-12-05T09:59:10Z","data":{"id":"sub_p1","customer_id":"cus_p1","metadata":{"product_code":"wallphp-desktop","plan_code":"pro-monthly"}}}`,
					wantType: EventSubscriptionActive,
				},
				{
					id:       "msg_polar_3",
					body:     `{"type":"subscription.revoked","timestamp":"2026-12-05T09:59:20Z","data":{"id":"sub_p1","customer_id":"cus_p1"}}`,
					wantType: EventSubscriptionRevoked,
				},
				{
					id:       "msg_polar_4",
					body:     `{"type":"order.refunded","timestamp":"2026-12-05T09:59:30Z","data":{"id":"ord_p1","customer_id":"cus_p1","amount":4900,"currency":"usd"}}`,
					wantType: EventOrderRefunded,
				},
				{
					id:       "msg_polar_5",
					body:     `{"type":"benefit_grant.updated","timestamp":"2026-12-05T09:59:40Z","data":{"id":"bg_1","customer_id":"cus_p1"}}`,
					wantType: EventBenefitUpdated,
				},
			}

			for _, tc := range events {
				raw := []byte(tc.body)
				hdr := signPolar(secret, tc.id, now.Add(-10*time.Second), raw)
				ev, err := p.VerifyAndParseWebhook(hdr, raw, now)
				if err != nil {
					t.Fatalf("event %s failed: %v", tc.id, err)
				}
				if ev.EventID != tc.id || ev.Type != tc.wantType {
					t.Fatalf("got id=%s type=%s, want %s/%s", ev.EventID, ev.Type, tc.id, tc.wantType)
				}
			}

			// Multi-signature rotation header ("v1,<old> v1,<current>")
			raw := []byte(events[0].body)
			hdr := signPolar(secret, "msg_rot", now, raw)
			hdr.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(make([]byte, 32))+" "+hdr.Get("webhook-signature"))
			if _, err := p.VerifyAndParseWebhook(hdr, raw, now); err != nil {
				t.Fatalf("rotated webhook-signature failed: %v", err)
			}

			// Missing header
			if _, err := p.VerifyAndParseWebhook(http.Header{}, raw, now); !errors.Is(err, ErrMissingSignature) {
				t.Fatalf("want ErrMissingSignature, got %v", err)
			}
			// Replay attack
			oldHdr := signPolar(secret, "msg_old", now.Add(-6*time.Minute), raw)
			if _, err := p.VerifyAndParseWebhook(oldHdr, raw, now); !errors.Is(err, ErrReplayAttack) {
				t.Fatalf("want ErrReplayAttack, got %v", err)
			}
			// Tampered body
			goodHdr := signPolar(secret, "msg_tamp", now, raw)
			if _, err := p.VerifyAndParseWebhook(goodHdr, append(raw, ' '), now); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("want ErrInvalidSignature, got %v", err)
			}
		})
	}
}

func TestStripeWebhookVerificationAndParsing(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	secret := "whsec_stripe_test_secret_123456"
	s, err := NewStripeProvider(StripeConfig{WebhookSecret: secret})
	if err != nil {
		t.Fatalf("NewStripeProvider: %v", err)
	}

	cases := []struct {
		name     string
		body     string
		wantType string
	}{
		{
			name:     "checkout.session.completed",
			body:     `{"id":"evt_s1","type":"checkout.session.completed","created":1796464790,"data":{"object":{"id":"cs_1","payment_intent":"pi_1","customer":"cus_s1","customer_details":{"email":"bob@example.com"},"currency":"usd","amount_total":12900,"metadata":{"product_code":"wallphp-desktop","plan_code":"team-annual"}}}}`,
			wantType: EventOrderPaid,
		},
		{
			name:     "invoice.paid",
			body:     `{"id":"evt_s2","type":"invoice.paid","created":1796464791,"data":{"object":{"id":"in_1","subscription":"sub_s1","customer":"cus_s1","customer_email":"bob@example.com","currency":"usd","amount_paid":12900}}}`,
			wantType: EventOrderPaid,
		},
		{
			name:     "customer.subscription.deleted",
			body:     `{"id":"evt_s3","type":"customer.subscription.deleted","created":1796464792,"data":{"object":{"id":"sub_s1","customer":"cus_s1","status":"canceled"}}}`,
			wantType: EventSubscriptionCanceled,
		},
		{
			name:     "charge.refunded",
			body:     `{"id":"evt_s4","type":"charge.refunded","created":1796464793,"data":{"object":{"id":"ch_1","payment_intent":"pi_1","customer":"cus_s1","currency":"usd","amount":12900}}}`,
			wantType: EventOrderRefunded,
		},
		{
			name:     "charge.dispute.created",
			body:     `{"id":"evt_s5","type":"charge.dispute.created","created":1796464794,"data":{"object":{"id":"dp_1","charge":"ch_1","payment_intent":"pi_1","currency":"usd","amount":12900}}}`,
			wantType: EventDisputeCreated,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.body)
			hdr := signStripe(secret, now.Add(-30*time.Second), raw)
			ev, err := s.VerifyAndParseWebhook(hdr, raw, now)
			if err != nil {
				t.Fatalf("VerifyAndParseWebhook failed: %v", err)
			}
			if ev.Type != tc.wantType {
				t.Fatalf("got type %q, want %q", ev.Type, tc.wantType)
			}
		})
	}

	raw := []byte(cases[0].body)
	if _, err := s.VerifyAndParseWebhook(http.Header{}, raw, now); !errors.Is(err, ErrMissingSignature) {
		t.Fatalf("want ErrMissingSignature, got %v", err)
	}
	if _, err := s.VerifyAndParseWebhook(signStripe(secret, now.Add(-10*time.Minute), raw), raw, now); !errors.Is(err, ErrReplayAttack) {
		t.Fatalf("want ErrReplayAttack, got %v", err)
	}
	if _, err := s.VerifyAndParseWebhook(signStripe(secret, now, raw), append(raw, '!'), now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("want ErrInvalidSignature, got %v", err)
	}
	badJSON := []byte(`not-json`)
	if _, err := s.VerifyAndParseWebhook(signStripe(secret, now, badJSON), badJSON, now); !errors.Is(err, ErrMalformedPayload) {
		t.Fatalf("want ErrMalformedPayload, got %v", err)
	}
}

func TestWebhookProcessorIdempotencyAndRevocation(t *testing.T) {
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	paddleSecret := "pdl_secret_123"
	polarSecret := "polar_secret_123"
	stripeSecret := "stripe_secret_123"

	reg := NewRegistry()
	pdl, _ := NewPaddleProvider(PaddleConfig{WebhookSecret: paddleSecret})
	pol, _ := NewPolarProvider(PolarConfig{WebhookSecret: polarSecret})
	strp, _ := NewStripeProvider(StripeConfig{WebhookSecret: stripeSecret})
	_ = reg.Register(pdl)
	_ = reg.Register(pol)
	_ = reg.Register(strp)

	store := NewMemoryEventStore()
	fulfiller := &fakeFulfiller{}
	proc, err := NewWebhookProcessor(reg, store, fulfiller, clock.FixedClock{Current: now})
	if err != nil {
		t.Fatalf("NewWebhookProcessor: %v", err)
	}

	// 1. Concurrent identical deliveries must grant strictly once!
	paidBody := []byte(`{"event_id":"evt_dup_1","event_type":"transaction.completed","data":{"id":"txn_dup_1","customer_id":"ctm_1","custom_data":{"product_code":"wallphp-desktop","plan_code":"pro-annual"}}}`)
	hdr := signPaddle(paddleSecret, now, paidBody)

	var wg sync.WaitGroup
	errs := make(chan error, 10)
	var dupCount atomic.Int64
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := proc.ProcessWebhook(context.Background(), ProviderPaddle, hdr, paidBody)
			if err != nil {
				errs <- err
				return
			}
			if res.Duplicate {
				dupCount.Add(1)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent ProcessWebhook error: %v", err)
	}
	if got := fulfiller.grantCount.Load(); got != 1 {
		t.Fatalf("GrantEntitlement called %d times, want exactly 1", got)
	}
	if got := dupCount.Load(); got != 9 {
		t.Fatalf("duplicate count = %d, want 9", got)
	}

	// 2. Refund triggers RevokeEntitlement automatically.
	refundBody := []byte(`{"event_id":"evt_ref_1","event_type":"adjustment.created","data":{"id":"adj_1","transaction_id":"txn_dup_1","action":"refund"}}`)
	res, err := proc.ProcessWebhook(context.Background(), ProviderPaddle, signPaddle(paddleSecret, now, refundBody), refundBody)
	if err != nil {
		t.Fatalf("refund webhook failed: %v", err)
	}
	if res.Action != "revoked" {
		t.Fatalf("refund action = %q, want revoked", res.Action)
	}

	// 3. Polar subscription.revoked triggers RevokeEntitlement automatically.
	revokedBody := []byte(`{"type":"subscription.revoked","data":{"id":"sub_p_rev"}}`)
	res, err = proc.ProcessWebhook(context.Background(), ProviderPolar, signPolar(polarSecret, "msg_rev_1", now, revokedBody), revokedBody)
	if err != nil {
		t.Fatalf("polar revoked webhook failed: %v", err)
	}
	if res.Action != "revoked" {
		t.Fatalf("polar revoked action = %q, want revoked", res.Action)
	}

	// 4. Stripe charge.dispute.created triggers RevokeEntitlement automatically.
	disputeBody := []byte(`{"id":"evt_disp_1","type":"charge.dispute.created","data":{"object":{"id":"dp_1","payment_intent":"pi_1"}}}`)
	res, err = proc.ProcessWebhook(context.Background(), ProviderStripe, signStripe(stripeSecret, now, disputeBody), disputeBody)
	if err != nil {
		t.Fatalf("stripe dispute webhook failed: %v", err)
	}
	if res.Action != "revoked" {
		t.Fatalf("stripe dispute action = %q, want revoked", res.Action)
	}

	fulfiller.mu.Lock()
	revokeLen := len(fulfiller.revokes)
	fulfiller.mu.Unlock()
	if revokeLen != 3 {
		t.Fatalf("expected 3 revocations (refund, polar revoke, stripe dispute), got %d", revokeLen)
	}

	// 5. Invalid signature must not mutate EventStore.
	badBody := []byte(`{"event_id":"evt_unauth","event_type":"transaction.completed","data":{"id":"txn_bad"}}`)
	if _, err := proc.ProcessWebhook(context.Background(), ProviderPaddle, signPaddle("wrong", now, badBody), badBody); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}
	if _, found, _ := store.Get(context.Background(), ProviderPaddle, "evt_unauth"); found {
		t.Fatalf("unverified webhook must never be stored in EventStore")
	}
}

func TestProviderOutboundHTTPMock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/transactions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"id": "txn_hosted_1", "checkout": map[string]any{"url": "https://checkout.paddle.com/txn_hosted_1"}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/customers/ctm_1/portal-sessions":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"urls": map[string]any{"general": map[string]any{"overview": "https://portal.paddle.com/session_1"}}},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/subscriptions/sub_1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"id": "sub_1", "customer_id": "ctm_1", "status": "active"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/checkouts/":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "chk_polar_1", "url": "https://buy.polar.sh/chk_polar_1"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/customer-sessions/":
			_ = json.NewEncoder(w).Encode(map[string]any{"customer_portal_url": "https://polar.sh/portal/1"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/subscriptions/sub_polar_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "sub_polar_1", "customer_id": "cus_p1", "status": "active"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/checkout/sessions":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "cs_stripe_1", "url": "https://checkout.stripe.com/cs_stripe_1"})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/billing_portal/sessions":
			_ = json.NewEncoder(w).Encode(map[string]any{"url": "https://billing.stripe.com/session_1"})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/subscriptions/sub_stripe_1":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "sub_stripe_1", "customer": "cus_s1", "status": "active"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	req := CheckoutRequest{
		UserID:        "usr_1",
		CustomerEmail: "dev@example.com",
		ProductCode:   "wallphp-desktop",
		PlanCode:      "pro-annual",
		Quantity:      1,
		SuccessURL:    "https://wallphp.example/success",
		CancelURL:     "https://wallphp.example/cancel",
	}

	pdl, _ := NewPaddleProvider(PaddleConfig{WebhookSecret: "sec", APIKey: "key", APIBaseURL: srv.URL, HTTPClient: srv.Client()})
	if sess, err := pdl.CreateCheckoutSession(context.Background(), req); err != nil || sess.SessionID != "txn_hosted_1" {
		t.Fatalf("paddle checkout: sess=%+v err=%v", sess, err)
	}
	if portal, err := pdl.CreatePortalSession(context.Background(), "ctm_1", "https://wallphp.example/return"); err != nil || portal.HostedURL == "" {
		t.Fatalf("paddle portal: portal=%+v err=%v", portal, err)
	}
	if st, err := pdl.FetchSubscriptionState(context.Background(), "sub_1"); err != nil || st.Status != "active" {
		t.Fatalf("paddle sub: st=%+v err=%v", st, err)
	}
	// Reject non-HTTPS redirect URLs
	badReq := req
	badReq.SuccessURL = "javascript:alert(1)"
	if _, err := pdl.CreateCheckoutSession(context.Background(), badReq); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for javascript URL, got %v", err)
	}

	pol, _ := NewPolarProvider(PolarConfig{WebhookSecret: "sec", AccessToken: "tok", APIBaseURL: srv.URL, HTTPClient: srv.Client()})
	if sess, err := pol.CreateCheckoutSession(context.Background(), req); err != nil || sess.SessionID != "chk_polar_1" {
		t.Fatalf("polar checkout: sess=%+v err=%v", sess, err)
	}
	if portal, err := pol.CreatePortalSession(context.Background(), "cus_p1", "https://wallphp.example/return"); err != nil || portal.HostedURL == "" {
		t.Fatalf("polar portal: portal=%+v err=%v", portal, err)
	}
	if st, err := pol.FetchSubscriptionState(context.Background(), "sub_polar_1"); err != nil || st.Status != "active" {
		t.Fatalf("polar sub: st=%+v err=%v", st, err)
	}

	strp, _ := NewStripeProvider(StripeConfig{WebhookSecret: "sec", SecretKey: "sk_test", APIBaseURL: srv.URL, HTTPClient: srv.Client()})
	if sess, err := strp.CreateCheckoutSession(context.Background(), req); err != nil || sess.SessionID != "cs_stripe_1" {
		t.Fatalf("stripe checkout: sess=%+v err=%v", sess, err)
	}
	if portal, err := strp.CreatePortalSession(context.Background(), "cus_s1", "https://wallphp.example/return"); err != nil || portal.HostedURL == "" {
		t.Fatalf("stripe portal: portal=%+v err=%v", portal, err)
	}
	if st, err := strp.FetchSubscriptionState(context.Background(), "sub_stripe_1"); err != nil || st.Status != "active" {
		t.Fatalf("stripe sub: st=%+v err=%v", st, err)
	}
}

func FuzzVerifyWebhookSignatures(f *testing.F) {
	f.Add("ts=1796464800;h1=deadbeef", "msg_1", "1796464800", "v1,AAAA", "t=1796464800,v1=deadbeef", []byte(`{"event_id":"e1","event_type":"transaction.completed"}`))
	f.Add("", "", "", "", "", []byte{})
	f.Add("ts=abc;h1=zzzz", "id", "-1", "v2,notbase64!!", "t=0,v1=nothex", []byte("{invalid"))

	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	pdl, err := NewPaddleProvider(PaddleConfig{WebhookSecret: "fuzz_paddle_secret_key_987654321"})
	if err != nil {
		f.Fatal(err)
	}
	pol, err := NewPolarProvider(PolarConfig{WebhookSecret: "whsec_" + base64.StdEncoding.EncodeToString([]byte("fuzz_polar_secret_key_987654321!"))})
	if err != nil {
		f.Fatal(err)
	}
	strp, err := NewStripeProvider(StripeConfig{WebhookSecret: "fuzz_stripe_secret_key_987654321"})
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, paddleSig, polarID, polarTS, polarSig, stripeSig string, rawBody []byte) {
		hPaddle := http.Header{}
		if paddleSig != "" {
			hPaddle.Set("Paddle-Signature", paddleSig)
		}
		if _, err := pdl.VerifyAndParseWebhook(hPaddle, rawBody, now); err == nil {
			t.Fatalf("fuzzed Paddle signature unexpectedly verified: sig=%q", paddleSig)
		}

		hPolar := http.Header{}
		if polarID != "" {
			hPolar.Set("webhook-id", polarID)
		}
		if polarTS != "" {
			hPolar.Set("webhook-timestamp", polarTS)
		}
		if polarSig != "" {
			hPolar.Set("webhook-signature", polarSig)
		}
		if _, err := pol.VerifyAndParseWebhook(hPolar, rawBody, now); err == nil {
			t.Fatalf("fuzzed Polar signature unexpectedly verified: id=%q ts=%q sig=%q", polarID, polarTS, polarSig)
		}

		hStripe := http.Header{}
		if stripeSig != "" {
			hStripe.Set("Stripe-Signature", stripeSig)
		}
		if _, err := strp.VerifyAndParseWebhook(hStripe, rawBody, now); err == nil {
			t.Fatalf("fuzzed Stripe signature unexpectedly verified: sig=%q", stripeSig)
		}
	})
}
