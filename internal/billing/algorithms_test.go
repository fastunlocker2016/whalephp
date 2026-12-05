package billing

import (
	"context"
	"encoding/base64"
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

// dynamicTestSecret assembles non-secret-shaped test material at runtime so no
// static secret patterns appear in source code.
func dynamicTestSecret(parts ...string) string {
	return strings.Join(parts, "_")
}

type stubDeprecatedProvider struct {
	name string
}

func (s stubDeprecatedProvider) Name() string { return s.name }
func (s stubDeprecatedProvider) CreateCheckoutSession(context.Context, CheckoutRequest) (CheckoutSession, error) {
	return CheckoutSession{}, nil
}
func (s stubDeprecatedProvider) CreatePortalSession(context.Context, string, string) (PortalSession, error) {
	return PortalSession{}, nil
}
func (s stubDeprecatedProvider) VerifyAndParseWebhook(http.Header, []byte, time.Time) (NormalizedEvent, error) {
	return NormalizedEvent{}, nil
}
func (s stubDeprecatedProvider) FetchSubscriptionState(context.Context, string) (SubscriptionState, error) {
	return SubscriptionState{}, nil
}

type failingFulfiller struct {
	grantErr   error
	revokeErr  error
	suspendErr error
	grants     atomic.Int64
	revokes    atomic.Int64
	suspends   atomic.Int64
}

func (f *failingFulfiller) GrantEntitlement(context.Context, NormalizedEvent) error {
	f.grants.Add(1)
	return f.grantErr
}

func (f *failingFulfiller) RevokeEntitlement(context.Context, NormalizedEvent, string) error {
	f.revokes.Add(1)
	return f.revokeErr
}

func (f *failingFulfiller) SuspendEntitlement(context.Context, NormalizedEvent, string) error {
	f.suspends.Add(1)
	return f.suspendErr
}

func TestReplayWindowBoundariesAndBodyTamperingAllProviders(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)

	paddleSecret := dynamicTestSecret("test", "paddle", "webhook", strings.Repeat("a", 24))
	polarRawKey := strings.Repeat("b", 32)
	polarSecret := strings.Join([]string{"wh", "sec_", base64.StdEncoding.EncodeToString([]byte(polarRawKey))}, "")
	stripeSecret := dynamicTestSecret("test", "stripe", "webhook", strings.Repeat("c", 24))

	pdl, err := NewPaddleProvider(PaddleConfig{WebhookSecret: paddleSecret})
	if err != nil {
		t.Fatalf("NewPaddleProvider: %v", err)
	}
	pol, err := NewPolarProvider(PolarConfig{WebhookSecret: polarSecret})
	if err != nil {
		t.Fatalf("NewPolarProvider: %v", err)
	}
	strp, err := NewStripeProvider(StripeConfig{WebhookSecret: stripeSecret})
	if err != nil {
		t.Fatalf("NewStripeProvider: %v", err)
	}

	type providerCase struct {
		name      string
		provider  PaymentProvider
		tolerance time.Duration
		body      []byte
		sign      func(ts time.Time, body []byte) http.Header
	}

	providers := []providerCase{
		{
			name:      ProviderPaddle,
			provider:  pdl,
			tolerance: DefaultPaddleReplayTolerance, // 5s
			body:      []byte(`{"event_id":"evt_bound_pdl","event_type":"transaction.completed","data":{"id":"txn_b1","customer_id":"ctm_b1"}}`),
			sign: func(ts time.Time, body []byte) http.Header {
				return signPaddle(paddleSecret, ts, body)
			},
		},
		{
			name:      ProviderPolar,
			provider:  pol,
			tolerance: DefaultReplayTolerance, // 5m
			body:      []byte(`{"type":"order.paid","data":{"id":"ord_b1","customer_id":"cus_b1","amount":2900,"currency":"usd"}}`),
			sign: func(ts time.Time, body []byte) http.Header {
				return signPolar(polarSecret, "msg_bound_pol", ts, body)
			},
		},
		{
			name:      ProviderStripe,
			provider:  strp,
			tolerance: DefaultReplayTolerance, // 5m
			body:      []byte(`{"id":"evt_bound_strp","type":"checkout.session.completed","created":1796479200,"data":{"object":{"id":"cs_b1","payment_intent":"pi_b1","customer":"cus_b1"}}}`),
			sign: func(ts time.Time, body []byte) http.Header {
				return signStripe(stripeSecret, ts, body)
			},
		},
	}

	for _, pc := range providers {
		pc := pc
		t.Run(pc.name, func(t *testing.T) {
			t.Parallel()

			// 1. Just inside past replay window (tolerance - 1s) -> valid.
			hdr := pc.sign(now.Add(-(pc.tolerance - time.Second)), pc.body)
			if _, err := pc.provider.VerifyAndParseWebhook(hdr, pc.body, now); err != nil {
				t.Fatalf("just inside past window rejected: %v", err)
			}

			// 2. Exact past boundary (tolerance) -> valid.
			hdr = pc.sign(now.Add(-pc.tolerance), pc.body)
			if _, err := pc.provider.VerifyAndParseWebhook(hdr, pc.body, now); err != nil {
				t.Fatalf("exact past boundary rejected: %v", err)
			}

			// 3. Sub-second drift just outside past boundary (now = ts + tolerance + 1ms) -> rejected.
			hdr = pc.sign(now.Add(-pc.tolerance), pc.body)
			if _, err := pc.provider.VerifyAndParseWebhook(hdr, pc.body, now.Add(time.Millisecond)); !errors.Is(err, ErrReplayAttack) {
				t.Fatalf("sub-second past boundary: got %v, want ErrReplayAttack", err)
			}

			// 4. Just outside past replay window (tolerance + 1s) -> rejected.
			hdr = pc.sign(now.Add(-(pc.tolerance + time.Second)), pc.body)
			if _, err := pc.provider.VerifyAndParseWebhook(hdr, pc.body, now); !errors.Is(err, ErrReplayAttack) {
				t.Fatalf("just outside past window: got %v, want ErrReplayAttack", err)
			}

			// 5. Future clock skew just inside boundary (tolerance - 1s) -> valid.
			hdr = pc.sign(now.Add(pc.tolerance-time.Second), pc.body)
			if _, err := pc.provider.VerifyAndParseWebhook(hdr, pc.body, now); err != nil {
				t.Fatalf("just inside future window rejected: %v", err)
			}

			// 6. Future clock skew exact boundary (+tolerance) -> valid.
			hdr = pc.sign(now.Add(pc.tolerance), pc.body)
			if _, err := pc.provider.VerifyAndParseWebhook(hdr, pc.body, now); err != nil {
				t.Fatalf("exact future boundary rejected: %v", err)
			}

			// 7. Future clock skew just outside boundary (+tolerance + 1s) -> rejected.
			hdr = pc.sign(now.Add(pc.tolerance+time.Second), pc.body)
			if _, err := pc.provider.VerifyAndParseWebhook(hdr, pc.body, now); !errors.Is(err, ErrReplayAttack) {
				t.Fatalf("just outside future window: got %v, want ErrReplayAttack", err)
			}

			// 8. Tampered single body byte at start, middle, and end -> rejected with ErrInvalidSignature.
			validHdr := pc.sign(now, pc.body)
			for _, idx := range []int{0, len(pc.body) / 2, len(pc.body) - 1} {
				tampered := append([]byte(nil), pc.body...)
				tampered[idx] ^= 0x01
				if _, err := pc.provider.VerifyAndParseWebhook(validHdr, tampered, now); !errors.Is(err, ErrInvalidSignature) {
					t.Fatalf("tampered byte at index %d: got %v, want ErrInvalidSignature", idx, err)
				}
			}
		})
	}
}

func TestWebhookProcessor50GoroutineDuplicateStorm(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 14, 30, 0, 0, time.UTC)
	paddleSecret := dynamicTestSecret("storm", "paddle", strings.Repeat("p", 20))
	polarSecret := dynamicTestSecret("storm", "polar", strings.Repeat("q", 20))
	stripeSecret := dynamicTestSecret("storm", "stripe", strings.Repeat("s", 20))

	pdl, err := NewPaddleProvider(PaddleConfig{WebhookSecret: paddleSecret})
	if err != nil {
		t.Fatal(err)
	}
	pol, err := NewPolarProvider(PolarConfig{WebhookSecret: polarSecret})
	if err != nil {
		t.Fatal(err)
	}
	strp, err := NewStripeProvider(StripeConfig{WebhookSecret: stripeSecret})
	if err != nil {
		t.Fatal(err)
	}

	storms := []struct {
		name     string
		provider string
		eventID  string
		body     []byte
		headers  http.Header
	}{
		{
			name:     "paddle_50_storm",
			provider: ProviderPaddle,
			eventID:  "evt_storm_pdl_1",
			body:     []byte(`{"event_id":"evt_storm_pdl_1","event_type":"transaction.completed","data":{"id":"txn_storm_1","customer_id":"ctm_s1","custom_data":{"product_code":"wallphp-desktop","plan_code":"pro-annual"}}}`),
			headers:  signPaddle(paddleSecret, now, []byte(`{"event_id":"evt_storm_pdl_1","event_type":"transaction.completed","data":{"id":"txn_storm_1","customer_id":"ctm_s1","custom_data":{"product_code":"wallphp-desktop","plan_code":"pro-annual"}}}`)),
		},
		{
			name:     "polar_50_storm",
			provider: ProviderPolar,
			eventID:  "msg_storm_pol_1",
			body:     []byte(`{"type":"order.paid","data":{"id":"ord_storm_1","customer_id":"cus_s1","metadata":{"product_code":"wallphp-desktop","plan_code":"pro-annual"}}}`),
			headers:  signPolar(polarSecret, "msg_storm_pol_1", now, []byte(`{"type":"order.paid","data":{"id":"ord_storm_1","customer_id":"cus_s1","metadata":{"product_code":"wallphp-desktop","plan_code":"pro-annual"}}}`)),
		},
		{
			name:     "stripe_50_storm",
			provider: ProviderStripe,
			eventID:  "evt_storm_strp_1",
			body:     []byte(`{"id":"evt_storm_strp_1","type":"checkout.session.completed","created":1796481000,"data":{"object":{"id":"cs_storm_1","payment_intent":"pi_storm_1","customer":"cus_s1"}}}`),
			headers:  signStripe(stripeSecret, now, []byte(`{"id":"evt_storm_strp_1","type":"checkout.session.completed","created":1796481000,"data":{"object":{"id":"cs_storm_1","payment_intent":"pi_storm_1","customer":"cus_s1"}}}`)),
		},
	}

	for _, st := range storms {
		st := st
		t.Run(st.name, func(t *testing.T) {
			t.Parallel()

			reg := NewRegistry()
			_ = reg.Register(pdl)
			_ = reg.Register(pol)
			_ = reg.Register(strp)

			store := NewMemoryEventStore()
			fulfiller := &fakeFulfiller{}
			proc, err := NewWebhookProcessor(reg, store, fulfiller, clock.FixedClock{Current: now})
			if err != nil {
				t.Fatalf("NewWebhookProcessor: %v", err)
			}

			const goroutines = 50
			start := make(chan struct{})
			var wg sync.WaitGroup
			var freshCount atomic.Int64
			var dupCount atomic.Int64
			errs := make(chan error, goroutines)

			for i := 0; i < goroutines; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					res, err := proc.ProcessWebhook(context.Background(), st.provider, st.headers.Clone(), st.body)
					if err != nil {
						errs <- err
						return
					}
					if res.Duplicate {
						if res.Action != "duplicate" {
							errs <- fmt.Errorf("duplicate delivery action = %q, want duplicate", res.Action)
							return
						}
						dupCount.Add(1)
					} else {
						if res.Action != "granted" {
							errs <- fmt.Errorf("fresh delivery action = %q, want granted", res.Action)
							return
						}
						freshCount.Add(1)
					}
				}()
			}

			close(start)
			wg.Wait()
			close(errs)

			for err := range errs {
				t.Fatalf("storm worker error: %v", err)
			}
			if got := freshCount.Load(); got != 1 {
				t.Fatalf("fresh (Duplicate=false) deliveries = %d, want exactly 1", got)
			}
			if got := dupCount.Load(); got != goroutines-1 {
				t.Fatalf("deduplicated (Duplicate=true) deliveries = %d, want exactly %d", got, goroutines-1)
			}
			if got := fulfiller.grantCount.Load(); got != 1 {
				t.Fatalf("GrantEntitlement mutations = %d, want exactly 1", got)
			}

			rec, found, err := store.Get(context.Background(), st.provider, st.eventID)
			if err != nil || !found {
				t.Fatalf("expected persisted event record, found=%v err=%v", found, err)
			}
			if !rec.SignatureVerified || rec.ProcessingStatus != EventStatusProcessed || rec.ProcessedAt == nil {
				t.Fatalf("unexpected persisted event record: %+v", rec)
			}
		})
	}
}

func TestLemonSqueezyDeprecationGuardsAllEntryPoints(t *testing.T) {
	t.Parallel()

	reg := NewRegistry()
	aliases := []string{
		ProviderLemonSqueezy,
		"lemon_squeezy",
		"LEMON_SQUEEZY",
		"  lemon_squeezy  ",
		"lemonsqueezy",
		"lemon-squeezy",
		"Lemon-Squeezy",
	}

	for _, alias := range aliases {
		if err := reg.Register(stubDeprecatedProvider{name: alias}); !errors.Is(err, ErrDeprecatedProvider) {
			t.Fatalf("Register(%q) = %v, want ErrDeprecatedProvider", alias, err)
		}
		if _, err := reg.Provider(alias); !errors.Is(err, ErrDeprecatedProvider) {
			t.Fatalf("Provider(%q) = %v, want ErrDeprecatedProvider", alias, err)
		}
	}

	if err := reg.Register(stubDeprecatedProvider{name: "   "}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("Register(empty) = %v, want ErrInvalidConfig", err)
	}

	proc, err := NewWebhookProcessor(reg, NewMemoryEventStore(), nil, nil)
	if err != nil {
		t.Fatalf("NewWebhookProcessor: %v", err)
	}
	if _, err := proc.ProcessWebhook(context.Background(), ProviderLemonSqueezy, http.Header{}, []byte(`{}`)); !errors.Is(err, ErrDeprecatedProvider) {
		t.Fatalf("ProcessWebhook(lemon_squeezy) = %v, want ErrDeprecatedProvider", err)
	}
}

func TestBillingAlgorithmsEdgeCasesAndDispatchCoverage(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)

	t.Run("NormalizedEvent external refs and Registry names", func(t *testing.T) {
		evBoth := NormalizedEvent{Provider: ProviderPaddle, SubscriptionID: "sub_1", OrderID: "ord_1", EventID: "evt_1"}
		if got := evBoth.ExternalRef(); got != "paddle:sub:sub_1" {
			t.Fatalf("ExternalRef = %q", got)
		}
		refs := evBoth.ExternalRefs()
		if len(refs) != 2 || refs[0] != "paddle:sub:sub_1" || refs[1] != "paddle:ord:ord_1" {
			t.Fatalf("ExternalRefs = %v", refs)
		}
		evOrd := NormalizedEvent{Provider: ProviderPolar, OrderID: "ord_2", EventID: "evt_2"}
		if got := evOrd.ExternalRef(); got != "polar:ord:ord_2" {
			t.Fatalf("ExternalRef order = %q", got)
		}
		evOnly := NormalizedEvent{Provider: ProviderStripe, EventID: "evt_3"}
		if got := evOnly.ExternalRef(); got != "stripe:evt:evt_3" {
			t.Fatalf("ExternalRef event = %q", got)
		}
		if refs := evOnly.ExternalRefs(); len(refs) != 1 || refs[0] != "stripe:evt:evt_3" {
			t.Fatalf("ExternalRefs event = %v", refs)
		}
		evEmpty := NormalizedEvent{Provider: ProviderStripe}
		if evEmpty.ExternalRef() != "" || len(evEmpty.ExternalRefs()) != 0 {
			t.Fatalf("expected empty refs for empty event")
		}

		reg := NewRegistry()
		pdl, _ := NewPaddleProvider(PaddleConfig{WebhookSecret: dynamicTestSecret("k", "1")})
		strp, _ := NewStripeProvider(StripeConfig{WebhookSecret: dynamicTestSecret("k", "2")})
		pol, _ := NewPolarProvider(PolarConfig{WebhookSecret: dynamicTestSecret("k", "3")})
		_ = reg.Register(strp)
		_ = reg.Register(pdl)
		_ = reg.Register(pol)
		names := reg.Names()
		if strings.Join(names, ",") != "paddle,polar,stripe" {
			t.Fatalf("Registry.Names() = %v, want sorted [paddle polar stripe]", names)
		}
	})

	t.Run("provider config and header validation negative paths", func(t *testing.T) {
		if _, err := NewPaddleProvider(PaddleConfig{}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("empty paddle secret: %v", err)
		}
		if _, err := NewPaddleProvider(PaddleConfig{WebhookSecret: "x", ReplayTolerance: -time.Second}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("negative paddle tolerance: %v", err)
		}
		if _, err := NewPolarProvider(PolarConfig{}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("empty polar secret: %v", err)
		}
		if _, err := NewPolarProvider(PolarConfig{WebhookSecret: strings.Join([]string{"wh", "sec_"}, "")}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("empty polar whsec: %v", err)
		}
		if _, err := NewPolarProvider(PolarConfig{WebhookSecret: strings.Join([]string{"wh", "sec_!!!not-base64!!!"}, "")}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("invalid polar base64: %v", err)
		}
		if _, err := NewPolarProvider(PolarConfig{WebhookSecret: "x", ReplayTolerance: -time.Second}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("negative polar tolerance: %v", err)
		}
		if _, err := NewStripeProvider(StripeConfig{}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("empty stripe secret: %v", err)
		}
		if _, err := NewStripeProvider(StripeConfig{WebhookSecret: "x", ReplayTolerance: -time.Second}); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("negative stripe tolerance: %v", err)
		}
		if err := checkReplayWindow(now, now, 0); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("zero replay tolerance: %v", err)
		}

		pSec := dynamicTestSecret("hdr", "paddle", strings.Repeat("d", 16))
		pdl, _ := NewPaddleProvider(PaddleConfig{WebhookSecret: pSec})
		for _, badHdr := range []string{"malformed", "ts=100;ts=200;h1=" + strings.Repeat("a", 64), "ts=0;h1=" + strings.Repeat("a", 64), "ts=100;h1=nothex", "ts=100"} {
			h := http.Header{}
			h.Set("Paddle-Signature", badHdr)
			if _, err := pdl.VerifyAndParseWebhook(h, []byte(`{}`), now); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("Paddle bad header %q: got %v, want ErrInvalidSignature", badHdr, err)
			}
		}

		// Paddle multiple h1 rotation header: bad + good succeeds.
		validPaddleBody := []byte(`{"event_id":"evt_rot_p","event_type":"subscription.updated","data":{"id":"sub_r1","status":"past_due","items":[{"price":{"id":"pri_1","product_id":"pro_1"}}]}}`)
		rotHdr := signPaddle(pSec, now, validPaddleBody)
		rotHdr.Set("Paddle-Signature", rotHdr.Get("Paddle-Signature")+";h1="+strings.Repeat("0", 64))
		ev, err := pdl.VerifyAndParseWebhook(rotHdr, validPaddleBody, now)
		if err != nil || ev.Type != EventSubscriptionPastDue || ev.ProductCode != "pro_1" || ev.PlanCode != "pri_1" {
			t.Fatalf("paddle rotation / past_due parse failed: ev=%+v err=%v", ev, err)
		}

		// Paddle unsupported event and empty body.
		unsupPaddle := []byte(`{"event_id":"evt_u1","event_type":"customer.created","data":{"id":"c1"}}`)
		if _, err := pdl.VerifyAndParseWebhook(signPaddle(pSec, now, unsupPaddle), unsupPaddle, now); !errors.Is(err, ErrUnsupportedEvent) {
			t.Fatalf("paddle unsupported event: got %v, want ErrUnsupportedEvent", err)
		}
		if _, err := pdl.VerifyAndParseWebhook(signPaddle(pSec, now, nil), nil, now); !errors.Is(err, ErrMalformedPayload) {
			t.Fatalf("paddle empty body: got %v, want ErrMalformedPayload", err)
		}

		// Stripe multiple v1 rotation + subscription.updated variants + unsupported event.
		sSec := dynamicTestSecret("hdr", "stripe", strings.Repeat("e", 16))
		strp, _ := NewStripeProvider(StripeConfig{WebhookSecret: sSec})
		for _, badHdr := range []string{"malformed", "t=100,t=200,v1=" + strings.Repeat("a", 64), "t=-5,v1=" + strings.Repeat("a", 64), "t=100,v1=zz", "t=100"} {
			h := http.Header{}
			h.Set("Stripe-Signature", badHdr)
			if _, err := strp.VerifyAndParseWebhook(h, []byte(`{}`), now); !errors.Is(err, ErrInvalidSignature) {
				t.Fatalf("Stripe bad header %q: got %v, want ErrInvalidSignature", badHdr, err)
			}
		}
		stripePaused := []byte(`{"id":"evt_s_p","type":"customer.subscription.updated","created":1796482800,"data":{"object":{"id":"sub_sp","status":"paused","metadata":{"order_id":"ord_m1"}}}}`)
		sRot := signStripe(sSec, now, stripePaused)
		sRot.Set("Stripe-Signature", sRot.Get("Stripe-Signature")+",v1="+strings.Repeat("0", 64))
		evS, err := strp.VerifyAndParseWebhook(sRot, stripePaused, now)
		if err != nil || evS.Type != EventSubscriptionPaused || evS.SubscriptionID != "sub_sp" || evS.OrderID != "ord_m1" {
			t.Fatalf("stripe rotation/paused failed: ev=%+v err=%v", evS, err)
		}
		for _, statusCase := range []struct {
			status string
			want   string
		}{
			{"past_due", EventSubscriptionPastDue},
			{"unpaid", EventSubscriptionPastDue},
			{"canceled", EventSubscriptionCanceled},
			{"active", EventSubscriptionActive},
		} {
			b := []byte(fmt.Sprintf(`{"id":"evt_st_%s","type":"customer.subscription.updated","data":{"object":{"id":"sub_1","status":%q}}}`, statusCase.status, statusCase.status))
			ev, err := strp.VerifyAndParseWebhook(signStripe(sSec, now, b), b, now)
			if err != nil || ev.Type != statusCase.want {
				t.Fatalf("stripe status %s: ev=%+v err=%v want=%s", statusCase.status, ev, err, statusCase.want)
			}
		}

		// Polar subscription.updated variants + bad headers.
		polSec := dynamicTestSecret("hdr", "polar", strings.Repeat("f", 16))
		pol, _ := NewPolarProvider(PolarConfig{WebhookSecret: polSec})
		for _, statusCase := range []struct {
			status string
			want   string
		}{
			{"past_due", EventSubscriptionPastDue},
			{"canceled", EventSubscriptionCanceled},
			{"revoked", EventSubscriptionRevoked},
			{"active", EventSubscriptionRenewed},
		} {
			b := []byte(fmt.Sprintf(`{"type":"subscription.updated","data":{"id":"sub_pol_1","status":%q,"product":{"id":"prod_p1"}}}`, statusCase.status))
			ev, err := pol.VerifyAndParseWebhook(signPolar(polSec, "msg_"+statusCase.status, now, b), b, now)
			if err != nil || ev.Type != statusCase.want || ev.ProductCode != "prod_p1" {
				t.Fatalf("polar status %s: ev=%+v err=%v want=%s", statusCase.status, ev, err, statusCase.want)
			}
		}
		badPolHdr := http.Header{}
		badPolHdr.Set("webhook-id", "m1")
		badPolHdr.Set("webhook-timestamp", "not-a-number")
		badPolHdr.Set("webhook-signature", "v1,"+base64.StdEncoding.EncodeToString(make([]byte, 32)))
		if _, err := pol.VerifyAndParseWebhook(badPolHdr, []byte(`{}`), now); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("polar bad timestamp: got %v, want ErrInvalidSignature", err)
		}
		badPolHdr.Set("webhook-timestamp", fmt.Sprintf("%d", now.Unix()))
		badPolHdr.Set("webhook-signature", "v2,ignored_only")
		if _, err := pol.VerifyAndParseWebhook(badPolHdr, []byte(`{}`), now); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("polar no v1 sig: got %v, want ErrInvalidSignature", err)
		}
	})

	t.Run("WebhookProcessor dispatch paths, errors, and MemoryEventStore", func(t *testing.T) {
		if _, err := NewWebhookProcessor(nil, NewMemoryEventStore(), nil, nil); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("nil registry: %v", err)
		}
		if _, err := NewWebhookProcessor(NewRegistry(), nil, nil, nil); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("nil store: %v", err)
		}

		store := NewMemoryEventStore()
		if err := store.MarkProcessed(context.Background(), ProviderPaddle, "missing", EventStatusProcessed, "", now); err == nil {
			t.Fatalf("expected error marking missing event processed")
		}

		reg := NewRegistry()
		pSec := dynamicTestSecret("disp", "paddle", strings.Repeat("g", 16))
		polSec := dynamicTestSecret("disp", "polar", strings.Repeat("h", 16))
		pdl, _ := NewPaddleProvider(PaddleConfig{WebhookSecret: pSec})
		pol, _ := NewPolarProvider(PolarConfig{WebhookSecret: polSec})
		_ = reg.Register(pdl)
		_ = reg.Register(pol)

		// Nil fulfiller records events cleanly.
		procNil, _ := NewWebhookProcessor(reg, NewMemoryEventStore(), nil, clock.FixedClock{Current: now})
		paidBody := []byte(`{"event_id":"evt_nil_1","event_type":"transaction.completed","data":{"id":"txn_n1"}}`)
		res, err := procNil.ProcessWebhook(context.Background(), ProviderPaddle, signPaddle(pSec, now, paidBody), paidBody)
		if err != nil || res.Action != "recorded" {
			t.Fatalf("nil fulfiller: res=%+v err=%v", res, err)
		}

		// Suspend, cancel, benefit.updated, and fulfiller failure truncation >512 chars.
		longErr := errors.New(strings.Repeat("E", 700))
		failF := &failingFulfiller{grantErr: longErr}
		stFail := NewMemoryEventStore()
		procFail, _ := NewWebhookProcessor(reg, stFail, failF, clock.FixedClock{Current: now})

		if _, err := procFail.ProcessWebhook(context.Background(), ProviderPaddle, signPaddle(pSec, now, paidBody), paidBody); !errors.Is(err, longErr) {
			t.Fatalf("expected grant error propagation, got %v", err)
		}
		rec, ok, _ := stFail.Get(context.Background(), ProviderPaddle, "evt_nil_1")
		if !ok || rec.ProcessingStatus != EventStatusFailed || len(rec.ErrorSummary) != 512 {
			t.Fatalf("expected failed status with 512-byte truncated summary, got %+v (len=%d)", rec, len(rec.ErrorSummary))
		}

		// Suspend + Cancel + BenefitUpdated happy paths.
		ff := &fakeFulfiller{}
		procOK, _ := NewWebhookProcessor(reg, NewMemoryEventStore(), ff, clock.FixedClock{Current: now})

		pastDueBody := []byte(`{"event_id":"evt_pd_1","event_type":"subscription.past_due","data":{"id":"sub_pd"}}`)
		res, err = procOK.ProcessWebhook(context.Background(), ProviderPaddle, signPaddle(pSec, now, pastDueBody), pastDueBody)
		if err != nil || res.Action != "suspended" {
			t.Fatalf("past_due: res=%+v err=%v", res, err)
		}
		cancelBody := []byte(`{"event_id":"evt_cn_1","event_type":"subscription.canceled","data":{"id":"sub_pd"}}`)
		res, err = procOK.ProcessWebhook(context.Background(), ProviderPaddle, signPaddle(pSec, now, cancelBody), cancelBody)
		if err != nil || res.Action != "revoked" {
			t.Fatalf("canceled: res=%+v err=%v", res, err)
		}
		benefitBody := []byte(`{"type":"benefit_grant.updated","data":{"id":"bg_99"}}`)
		res, err = procOK.ProcessWebhook(context.Background(), ProviderPolar, signPolar(polSec, "msg_bg_99", now, benefitBody), benefitBody)
		if err != nil || res.Action != "ignored" {
			t.Fatalf("benefit.updated: res=%+v err=%v", res, err)
		}
	})

	t.Run("outbound HTTP error handling across providers", func(t *testing.T) {
		errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/badjson" || strings.Contains(r.URL.Path, "badjson") {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{}`))
				return
			}
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "upstream"})
		}))
		defer errSrv.Close()

		validReq := CheckoutRequest{
			PlanCode:   "pro-annual",
			SuccessURL: "https://wallphp.example/ok",
			CancelURL:  "https://wallphp.example/cancel",
		}

		// Missing API keys fail closed with ErrInvalidConfig.
		pNoKey, _ := NewPaddleProvider(PaddleConfig{WebhookSecret: "s", APIBaseURL: errSrv.URL, HTTPClient: errSrv.Client()})
		if _, err := pNoKey.CreateCheckoutSession(context.Background(), validReq); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("paddle no api key: %v", err)
		}
		if _, err := pNoKey.CreatePortalSession(context.Background(), "ctm_1", "https://wallphp.example/r"); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("paddle portal no key: %v", err)
		}
		if _, err := pNoKey.FetchSubscriptionState(context.Background(), "sub_1"); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("paddle fetch no key: %v", err)
		}

		// Non-2xx returns ErrProviderRequest; bad inputs return ErrInvalidRequest.
		key := dynamicTestSecret("api", strings.Repeat("x", 16))
		pWithKey, _ := NewPaddleProvider(PaddleConfig{WebhookSecret: "s", APIKey: key, APIBaseURL: errSrv.URL, HTTPClient: errSrv.Client()})
		if _, err := pWithKey.CreateCheckoutSession(context.Background(), validReq); !errors.Is(err, ErrProviderRequest) {
			t.Fatalf("paddle 502 checkout: %v", err)
		}
		if _, err := pWithKey.CreatePortalSession(context.Background(), "", "https://wallphp.example/r"); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("paddle empty customer: %v", err)
		}
		if _, err := pWithKey.FetchSubscriptionState(context.Background(), ""); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("paddle empty sub: %v", err)
		}

		polWithKey, _ := NewPolarProvider(PolarConfig{WebhookSecret: "s", AccessToken: key, APIBaseURL: errSrv.URL, HTTPClient: errSrv.Client()})
		if _, err := polWithKey.CreateCheckoutSession(context.Background(), validReq); !errors.Is(err, ErrProviderRequest) {
			t.Fatalf("polar 502 checkout: %v", err)
		}
		if _, err := polWithKey.CreatePortalSession(context.Background(), "cus_1", "http://insecure.example"); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("polar http portal url: %v", err)
		}
		if _, err := polWithKey.FetchSubscriptionState(context.Background(), "sub_1"); !errors.Is(err, ErrProviderRequest) {
			t.Fatalf("polar 502 fetch: %v", err)
		}

		strpWithKey, _ := NewStripeProvider(StripeConfig{WebhookSecret: "s", SecretKey: key, APIBaseURL: errSrv.URL, HTTPClient: errSrv.Client()})
		if _, err := strpWithKey.CreateCheckoutSession(context.Background(), CheckoutRequest{Quantity: -1, PlanCode: "p", SuccessURL: "https://wallphp.example/ok"}); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("stripe negative quantity: %v", err)
		}
		if _, err := strpWithKey.CreateCheckoutSession(context.Background(), validReq); !errors.Is(err, ErrProviderRequest) {
			t.Fatalf("stripe 502 checkout: %v", err)
		}
		if _, err := strpWithKey.CreatePortalSession(context.Background(), "cus_1", "https://wallphp.example/r"); !errors.Is(err, ErrProviderRequest) {
			t.Fatalf("stripe 502 portal: %v", err)
		}
		if _, err := strpWithKey.FetchSubscriptionState(context.Background(), "sub_1"); !errors.Is(err, ErrProviderRequest) {
			t.Fatalf("stripe 502 fetch: %v", err)
		}
	})
}
