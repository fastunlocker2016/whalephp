package billing

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const defaultStripeAPIBaseURL = "https://api.stripe.com"

// StripeConfig configures the Stripe Billing / Managed Payments adapter.
type StripeConfig struct {
	WebhookSecret   string
	SecretKey       string
	APIBaseURL      string
	ReplayTolerance time.Duration
	HTTPClient      *http.Client
}

// StripeProvider implements PaymentProvider for Stripe.
type StripeProvider struct {
	webhookSecret   []byte
	secretKey       string
	apiBaseURL      string
	replayTolerance time.Duration
	httpClient      *http.Client
}

// NewStripeProvider creates a fail-closed Stripe adapter.
func NewStripeProvider(cfg StripeConfig) (*StripeProvider, error) {
	if strings.TrimSpace(cfg.WebhookSecret) == "" {
		return nil, fmt.Errorf("%w: stripe webhook secret is required", ErrInvalidConfig)
	}
	tol := cfg.ReplayTolerance
	if tol == 0 {
		tol = DefaultReplayTolerance
	}
	if tol < 0 {
		return nil, fmt.Errorf("%w: stripe replay tolerance must be positive", ErrInvalidConfig)
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/")
	if baseURL == "" {
		baseURL = defaultStripeAPIBaseURL
	}
	return &StripeProvider{
		webhookSecret:   []byte(cfg.WebhookSecret),
		secretKey:       strings.TrimSpace(cfg.SecretKey),
		apiBaseURL:      baseURL,
		replayTolerance: tol,
		httpClient:      defaultHTTPClient(cfg.HTTPClient),
	}, nil
}

// Name returns the canonical provider name.
func (s *StripeProvider) Name() string {
	return ProviderStripe
}

// VerifyAndParseWebhook verifies Stripe-Signature (`t=<unix>,v1=<hex>`) using
// constant-time HMAC-SHA256 over `<t>.<rawBody>`, enforces the replay window,
// and parses Stripe JSON events into NormalizedEvent.
func (s *StripeProvider) VerifyAndParseWebhook(headers http.Header, rawBody []byte, now time.Time) (NormalizedEvent, error) {
	if len(s.webhookSecret) == 0 {
		return NormalizedEvent{}, fmt.Errorf("%w: stripe webhook secret not configured", ErrInvalidConfig)
	}
	sigHeader := strings.TrimSpace(headers.Get("Stripe-Signature"))
	if sigHeader == "" {
		return NormalizedEvent{}, fmt.Errorf("%w: Stripe-Signature header absent", ErrMissingSignature)
	}

	tsStr, sigs, err := parseStripeSignatureHeader(sigHeader)
	if err != nil {
		return NormalizedEvent{}, err
	}
	tsUnix, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || tsUnix <= 0 {
		return NormalizedEvent{}, fmt.Errorf("%w: invalid Stripe-Signature timestamp", ErrInvalidSignature)
	}

	mac := hmac.New(sha256.New, s.webhookSecret)
	mac.Write([]byte(tsStr))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	expectedMAC := mac.Sum(nil)

	matched := false
	for _, candidate := range sigs {
		if len(candidate) == len(expectedMAC) && subtle.ConstantTimeCompare(candidate, expectedMAC) == 1 {
			matched = true
		}
	}
	if !matched {
		return NormalizedEvent{}, fmt.Errorf("%w: Stripe-Signature HMAC mismatch", ErrInvalidSignature)
	}

	if err := checkReplayWindow(time.Unix(tsUnix, 0).UTC(), now, s.replayTolerance); err != nil {
		return NormalizedEvent{}, err
	}

	return parseStripePayload(rawBody, time.Unix(tsUnix, 0).UTC())
}

func parseStripeSignatureHeader(header string) (string, [][]byte, error) {
	var tsStr string
	var sigs [][]byte
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return "", nil, fmt.Errorf("%w: malformed Stripe-Signature component", ErrInvalidSignature)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "t":
			if tsStr != "" || v == "" {
				return "", nil, fmt.Errorf("%w: duplicate or empty Stripe-Signature t", ErrInvalidSignature)
			}
			tsStr = v
		case "v1":
			raw, err := hex.DecodeString(v)
			if err != nil || len(raw) != sha256.Size {
				return "", nil, fmt.Errorf("%w: invalid hex in Stripe-Signature v1", ErrInvalidSignature)
			}
			sigs = append(sigs, raw)
		}
	}
	if tsStr == "" || len(sigs) == 0 {
		return "", nil, fmt.Errorf("%w: Stripe-Signature missing t or v1", ErrInvalidSignature)
	}
	return tsStr, sigs, nil
}

type stripeWebhookPayload struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Created int64  `json:"created"`
	Data    struct {
		Object stripeEventObject `json:"object"`
	} `json:"data"`
}

type stripeEventObject struct {
	ID              string `json:"id"`
	Status          string `json:"status"`
	Customer        string `json:"customer"`
	CustomerEmail   string `json:"customer_email"`
	CustomerDetails *struct {
		Email string `json:"email"`
	} `json:"customer_details"`
	Subscription  string            `json:"subscription"`
	PaymentIntent string            `json:"payment_intent"`
	Charge        string            `json:"charge"`
	Currency      string            `json:"currency"`
	AmountTotal   int64             `json:"amount_total"`
	AmountPaid    int64             `json:"amount_paid"`
	Amount        int64             `json:"amount"`
	Metadata      map[string]string `json:"metadata"`
}

func parseStripePayload(rawBody []byte, fallbackTime time.Time) (NormalizedEvent, error) {
	if len(bytes.TrimSpace(rawBody)) == 0 {
		return NormalizedEvent{}, fmt.Errorf("%w: empty stripe webhook body", ErrMalformedPayload)
	}
	var payload stripeWebhookPayload
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return NormalizedEvent{}, fmt.Errorf("%w: invalid stripe json: %v", ErrMalformedPayload, err)
	}
	if strings.TrimSpace(payload.ID) == "" || strings.TrimSpace(payload.Type) == "" {
		return NormalizedEvent{}, fmt.Errorf("%w: stripe event id and type are required", ErrMalformedPayload)
	}

	obj := payload.Data.Object
	normType, err := mapStripeEventType(payload.Type, obj.Status)
	if err != nil {
		return NormalizedEvent{}, err
	}

	occurredAt := fallbackTime.UTC()
	if payload.Created > 0 {
		occurredAt = time.Unix(payload.Created, 0).UTC()
	}

	email := strings.TrimSpace(obj.CustomerEmail)
	if email == "" && obj.CustomerDetails != nil {
		email = strings.TrimSpace(obj.CustomerDetails.Email)
	}
	if email == "" && obj.Metadata != nil {
		email = strings.TrimSpace(obj.Metadata["customer_email"])
	}

	amount := obj.AmountTotal
	if amount == 0 {
		amount = obj.AmountPaid
	}
	if amount == 0 {
		amount = obj.Amount
	}

	orderID := ""
	subID := strings.TrimSpace(obj.Subscription)
	switch payload.Type {
	case "checkout.session.completed":
		if strings.TrimSpace(obj.PaymentIntent) != "" {
			orderID = strings.TrimSpace(obj.PaymentIntent)
		} else {
			orderID = strings.TrimSpace(obj.ID)
		}
	case "invoice.paid":
		if strings.TrimSpace(obj.PaymentIntent) != "" {
			orderID = strings.TrimSpace(obj.PaymentIntent)
		} else {
			orderID = strings.TrimSpace(obj.ID)
		}
	case "customer.subscription.created", "customer.subscription.updated", "customer.subscription.deleted":
		if subID == "" {
			subID = strings.TrimSpace(obj.ID)
		}
	case "charge.refunded":
		if strings.TrimSpace(obj.PaymentIntent) != "" {
			orderID = strings.TrimSpace(obj.PaymentIntent)
		} else {
			orderID = strings.TrimSpace(obj.ID)
		}
	case "charge.dispute.created":
		if strings.TrimSpace(obj.PaymentIntent) != "" {
			orderID = strings.TrimSpace(obj.PaymentIntent)
		} else if strings.TrimSpace(obj.Charge) != "" {
			orderID = strings.TrimSpace(obj.Charge)
		} else {
			orderID = strings.TrimSpace(obj.ID)
		}
	}

	productCode := ""
	planCode := ""
	userID := ""
	if obj.Metadata != nil {
		productCode = strings.TrimSpace(obj.Metadata["product_code"])
		planCode = strings.TrimSpace(obj.Metadata["plan_code"])
		userID = strings.TrimSpace(obj.Metadata["user_id"])
		if orderID == "" {
			orderID = strings.TrimSpace(obj.Metadata["order_id"])
		}
		if subID == "" {
			subID = strings.TrimSpace(obj.Metadata["subscription_id"])
		}
	}

	ev := NormalizedEvent{
		Provider:       ProviderStripe,
		EventID:        strings.TrimSpace(payload.ID),
		Type:           normType,
		RawEventType:   strings.TrimSpace(payload.Type),
		CustomerEmail:  email,
		CustomerID:     strings.TrimSpace(obj.Customer),
		SubscriptionID: subID,
		OrderID:        orderID,
		ProductCode:    productCode,
		PlanCode:       planCode,
		UserID:         userID,
		Currency:       strings.ToUpper(strings.TrimSpace(obj.Currency)),
		AmountMinor:    amount,
		OccurredAt:     occurredAt,
		PayloadSHA256:  sha256Hex(rawBody),
	}
	ev.RedactedPayloadJSON = buildRedactedPayload(ev)
	return ev, nil
}

func mapStripeEventType(eventType, status string) (string, error) {
	switch strings.TrimSpace(eventType) {
	case "checkout.session.completed", "invoice.paid":
		return EventOrderPaid, nil
	case "customer.subscription.created":
		return EventSubscriptionActive, nil
	case "customer.subscription.updated":
		switch strings.ToLower(strings.TrimSpace(status)) {
		case "past_due", "unpaid":
			return EventSubscriptionPastDue, nil
		case "paused":
			return EventSubscriptionPaused, nil
		case "canceled":
			return EventSubscriptionCanceled, nil
		default:
			return EventSubscriptionActive, nil
		}
	case "customer.subscription.deleted":
		return EventSubscriptionCanceled, nil
	case "charge.refunded":
		return EventOrderRefunded, nil
	case "charge.dispute.created":
		return EventDisputeCreated, nil
	default:
		return "", fmt.Errorf("%w: stripe event %q", ErrUnsupportedEvent, eventType)
	}
}

// CreateCheckoutSession creates a Stripe Hosted Checkout Session (SAQ-A).
func (s *StripeProvider) CreateCheckoutSession(ctx context.Context, req CheckoutRequest) (CheckoutSession, error) {
	if s.secretKey == "" {
		return CheckoutSession{}, fmt.Errorf("%w: stripe secret key is required", ErrInvalidConfig)
	}
	if err := validateCheckoutRequest(req); err != nil {
		return CheckoutSession{}, err
	}
	qty := req.Quantity
	if qty == 0 {
		qty = 1
	}
	priceID := req.PriceID
	if priceID == "" {
		priceID = req.PlanCode
	}

	form := url.Values{}
	form.Set("mode", "subscription")
	form.Set("success_url", req.SuccessURL)
	if req.CancelURL != "" {
		form.Set("cancel_url", req.CancelURL)
	}
	if req.CustomerEmail != "" {
		form.Set("customer_email", req.CustomerEmail)
	}
	form.Set("line_items[0][price]", priceID)
	form.Set("line_items[0][quantity]", strconv.Itoa(qty))
	if req.UserID != "" {
		form.Set("metadata[user_id]", req.UserID)
	}
	if req.ProductCode != "" {
		form.Set("metadata[product_code]", req.ProductCode)
	}
	if req.PlanCode != "" {
		form.Set("metadata[plan_code]", req.PlanCode)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.apiBaseURL+"/v1/checkout/sessions", strings.NewReader(form.Encode()))
	if err != nil {
		return CheckoutSession{}, fmt.Errorf("%w: create stripe checkout request", ErrProviderRequest)
	}
	httpReq.Header.Set("Authorization", "Bearer "+s.secretKey)
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if req.IdempotencyKey != "" {
		httpReq.Header.Set("Idempotency-Key", req.IdempotencyKey)
	}

	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		return CheckoutSession{}, fmt.Errorf("%w: stripe checkout call failed", ErrProviderRequest)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponseBytes))
	if err != nil {
		return CheckoutSession{}, fmt.Errorf("%w: read stripe checkout response", ErrProviderRequest)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return CheckoutSession{}, fmt.Errorf("%w: stripe checkout status %d", ErrProviderRequest, resp.StatusCode)
	}

	var parsed struct {
		ID        string `json:"id"`
		URL       string `json:"url"`
		ExpiresAt int64  `json:"expires_at"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil || parsed.ID == "" || parsed.URL == "" {
		return CheckoutSession{}, fmt.Errorf("%w: invalid stripe checkout response", ErrProviderRequest)
	}
	session := CheckoutSession{
		Provider:  ProviderStripe,
		SessionID: parsed.ID,
		HostedURL: parsed.URL,
	}
	if parsed.ExpiresAt > 0 {
		session.ExpiresAt = time.Unix(parsed.ExpiresAt, 0).UTC()
	}
	return session, nil
}

// CreatePortalSession creates a Stripe hosted Customer Portal session.
func (s *StripeProvider) CreatePortalSession(ctx context.Context, customerID, returnURL string) (PortalSession, error) {
	if s.secretKey == "" {
		return PortalSession{}, fmt.Errorf("%w: stripe secret key is required", ErrInvalidConfig)
	}
	customerID = strings.TrimSpace(customerID)
	if customerID == "" {
		return PortalSession{}, fmt.Errorf("%w: customer_id is required", ErrInvalidRequest)
	}
	if err := validateHTTPSURL(returnURL); err != nil {
		return PortalSession{}, err
	}

	form := url.Values{}
	form.Set("customer", customerID)
	form.Set("return_url", returnURL)

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.apiBaseURL+"/v1/billing_portal/sessions", strings.NewReader(form.Encode()))
	if err != nil {
		return PortalSession{}, fmt.Errorf("%w: create stripe portal request", ErrProviderRequest)
	}
	httpReq.Header.Set("Authorization", "Bearer "+s.secretKey)
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		return PortalSession{}, fmt.Errorf("%w: stripe portal call failed", ErrProviderRequest)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponseBytes))
	if err != nil {
		return PortalSession{}, fmt.Errorf("%w: read stripe portal response", ErrProviderRequest)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return PortalSession{}, fmt.Errorf("%w: stripe portal status %d", ErrProviderRequest, resp.StatusCode)
	}

	var parsed struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil || parsed.URL == "" {
		return PortalSession{}, fmt.Errorf("%w: invalid stripe portal response", ErrProviderRequest)
	}
	return PortalSession{
		Provider:  ProviderStripe,
		HostedURL: parsed.URL,
	}, nil
}

// FetchSubscriptionState retrieves authoritative subscription state from Stripe.
func (s *StripeProvider) FetchSubscriptionState(ctx context.Context, providerSubID string) (SubscriptionState, error) {
	if s.secretKey == "" {
		return SubscriptionState{}, fmt.Errorf("%w: stripe secret key is required", ErrInvalidConfig)
	}
	providerSubID = strings.TrimSpace(providerSubID)
	if providerSubID == "" {
		return SubscriptionState{}, fmt.Errorf("%w: provider subscription id is required", ErrInvalidRequest)
	}

	endpoint := s.apiBaseURL + "/v1/subscriptions/" + url.PathEscape(providerSubID)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return SubscriptionState{}, fmt.Errorf("%w: create stripe subscription request", ErrProviderRequest)
	}
	httpReq.Header.Set("Authorization", "Bearer "+s.secretKey)

	resp, err := s.httpClient.Do(httpReq)
	if err != nil {
		return SubscriptionState{}, fmt.Errorf("%w: stripe subscription call failed", ErrProviderRequest)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponseBytes))
	if err != nil {
		return SubscriptionState{}, fmt.Errorf("%w: read stripe subscription response", ErrProviderRequest)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SubscriptionState{}, fmt.Errorf("%w: stripe subscription status %d", ErrProviderRequest, resp.StatusCode)
	}

	var parsed struct {
		ID                 string            `json:"id"`
		Customer           string            `json:"customer"`
		Status             string            `json:"status"`
		CurrentPeriodStart int64             `json:"current_period_start"`
		CurrentPeriodEnd   int64             `json:"current_period_end"`
		CancelAtPeriodEnd  bool              `json:"cancel_at_period_end"`
		Metadata           map[string]string `json:"metadata"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil || parsed.ID == "" {
		return SubscriptionState{}, fmt.Errorf("%w: invalid stripe subscription response", ErrProviderRequest)
	}

	state := SubscriptionState{
		Provider:          ProviderStripe,
		SubscriptionID:    parsed.ID,
		CustomerID:        parsed.Customer,
		Status:            parsed.Status,
		PlanCode:          parsed.Metadata["plan_code"],
		CancelAtPeriodEnd: parsed.CancelAtPeriodEnd,
	}
	if parsed.CurrentPeriodStart > 0 {
		state.CurrentPeriodStart = time.Unix(parsed.CurrentPeriodStart, 0).UTC()
	}
	if parsed.CurrentPeriodEnd > 0 {
		state.CurrentPeriodEnd = time.Unix(parsed.CurrentPeriodEnd, 0).UTC()
	}
	return state, nil
}
