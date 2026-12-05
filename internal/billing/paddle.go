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

const defaultPaddleAPIBaseURL = "https://api.paddle.com"

// PaddleConfig configures the Paddle Billing adapter.
type PaddleConfig struct {
	WebhookSecret   string
	APIKey          string
	APIBaseURL      string
	ReplayTolerance time.Duration
	HTTPClient      *http.Client
}

// PaddleProvider implements PaymentProvider for Paddle Billing.
type PaddleProvider struct {
	webhookSecret   []byte
	apiKey          string
	apiBaseURL      string
	replayTolerance time.Duration
	httpClient      *http.Client
}

// NewPaddleProvider creates a fail-closed Paddle Billing adapter.
func NewPaddleProvider(cfg PaddleConfig) (*PaddleProvider, error) {
	if strings.TrimSpace(cfg.WebhookSecret) == "" {
		return nil, fmt.Errorf("%w: paddle webhook secret is required", ErrInvalidConfig)
	}
	tol := cfg.ReplayTolerance
	if tol == 0 {
		tol = DefaultPaddleReplayTolerance
	}
	if tol < 0 {
		return nil, fmt.Errorf("%w: paddle replay tolerance must be positive", ErrInvalidConfig)
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/")
	if baseURL == "" {
		baseURL = defaultPaddleAPIBaseURL
	}
	return &PaddleProvider{
		webhookSecret:   []byte(cfg.WebhookSecret),
		apiKey:          strings.TrimSpace(cfg.APIKey),
		apiBaseURL:      baseURL,
		replayTolerance: tol,
		httpClient:      defaultHTTPClient(cfg.HTTPClient),
	}, nil
}

// Name returns the canonical provider name.
func (p *PaddleProvider) Name() string {
	return ProviderPaddle
}

// VerifyAndParseWebhook verifies Paddle-Signature (`ts=<unix>;h1=<hex>`) using
// constant-time HMAC-SHA256 over `<ts>:<rawBody>`, enforces the replay window,
// and parses the Paddle Billing webhook JSON into a NormalizedEvent.
func (p *PaddleProvider) VerifyAndParseWebhook(headers http.Header, rawBody []byte, now time.Time) (NormalizedEvent, error) {
	if len(p.webhookSecret) == 0 {
		return NormalizedEvent{}, fmt.Errorf("%w: paddle webhook secret not configured", ErrInvalidConfig)
	}
	sigHeader := strings.TrimSpace(headers.Get("Paddle-Signature"))
	if sigHeader == "" {
		return NormalizedEvent{}, fmt.Errorf("%w: Paddle-Signature header absent", ErrMissingSignature)
	}

	tsStr, sigs, err := parsePaddleSignatureHeader(sigHeader)
	if err != nil {
		return NormalizedEvent{}, err
	}

	tsUnix, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || tsUnix <= 0 {
		return NormalizedEvent{}, fmt.Errorf("%w: invalid Paddle-Signature timestamp", ErrInvalidSignature)
	}

	// Compute HMAC-SHA256 over exact raw bytes: "<ts>:" + rawBody.
	mac := hmac.New(sha256.New, p.webhookSecret)
	mac.Write([]byte(tsStr))
	mac.Write([]byte(":"))
	mac.Write(rawBody)
	expectedMAC := mac.Sum(nil)

	matched := false
	for _, candidate := range sigs {
		if len(candidate) == len(expectedMAC) && subtle.ConstantTimeCompare(candidate, expectedMAC) == 1 {
			matched = true
		}
	}
	if !matched {
		return NormalizedEvent{}, fmt.Errorf("%w: Paddle-Signature HMAC mismatch", ErrInvalidSignature)
	}

	if err := checkReplayWindow(time.Unix(tsUnix, 0).UTC(), now, p.replayTolerance); err != nil {
		return NormalizedEvent{}, err
	}

	return parsePaddlePayload(rawBody, time.Unix(tsUnix, 0).UTC())
}

func parsePaddleSignatureHeader(header string) (string, [][]byte, error) {
	var tsStr string
	var sigs [][]byte
	for _, part := range strings.Split(header, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return "", nil, fmt.Errorf("%w: malformed Paddle-Signature component", ErrInvalidSignature)
		}
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		switch k {
		case "ts":
			if tsStr != "" || v == "" {
				return "", nil, fmt.Errorf("%w: duplicate or empty Paddle-Signature ts", ErrInvalidSignature)
			}
			tsStr = v
		case "h1":
			raw, err := hex.DecodeString(v)
			if err != nil || len(raw) != sha256.Size {
				return "", nil, fmt.Errorf("%w: invalid hex in Paddle-Signature h1", ErrInvalidSignature)
			}
			sigs = append(sigs, raw)
		}
	}
	if tsStr == "" || len(sigs) == 0 {
		return "", nil, fmt.Errorf("%w: Paddle-Signature missing ts or h1", ErrInvalidSignature)
	}
	return tsStr, sigs, nil
}

type paddleWebhookPayload struct {
	EventID    string          `json:"event_id"`
	EventType  string          `json:"event_type"`
	OccurredAt string          `json:"occurred_at"`
	Data       paddleEventData `json:"data"`
}

type paddleEventData struct {
	ID             string            `json:"id"`
	Status         string            `json:"status"`
	Action         string            `json:"action"`
	TransactionID  string            `json:"transaction_id"`
	CustomerID     string            `json:"customer_id"`
	SubscriptionID string            `json:"subscription_id"`
	CurrencyCode   string            `json:"currency_code"`
	CustomData     map[string]string `json:"custom_data"`
	Details        *struct {
		Totals *struct {
			Total        string `json:"total"`
			CurrencyCode string `json:"currency_code"`
		} `json:"totals"`
	} `json:"details"`
	Totals *struct {
		Total        string `json:"total"`
		CurrencyCode string `json:"currency_code"`
	} `json:"totals"`
	Items []struct {
		Price struct {
			ID        string `json:"id"`
			ProductID string `json:"product_id"`
		} `json:"price"`
	} `json:"items"`
}

func parsePaddlePayload(rawBody []byte, fallbackTime time.Time) (NormalizedEvent, error) {
	if len(bytes.TrimSpace(rawBody)) == 0 {
		return NormalizedEvent{}, fmt.Errorf("%w: empty paddle webhook body", ErrMalformedPayload)
	}
	var payload paddleWebhookPayload
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return NormalizedEvent{}, fmt.Errorf("%w: invalid paddle json: %v", ErrMalformedPayload, err)
	}
	if strings.TrimSpace(payload.EventID) == "" || strings.TrimSpace(payload.EventType) == "" {
		return NormalizedEvent{}, fmt.Errorf("%w: paddle event_id and event_type are required", ErrMalformedPayload)
	}

	normType, err := mapPaddleEventType(payload.EventType, payload.Data.Action, payload.Data.Status)
	if err != nil {
		return NormalizedEvent{}, err
	}

	occurredAt := fallbackTime.UTC()
	if payload.OccurredAt != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, payload.OccurredAt); err == nil {
			occurredAt = parsed.UTC()
		}
	}

	currency := strings.ToUpper(strings.TrimSpace(payload.Data.CurrencyCode))
	var amountStr string
	if payload.Data.Details != nil && payload.Data.Details.Totals != nil {
		amountStr = payload.Data.Details.Totals.Total
		if currency == "" {
			currency = strings.ToUpper(strings.TrimSpace(payload.Data.Details.Totals.CurrencyCode))
		}
	}
	if amountStr == "" && payload.Data.Totals != nil {
		amountStr = payload.Data.Totals.Total
		if currency == "" {
			currency = strings.ToUpper(strings.TrimSpace(payload.Data.Totals.CurrencyCode))
		}
	}
	var amountMinor int64
	if amountStr != "" {
		if parsed, err := strconv.ParseInt(strings.TrimSpace(amountStr), 10, 64); err == nil {
			amountMinor = parsed
		}
	}

	orderID := ""
	subID := strings.TrimSpace(payload.Data.SubscriptionID)
	switch payload.EventType {
	case "transaction.completed":
		orderID = strings.TrimSpace(payload.Data.ID)
	case "adjustment.created":
		orderID = strings.TrimSpace(payload.Data.TransactionID)
		if orderID == "" {
			orderID = strings.TrimSpace(payload.Data.ID)
		}
	case "subscription.activated", "subscription.updated", "subscription.past_due", "subscription.paused", "subscription.canceled":
		if subID == "" {
			subID = strings.TrimSpace(payload.Data.ID)
		}
	default:
		orderID = strings.TrimSpace(payload.Data.TransactionID)
	}

	productCode := payload.Data.CustomData["product_code"]
	planCode := payload.Data.CustomData["plan_code"]
	if len(payload.Data.Items) > 0 {
		if productCode == "" {
			productCode = payload.Data.Items[0].Price.ProductID
		}
		if planCode == "" {
			planCode = payload.Data.Items[0].Price.ID
		}
	}

	ev := NormalizedEvent{
		Provider:       ProviderPaddle,
		EventID:        strings.TrimSpace(payload.EventID),
		Type:           normType,
		RawEventType:   strings.TrimSpace(payload.EventType),
		CustomerEmail:  strings.TrimSpace(payload.Data.CustomData["customer_email"]),
		CustomerID:     strings.TrimSpace(payload.Data.CustomerID),
		SubscriptionID: subID,
		OrderID:        orderID,
		ProductCode:    strings.TrimSpace(productCode),
		PlanCode:       strings.TrimSpace(planCode),
		UserID:         strings.TrimSpace(payload.Data.CustomData["user_id"]),
		Currency:       currency,
		AmountMinor:    amountMinor,
		OccurredAt:     occurredAt,
		PayloadSHA256:  sha256Hex(rawBody),
	}
	ev.RedactedPayloadJSON = buildRedactedPayload(ev)
	return ev, nil
}

func mapPaddleEventType(eventType, action, status string) (string, error) {
	switch strings.TrimSpace(eventType) {
	case "transaction.completed":
		return EventOrderPaid, nil
	case "subscription.activated":
		return EventSubscriptionActive, nil
	case "subscription.updated":
		switch strings.ToLower(strings.TrimSpace(status)) {
		case "past_due":
			return EventSubscriptionPastDue, nil
		case "paused":
			return EventSubscriptionPaused, nil
		case "canceled":
			return EventSubscriptionCanceled, nil
		default:
			return EventSubscriptionRenewed, nil
		}
	case "subscription.past_due":
		return EventSubscriptionPastDue, nil
	case "subscription.paused":
		return EventSubscriptionPaused, nil
	case "subscription.canceled":
		return EventSubscriptionCanceled, nil
	case "adjustment.created":
		if strings.EqualFold(strings.TrimSpace(action), "chargeback") {
			return EventDisputeCreated, nil
		}
		return EventOrderRefunded, nil
	default:
		return "", fmt.Errorf("%w: paddle event %q", ErrUnsupportedEvent, eventType)
	}
}

// CreateCheckoutSession creates a Paddle hosted transaction checkout session.
func (p *PaddleProvider) CreateCheckoutSession(ctx context.Context, req CheckoutRequest) (CheckoutSession, error) {
	if p.apiKey == "" {
		return CheckoutSession{}, fmt.Errorf("%w: paddle api key is required", ErrInvalidConfig)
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
	customData := map[string]string{
		"user_id":        req.UserID,
		"customer_email": req.CustomerEmail,
		"product_code":   req.ProductCode,
		"plan_code":      req.PlanCode,
	}
	for k, v := range req.Metadata {
		customData[k] = v
	}

	bodyPayload := map[string]any{
		"items": []map[string]any{
			{"price_id": priceID, "quantity": qty},
		},
		"checkout": map[string]any{
			"url": req.SuccessURL,
		},
		"custom_data": customData,
	}
	rawReq, err := json.Marshal(bodyPayload)
	if err != nil {
		return CheckoutSession{}, fmt.Errorf("%w: marshal checkout request: %v", ErrProviderRequest, err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.apiBaseURL+"/transactions", bytes.NewReader(rawReq))
	if err != nil {
		return CheckoutSession{}, fmt.Errorf("%w: create request: %v", ErrProviderRequest, err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+p.apiKey)
	httpReq.Header.Set("Content-Type", "application/json")
	if req.IdempotencyKey != "" {
		httpReq.Header.Set("Idempotency-Key", req.IdempotencyKey)
	}

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return CheckoutSession{}, fmt.Errorf("%w: paddle checkout call failed", ErrProviderRequest)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponseBytes))
	if err != nil {
		return CheckoutSession{}, fmt.Errorf("%w: read paddle response", ErrProviderRequest)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return CheckoutSession{}, fmt.Errorf("%w: paddle checkout status %d", ErrProviderRequest, resp.StatusCode)
	}

	var parsed struct {
		Data struct {
			ID       string `json:"id"`
			Checkout struct {
				URL string `json:"url"`
			} `json:"checkout"`
		} `json:"data"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil || parsed.Data.ID == "" || parsed.Data.Checkout.URL == "" {
		return CheckoutSession{}, fmt.Errorf("%w: invalid paddle checkout response", ErrProviderRequest)
	}
	return CheckoutSession{
		Provider:  ProviderPaddle,
		SessionID: parsed.Data.ID,
		HostedURL: parsed.Data.Checkout.URL,
	}, nil
}

// CreatePortalSession creates a vendor-hosted Paddle customer portal session.
func (p *PaddleProvider) CreatePortalSession(ctx context.Context, customerID, returnURL string) (PortalSession, error) {
	if p.apiKey == "" {
		return PortalSession{}, fmt.Errorf("%w: paddle api key is required", ErrInvalidConfig)
	}
	customerID = strings.TrimSpace(customerID)
	if customerID == "" {
		return PortalSession{}, fmt.Errorf("%w: customer_id is required", ErrInvalidRequest)
	}
	if err := validateHTTPSURL(returnURL); err != nil {
		return PortalSession{}, err
	}

	endpoint := p.apiBaseURL + "/customers/" + url.PathEscape(customerID) + "/portal-sessions"
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader([]byte("{}")))
	if err != nil {
		return PortalSession{}, fmt.Errorf("%w: create portal request: %v", ErrProviderRequest, err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+p.apiKey)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return PortalSession{}, fmt.Errorf("%w: paddle portal call failed", ErrProviderRequest)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponseBytes))
	if err != nil {
		return PortalSession{}, fmt.Errorf("%w: read paddle portal response", ErrProviderRequest)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return PortalSession{}, fmt.Errorf("%w: paddle portal status %d", ErrProviderRequest, resp.StatusCode)
	}

	var parsed struct {
		Data struct {
			URLs struct {
				General struct {
					Overview string `json:"overview"`
				} `json:"general"`
			} `json:"urls"`
		} `json:"data"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil || parsed.Data.URLs.General.Overview == "" {
		return PortalSession{}, fmt.Errorf("%w: invalid paddle portal response", ErrProviderRequest)
	}
	return PortalSession{
		Provider:  ProviderPaddle,
		HostedURL: parsed.Data.URLs.General.Overview,
	}, nil
}

// FetchSubscriptionState retrieves authoritative subscription state from Paddle Billing.
func (p *PaddleProvider) FetchSubscriptionState(ctx context.Context, providerSubID string) (SubscriptionState, error) {
	if p.apiKey == "" {
		return SubscriptionState{}, fmt.Errorf("%w: paddle api key is required", ErrInvalidConfig)
	}
	providerSubID = strings.TrimSpace(providerSubID)
	if providerSubID == "" {
		return SubscriptionState{}, fmt.Errorf("%w: provider subscription id is required", ErrInvalidRequest)
	}

	endpoint := p.apiBaseURL + "/subscriptions/" + url.PathEscape(providerSubID)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return SubscriptionState{}, fmt.Errorf("%w: create subscription request: %v", ErrProviderRequest, err)
	}
	httpReq.Header.Set("Authorization", "Bearer "+p.apiKey)

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return SubscriptionState{}, fmt.Errorf("%w: paddle subscription fetch failed", ErrProviderRequest)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponseBytes))
	if err != nil {
		return SubscriptionState{}, fmt.Errorf("%w: read paddle subscription response", ErrProviderRequest)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SubscriptionState{}, fmt.Errorf("%w: paddle subscription status %d", ErrProviderRequest, resp.StatusCode)
	}

	var parsed struct {
		Data struct {
			ID                   string `json:"id"`
			CustomerID           string `json:"customer_id"`
			Status               string `json:"status"`
			UpdatedAt            string `json:"updated_at"`
			CurrentBillingPeriod *struct {
				StartsAt string `json:"starts_at"`
				EndsAt   string `json:"ends_at"`
			} `json:"current_billing_period"`
			ScheduledChange *struct {
				Action string `json:"action"`
			} `json:"scheduled_change"`
			CustomData map[string]string `json:"custom_data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil || parsed.Data.ID == "" {
		return SubscriptionState{}, fmt.Errorf("%w: invalid paddle subscription response", ErrProviderRequest)
	}

	state := SubscriptionState{
		Provider:          ProviderPaddle,
		SubscriptionID:    parsed.Data.ID,
		CustomerID:        parsed.Data.CustomerID,
		Status:            parsed.Data.Status,
		PlanCode:          parsed.Data.CustomData["plan_code"],
		CancelAtPeriodEnd: parsed.Data.ScheduledChange != nil && parsed.Data.ScheduledChange.Action == "cancel",
	}
	if parsed.Data.UpdatedAt != "" {
		if t, err := time.Parse(time.RFC3339Nano, parsed.Data.UpdatedAt); err == nil {
			state.UpdatedAt = t.UTC()
		}
	}
	if parsed.Data.CurrentBillingPeriod != nil {
		if t, err := time.Parse(time.RFC3339Nano, parsed.Data.CurrentBillingPeriod.StartsAt); err == nil {
			state.CurrentPeriodStart = t.UTC()
		}
		if t, err := time.Parse(time.RFC3339Nano, parsed.Data.CurrentBillingPeriod.EndsAt); err == nil {
			state.CurrentPeriodEnd = t.UTC()
		}
	}
	return state, nil
}
