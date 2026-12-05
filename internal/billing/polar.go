package billing

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const defaultPolarAPIBaseURL = "https://api.polar.sh"

// PolarConfig configures the Polar.sh MoR adapter.
type PolarConfig struct {
	WebhookSecret   string
	AccessToken     string
	APIBaseURL      string
	ReplayTolerance time.Duration
	HTTPClient      *http.Client
}

// PolarProvider implements PaymentProvider for Polar.sh using Standard Webhooks
// verification (webhook-id, webhook-timestamp, webhook-signature).
type PolarProvider struct {
	webhookSecret   []byte
	accessToken     string
	apiBaseURL      string
	replayTolerance time.Duration
	httpClient      *http.Client
}

// NewPolarProvider creates a fail-closed Polar.sh adapter.
// WebhookSecret accepts either Standard Webhooks "whsec_<base64>" secrets or a raw secret string.
func NewPolarProvider(cfg PolarConfig) (*PolarProvider, error) {
	secretBytes, err := decodePolarWebhookSecret(cfg.WebhookSecret)
	if err != nil {
		return nil, err
	}
	tol := cfg.ReplayTolerance
	if tol == 0 {
		tol = DefaultReplayTolerance
	}
	if tol < 0 {
		return nil, fmt.Errorf("%w: polar replay tolerance must be positive", ErrInvalidConfig)
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/")
	if baseURL == "" {
		baseURL = defaultPolarAPIBaseURL
	}
	return &PolarProvider{
		webhookSecret:   secretBytes,
		accessToken:     strings.TrimSpace(cfg.AccessToken),
		apiBaseURL:      baseURL,
		replayTolerance: tol,
		httpClient:      defaultHTTPClient(cfg.HTTPClient),
	}, nil
}

func decodePolarWebhookSecret(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("%w: polar webhook secret is required", ErrInvalidConfig)
	}
	if strings.HasPrefix(raw, "whsec_") {
		encoded := strings.TrimPrefix(raw, "whsec_")
		if encoded == "" {
			return nil, fmt.Errorf("%w: empty whsec_ polar webhook secret", ErrInvalidConfig)
		}
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(encoded)
		}
		if err != nil || len(decoded) == 0 {
			return nil, fmt.Errorf("%w: invalid base64 in whsec_ polar webhook secret", ErrInvalidConfig)
		}
		return decoded, nil
	}
	return []byte(raw), nil
}

// Name returns the canonical provider name.
func (p *PolarProvider) Name() string {
	return ProviderPolar
}

// VerifyAndParseWebhook verifies Standard Webhooks headers (`webhook-id`,
// `webhook-timestamp`, `webhook-signature` with `v1,<base64>`) using constant-time
// HMAC-SHA256 over `<id>.<timestamp>.<rawBody>` and enforces replay protection.
func (p *PolarProvider) VerifyAndParseWebhook(headers http.Header, rawBody []byte, now time.Time) (NormalizedEvent, error) {
	if len(p.webhookSecret) == 0 {
		return NormalizedEvent{}, fmt.Errorf("%w: polar webhook secret not configured", ErrInvalidConfig)
	}
	webhookID := strings.TrimSpace(headers.Get("webhook-id"))
	webhookTS := strings.TrimSpace(headers.Get("webhook-timestamp"))
	webhookSig := strings.TrimSpace(headers.Get("webhook-signature"))
	if webhookID == "" || webhookTS == "" || webhookSig == "" {
		return NormalizedEvent{}, fmt.Errorf("%w: missing Standard Webhooks headers (webhook-id, webhook-timestamp, webhook-signature)", ErrMissingSignature)
	}

	tsUnix, err := strconv.ParseInt(webhookTS, 10, 64)
	if err != nil || tsUnix <= 0 {
		return NormalizedEvent{}, fmt.Errorf("%w: invalid webhook-timestamp", ErrInvalidSignature)
	}

	sigs, err := parseStandardWebhookSignatures(webhookSig)
	if err != nil {
		return NormalizedEvent{}, err
	}

	mac := hmac.New(sha256.New, p.webhookSecret)
	mac.Write([]byte(webhookID))
	mac.Write([]byte("."))
	mac.Write([]byte(webhookTS))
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
		return NormalizedEvent{}, fmt.Errorf("%w: Polar webhook-signature HMAC mismatch", ErrInvalidSignature)
	}

	if err := checkReplayWindow(time.Unix(tsUnix, 0).UTC(), now, p.replayTolerance); err != nil {
		return NormalizedEvent{}, err
	}

	return parsePolarPayload(webhookID, rawBody, time.Unix(tsUnix, 0).UTC())
}

func parseStandardWebhookSignatures(header string) ([][]byte, error) {
	var sigs [][]byte
	for _, token := range strings.Fields(header) {
		version, b64, ok := strings.Cut(token, ",")
		if !ok {
			continue
		}
		if version != "v1" || b64 == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			raw, err = base64.RawStdEncoding.DecodeString(b64)
		}
		if err != nil || len(raw) != sha256.Size {
			return nil, fmt.Errorf("%w: invalid base64 in webhook-signature", ErrInvalidSignature)
		}
		sigs = append(sigs, raw)
	}
	if len(sigs) == 0 {
		return nil, fmt.Errorf("%w: no valid v1 signature found in webhook-signature", ErrInvalidSignature)
	}
	return sigs, nil
}

type polarWebhookPayload struct {
	Type      string         `json:"type"`
	Timestamp string         `json:"timestamp"`
	Data      polarEventData `json:"data"`
}

type polarEventData struct {
	ID             string `json:"id"`
	Status         string `json:"status"`
	OrderID        string `json:"order_id"`
	SubscriptionID string `json:"subscription_id"`
	CustomerID     string `json:"customer_id"`
	Customer       *struct {
		ID    string `json:"id"`
		Email string `json:"email"`
	} `json:"customer"`
	ProductID string `json:"product_id"`
	Product   *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"product"`
	Amount   int64             `json:"amount"`
	Currency string            `json:"currency"`
	Metadata map[string]string `json:"metadata"`
}

func parsePolarPayload(webhookID string, rawBody []byte, fallbackTime time.Time) (NormalizedEvent, error) {
	if len(bytes.TrimSpace(rawBody)) == 0 {
		return NormalizedEvent{}, fmt.Errorf("%w: empty polar webhook body", ErrMalformedPayload)
	}
	var payload polarWebhookPayload
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return NormalizedEvent{}, fmt.Errorf("%w: invalid polar json: %v", ErrMalformedPayload, err)
	}
	if strings.TrimSpace(payload.Type) == "" {
		return NormalizedEvent{}, fmt.Errorf("%w: polar event type is required", ErrMalformedPayload)
	}

	normType, err := mapPolarEventType(payload.Type, payload.Data.Status)
	if err != nil {
		return NormalizedEvent{}, err
	}

	occurredAt := fallbackTime.UTC()
	if payload.Timestamp != "" {
		if parsed, err := time.Parse(time.RFC3339Nano, payload.Timestamp); err == nil {
			occurredAt = parsed.UTC()
		}
	}

	customerID := strings.TrimSpace(payload.Data.CustomerID)
	customerEmail := ""
	if payload.Data.Customer != nil {
		if customerID == "" {
			customerID = strings.TrimSpace(payload.Data.Customer.ID)
		}
		customerEmail = strings.TrimSpace(payload.Data.Customer.Email)
	}
	if customerEmail == "" && payload.Data.Metadata != nil {
		customerEmail = strings.TrimSpace(payload.Data.Metadata["customer_email"])
	}

	orderID := strings.TrimSpace(payload.Data.OrderID)
	subID := strings.TrimSpace(payload.Data.SubscriptionID)
	switch payload.Type {
	case "order.paid", "order.refunded":
		if orderID == "" {
			orderID = strings.TrimSpace(payload.Data.ID)
		}
	case "subscription.active", "subscription.updated", "subscription.canceled", "subscription.revoked":
		if subID == "" {
			subID = strings.TrimSpace(payload.Data.ID)
		}
	}

	productCode := ""
	planCode := ""
	userID := ""
	if payload.Data.Metadata != nil {
		productCode = strings.TrimSpace(payload.Data.Metadata["product_code"])
		planCode = strings.TrimSpace(payload.Data.Metadata["plan_code"])
		userID = strings.TrimSpace(payload.Data.Metadata["user_id"])
	}
	if productCode == "" {
		productCode = strings.TrimSpace(payload.Data.ProductID)
	}
	if productCode == "" && payload.Data.Product != nil {
		productCode = strings.TrimSpace(payload.Data.Product.ID)
	}

	ev := NormalizedEvent{
		Provider:       ProviderPolar,
		EventID:        webhookID,
		Type:           normType,
		RawEventType:   strings.TrimSpace(payload.Type),
		CustomerEmail:  customerEmail,
		CustomerID:     customerID,
		SubscriptionID: subID,
		OrderID:        orderID,
		ProductCode:    productCode,
		PlanCode:       planCode,
		UserID:         userID,
		Currency:       strings.ToUpper(strings.TrimSpace(payload.Data.Currency)),
		AmountMinor:    payload.Data.Amount,
		OccurredAt:     occurredAt,
		PayloadSHA256:  sha256Hex(rawBody),
	}
	ev.RedactedPayloadJSON = buildRedactedPayload(ev)
	return ev, nil
}

func mapPolarEventType(eventType, status string) (string, error) {
	switch strings.TrimSpace(eventType) {
	case "order.paid":
		return EventOrderPaid, nil
	case "order.refunded":
		return EventOrderRefunded, nil
	case "subscription.active":
		return EventSubscriptionActive, nil
	case "subscription.updated":
		switch strings.ToLower(strings.TrimSpace(status)) {
		case "past_due":
			return EventSubscriptionPastDue, nil
		case "canceled":
			return EventSubscriptionCanceled, nil
		case "revoked":
			return EventSubscriptionRevoked, nil
		default:
			return EventSubscriptionRenewed, nil
		}
	case "subscription.canceled":
		return EventSubscriptionCanceled, nil
	case "subscription.revoked":
		return EventSubscriptionRevoked, nil
	case "benefit_grant.updated", "benefit_grant.created", "benefit_grant.revoked":
		return EventBenefitUpdated, nil
	default:
		return "", fmt.Errorf("%w: polar event %q", ErrUnsupportedEvent, eventType)
	}
}

// CreateCheckoutSession creates a Polar.sh hosted checkout session.
func (p *PolarProvider) CreateCheckoutSession(ctx context.Context, req CheckoutRequest) (CheckoutSession, error) {
	if p.accessToken == "" {
		return CheckoutSession{}, fmt.Errorf("%w: polar access token is required", ErrInvalidConfig)
	}
	if err := validateCheckoutRequest(req); err != nil {
		return CheckoutSession{}, err
	}
	productID := req.PriceID
	if productID == "" {
		productID = req.PlanCode
	}
	meta := map[string]string{
		"user_id":      req.UserID,
		"product_code": req.ProductCode,
		"plan_code":    req.PlanCode,
	}
	for k, v := range req.Metadata {
		meta[k] = v
	}

	payload := map[string]any{
		"products":       []string{productID},
		"success_url":    req.SuccessURL,
		"customer_email": req.CustomerEmail,
		"metadata":       meta,
	}
	rawReq, err := json.Marshal(payload)
	if err != nil {
		return CheckoutSession{}, fmt.Errorf("%w: marshal polar checkout request", ErrProviderRequest)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.apiBaseURL+"/v1/checkouts/", bytes.NewReader(rawReq))
	if err != nil {
		return CheckoutSession{}, fmt.Errorf("%w: create polar checkout request", ErrProviderRequest)
	}
	httpReq.Header.Set("Authorization", "Bearer "+p.accessToken)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return CheckoutSession{}, fmt.Errorf("%w: polar checkout call failed", ErrProviderRequest)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponseBytes))
	if err != nil {
		return CheckoutSession{}, fmt.Errorf("%w: read polar checkout response", ErrProviderRequest)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return CheckoutSession{}, fmt.Errorf("%w: polar checkout status %d", ErrProviderRequest, resp.StatusCode)
	}

	var parsed struct {
		ID        string `json:"id"`
		URL       string `json:"url"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil || parsed.ID == "" || parsed.URL == "" {
		return CheckoutSession{}, fmt.Errorf("%w: invalid polar checkout response", ErrProviderRequest)
	}
	session := CheckoutSession{
		Provider:  ProviderPolar,
		SessionID: parsed.ID,
		HostedURL: parsed.URL,
	}
	if parsed.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339Nano, parsed.ExpiresAt); err == nil {
			session.ExpiresAt = t.UTC()
		}
	}
	return session, nil
}

// CreatePortalSession creates a Polar.sh customer portal session.
func (p *PolarProvider) CreatePortalSession(ctx context.Context, customerID, returnURL string) (PortalSession, error) {
	if p.accessToken == "" {
		return PortalSession{}, fmt.Errorf("%w: polar access token is required", ErrInvalidConfig)
	}
	customerID = strings.TrimSpace(customerID)
	if customerID == "" {
		return PortalSession{}, fmt.Errorf("%w: customer_id is required", ErrInvalidRequest)
	}
	if err := validateHTTPSURL(returnURL); err != nil {
		return PortalSession{}, err
	}

	rawReq, _ := json.Marshal(map[string]string{
		"customer_id": customerID,
		"return_url":  returnURL,
	})
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.apiBaseURL+"/v1/customer-sessions/", bytes.NewReader(rawReq))
	if err != nil {
		return PortalSession{}, fmt.Errorf("%w: create polar portal request", ErrProviderRequest)
	}
	httpReq.Header.Set("Authorization", "Bearer "+p.accessToken)
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return PortalSession{}, fmt.Errorf("%w: polar portal call failed", ErrProviderRequest)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponseBytes))
	if err != nil {
		return PortalSession{}, fmt.Errorf("%w: read polar portal response", ErrProviderRequest)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return PortalSession{}, fmt.Errorf("%w: polar portal status %d", ErrProviderRequest, resp.StatusCode)
	}

	var parsed struct {
		CustomerPortalURL string `json:"customer_portal_url"`
		ExpiresAt         string `json:"expires_at"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil || parsed.CustomerPortalURL == "" {
		return PortalSession{}, fmt.Errorf("%w: invalid polar portal response", ErrProviderRequest)
	}
	portal := PortalSession{
		Provider:  ProviderPolar,
		HostedURL: parsed.CustomerPortalURL,
	}
	if parsed.ExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339Nano, parsed.ExpiresAt); err == nil {
			portal.ExpiresAt = t.UTC()
		}
	}
	return portal, nil
}

// FetchSubscriptionState retrieves authoritative subscription state from Polar.sh.
func (p *PolarProvider) FetchSubscriptionState(ctx context.Context, providerSubID string) (SubscriptionState, error) {
	if p.accessToken == "" {
		return SubscriptionState{}, fmt.Errorf("%w: polar access token is required", ErrInvalidConfig)
	}
	providerSubID = strings.TrimSpace(providerSubID)
	if providerSubID == "" {
		return SubscriptionState{}, fmt.Errorf("%w: provider subscription id is required", ErrInvalidRequest)
	}

	endpoint := p.apiBaseURL + "/v1/subscriptions/" + url.PathEscape(providerSubID)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return SubscriptionState{}, fmt.Errorf("%w: create polar subscription request", ErrProviderRequest)
	}
	httpReq.Header.Set("Authorization", "Bearer "+p.accessToken)

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return SubscriptionState{}, fmt.Errorf("%w: polar subscription call failed", ErrProviderRequest)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxProviderResponseBytes))
	if err != nil {
		return SubscriptionState{}, fmt.Errorf("%w: read polar subscription response", ErrProviderRequest)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SubscriptionState{}, fmt.Errorf("%w: polar subscription status %d", ErrProviderRequest, resp.StatusCode)
	}

	var parsed struct {
		ID                 string            `json:"id"`
		CustomerID         string            `json:"customer_id"`
		Status             string            `json:"status"`
		CurrentPeriodStart string            `json:"current_period_start"`
		CurrentPeriodEnd   string            `json:"current_period_end"`
		CancelAtPeriodEnd  bool              `json:"cancel_at_period_end"`
		ModifiedAt         string            `json:"modified_at"`
		Metadata           map[string]string `json:"metadata"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil || parsed.ID == "" {
		return SubscriptionState{}, fmt.Errorf("%w: invalid polar subscription response", ErrProviderRequest)
	}

	state := SubscriptionState{
		Provider:          ProviderPolar,
		SubscriptionID:    parsed.ID,
		CustomerID:        parsed.CustomerID,
		Status:            parsed.Status,
		PlanCode:          parsed.Metadata["plan_code"],
		CancelAtPeriodEnd: parsed.CancelAtPeriodEnd,
	}
	if t, err := time.Parse(time.RFC3339Nano, parsed.CurrentPeriodStart); err == nil {
		state.CurrentPeriodStart = t.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, parsed.CurrentPeriodEnd); err == nil {
		state.CurrentPeriodEnd = t.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, parsed.ModifiedAt); err == nil {
		state.UpdatedAt = t.UTC()
	}
	return state, nil
}
