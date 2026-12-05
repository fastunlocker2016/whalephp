package billing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Allowlisted billing provider identifiers.
const (
	ProviderPaddle       = "paddle"
	ProviderPolar        = "polar"
	ProviderStripe       = "stripe"
	ProviderLemonSqueezy = "lemon_squeezy"
)

// Canonical normalized billing event types emitted only after cryptographic
// webhook signature verification succeeds.
const (
	EventOrderPaid            = "order.paid"
	EventOrderRefunded        = "order.refunded"
	EventDisputeCreated       = "dispute.created"
	EventSubscriptionActive   = "subscription.active"
	EventSubscriptionRenewed  = "subscription.renewed"
	EventSubscriptionPastDue  = "subscription.past_due"
	EventSubscriptionPaused   = "subscription.paused"
	EventSubscriptionCanceled = "subscription.canceled"
	EventSubscriptionRevoked  = "subscription.revoked"
	EventBenefitUpdated       = "benefit.updated"
)

// Default replay tolerance windows.
const (
	DefaultReplayTolerance       = 5 * time.Minute
	DefaultPaddleReplayTolerance = 5 * time.Second
	DefaultHTTPTimeout           = 10 * time.Second
	maxProviderResponseBytes     = 1 << 20 // 1 MiB cap on outbound provider API responses
)

// Sentinel errors returned by billing adapters and registry operations.
var (
	ErrDeprecatedProvider = errors.New("billing: deprecated payment provider")
	ErrUnknownProvider    = errors.New("billing: unknown payment provider")
	ErrMissingSignature   = errors.New("billing: missing webhook signature header")
	ErrInvalidSignature   = errors.New("billing: invalid webhook signature")
	ErrReplayAttack       = errors.New("billing: webhook timestamp outside allowed replay window")
	ErrMalformedPayload   = errors.New("billing: malformed webhook payload")
	ErrInvalidConfig      = errors.New("billing: invalid provider configuration")
	ErrInvalidRequest     = errors.New("billing: invalid billing request")
	ErrUnsupportedEvent   = errors.New("billing: unsupported webhook event type")
	ErrProviderRequest    = errors.New("billing: provider API request failed")
)

// CheckoutRequest describes a vendor-hosted checkout session.
// PCI-DSS SAQ-A invariant: raw payment card numbers (PAN), CVV, or bank details
// are never accepted or modeled in WALLPHP.
type CheckoutRequest struct {
	UserID         string            `json:"user_id"`
	CustomerEmail  string            `json:"customer_email"`
	ProductCode    string            `json:"product_code"`
	PlanCode       string            `json:"plan_code"`
	PriceID        string            `json:"price_id,omitempty"`
	Quantity       int               `json:"quantity"`
	SuccessURL     string            `json:"success_url"`
	CancelURL      string            `json:"cancel_url,omitempty"`
	IdempotencyKey string            `json:"idempotency_key,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
}

// CheckoutSession contains only the vendor-hosted checkout URL and reference ID.
type CheckoutSession struct {
	Provider  string    `json:"provider"`
	SessionID string    `json:"session_id"`
	HostedURL string    `json:"hosted_url"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

// PortalSession contains a short-lived vendor-hosted billing portal URL.
type PortalSession struct {
	Provider  string    `json:"provider"`
	HostedURL string    `json:"hosted_url"`
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

// SubscriptionState represents authoritative subscription state fetched from a provider.
type SubscriptionState struct {
	Provider           string    `json:"provider"`
	SubscriptionID     string    `json:"subscription_id"`
	CustomerID         string    `json:"customer_id"`
	Status             string    `json:"status"`
	PlanCode           string    `json:"plan_code,omitempty"`
	Quantity           int       `json:"quantity,omitempty"`
	CurrentPeriodStart time.Time `json:"current_period_start,omitempty"`
	CurrentPeriodEnd   time.Time `json:"current_period_end,omitempty"`
	CancelAtPeriodEnd  bool      `json:"cancel_at_period_end"`
	UpdatedAt          time.Time `json:"updated_at,omitempty"`
}

// NormalizedEvent is the provider-independent billing event produced strictly
// after cryptographic webhook signature and replay-window verification succeed.
type NormalizedEvent struct {
	Provider            string    `json:"provider"`
	EventID             string    `json:"event_id"`
	Type                string    `json:"type"`
	RawEventType        string    `json:"raw_event_type,omitempty"`
	CustomerEmail       string    `json:"customer_email,omitempty"`
	CustomerID          string    `json:"customer_id,omitempty"`
	SubscriptionID      string    `json:"subscription_id,omitempty"`
	OrderID             string    `json:"order_id,omitempty"`
	ProductCode         string    `json:"product_code,omitempty"`
	PlanCode            string    `json:"plan_code,omitempty"`
	UserID              string    `json:"user_id,omitempty"`
	Currency            string    `json:"currency,omitempty"`
	AmountMinor         int64     `json:"amount_minor,omitempty"`
	OccurredAt          time.Time `json:"occurred_at"`
	PayloadSHA256       string    `json:"payload_sha256,omitempty"`
	RedactedPayloadJSON []byte    `json:"redacted_payload_json,omitempty"`
}

// ExternalRef returns a stable provider-scoped reference key tying an order or
// subscription event to its provisioned license.
func (e NormalizedEvent) ExternalRef() string {
	if e.SubscriptionID != "" {
		return e.Provider + ":sub:" + e.SubscriptionID
	}
	if e.OrderID != "" {
		return e.Provider + ":ord:" + e.OrderID
	}
	if e.EventID != "" {
		return e.Provider + ":evt:" + e.EventID
	}
	return ""
}

// ExternalRefs returns all provider-scoped reference keys (subscription and/or
// order) so refund or revocation events referencing an order or subscription can
// always locate the linked entitlement.
func (e NormalizedEvent) ExternalRefs() []string {
	var refs []string
	if e.SubscriptionID != "" {
		refs = append(refs, e.Provider+":sub:"+e.SubscriptionID)
	}
	if e.OrderID != "" {
		refs = append(refs, e.Provider+":ord:"+e.OrderID)
	}
	if len(refs) == 0 && e.EventID != "" {
		refs = append(refs, e.Provider+":evt:"+e.EventID)
	}
	return refs
}

// PaymentProvider defines the fail-closed provider-agnostic MoR/PSP adapter contract.
type PaymentProvider interface {
	Name() string
	CreateCheckoutSession(ctx context.Context, req CheckoutRequest) (CheckoutSession, error)
	CreatePortalSession(ctx context.Context, customerID, returnURL string) (PortalSession, error)
	VerifyAndParseWebhook(headers http.Header, rawBody []byte, now time.Time) (NormalizedEvent, error)
	FetchSubscriptionState(ctx context.Context, providerSubID string) (SubscriptionState, error)
}

// Registry stores allowlisted PaymentProvider instances and enforces explicit
// deprecation guards (such as Lemon Squeezy).
type Registry struct {
	mu        sync.RWMutex
	providers map[string]PaymentProvider
}

// NewRegistry creates an empty provider registry.
func NewRegistry() *Registry {
	return &Registry{
		providers: make(map[string]PaymentProvider),
	}
}

// Register adds a PaymentProvider under its canonical lowercase name.
func (r *Registry) Register(p PaymentProvider) error {
	if p == nil {
		return fmt.Errorf("%w: nil provider", ErrInvalidConfig)
	}
	name := normalizeProviderName(p.Name())
	if name == "" {
		return fmt.Errorf("%w: empty provider name", ErrInvalidConfig)
	}
	if isDeprecatedLemonSqueezy(name) {
		return deprecatedLemonSqueezyError()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.providers[name] = p
	return nil
}

// Provider resolves a registered provider by name, failing closed for unknown
// or deprecated providers.
func (r *Registry) Provider(name string) (PaymentProvider, error) {
	norm := normalizeProviderName(name)
	if isDeprecatedLemonSqueezy(norm) {
		return nil, deprecatedLemonSqueezyError()
	}
	r.mu.RLock()
	p, ok := r.providers[norm]
	r.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProvider, norm)
	}
	return p, nil
}

// Names returns the sorted names of currently registered providers.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.providers))
	for k := range r.providers {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func normalizeProviderName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func isDeprecatedLemonSqueezy(norm string) bool {
	return norm == ProviderLemonSqueezy || norm == "lemonsqueezy" || norm == "lemon-squeezy"
}

func deprecatedLemonSqueezyError() error {
	return fmt.Errorf(
		"%w: Lemon Squeezy closed new sign-ups on November 16, 2026 and shuts down on March 31, 2027; use Paddle Billing, Polar.sh, or Stripe",
		ErrDeprecatedProvider,
	)
}

func checkReplayWindow(eventTime, now time.Time, tolerance time.Duration) error {
	if tolerance <= 0 {
		return fmt.Errorf("%w: replay tolerance must be positive", ErrInvalidConfig)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	diff := now.UTC().Sub(eventTime.UTC())
	if diff < 0 {
		diff = -diff
	}
	if diff > tolerance {
		return fmt.Errorf("%w: timestamp drift %s exceeds %s", ErrReplayAttack, diff.Truncate(time.Millisecond), tolerance)
	}
	return nil
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// buildRedactedPayload produces a safe, PII-minimized JSON audit snapshot of a
// verified NormalizedEvent without copying arbitrary untrusted provider fields.
func buildRedactedPayload(ev NormalizedEvent) []byte {
	summary := struct {
		Provider       string    `json:"provider"`
		EventID        string    `json:"event_id"`
		Type           string    `json:"type"`
		RawEventType   string    `json:"raw_event_type,omitempty"`
		CustomerID     string    `json:"customer_id,omitempty"`
		SubscriptionID string    `json:"subscription_id,omitempty"`
		OrderID        string    `json:"order_id,omitempty"`
		ProductCode    string    `json:"product_code,omitempty"`
		PlanCode       string    `json:"plan_code,omitempty"`
		Currency       string    `json:"currency,omitempty"`
		AmountMinor    int64     `json:"amount_minor,omitempty"`
		OccurredAt     time.Time `json:"occurred_at"`
	}{
		Provider:       ev.Provider,
		EventID:        ev.EventID,
		Type:           ev.Type,
		RawEventType:   ev.RawEventType,
		CustomerID:     ev.CustomerID,
		SubscriptionID: ev.SubscriptionID,
		OrderID:        ev.OrderID,
		ProductCode:    ev.ProductCode,
		PlanCode:       ev.PlanCode,
		Currency:       ev.Currency,
		AmountMinor:    ev.AmountMinor,
		OccurredAt:     ev.OccurredAt.UTC(),
	}
	b, err := json.Marshal(summary)
	if err != nil {
		return []byte("{}")
	}
	return b
}

func validateHTTPSURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("%w: url is required", ErrInvalidRequest)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%w: invalid url", ErrInvalidRequest)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("%w: url must use https scheme", ErrInvalidRequest)
	}
	return nil
}

func validateCheckoutRequest(req CheckoutRequest) error {
	if strings.TrimSpace(req.PlanCode) == "" && strings.TrimSpace(req.PriceID) == "" {
		return fmt.Errorf("%w: plan_code or price_id is required", ErrInvalidRequest)
	}
	if req.Quantity < 0 {
		return fmt.Errorf("%w: quantity must be non-negative", ErrInvalidRequest)
	}
	if err := validateHTTPSURL(req.SuccessURL); err != nil {
		return fmt.Errorf("success_url: %w", err)
	}
	if req.CancelURL != "" {
		if err := validateHTTPSURL(req.CancelURL); err != nil {
			return fmt.Errorf("cancel_url: %w", err)
		}
	}
	return nil
}

func defaultHTTPClient(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return &http.Client{Timeout: DefaultHTTPTimeout}
}
