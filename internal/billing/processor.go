package billing

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
)

// Event processing statuses aligned with MySQL payment_events.processing_status.
const (
	EventStatusReceived  = "received"
	EventStatusProcessed = "processed"
	EventStatusIgnored   = "ignored"
	EventStatusFailed    = "failed"
)

// EventRecord represents a verified webhook event persisted for idempotency.
type EventRecord struct {
	Provider            string
	EventID             string
	EventType           string
	SignatureVerified   bool
	PayloadSHA256       string
	RedactedPayloadJSON []byte
	ProcessingStatus    string
	ErrorSummary        string
	ReceivedAt          time.Time
	ProcessedAt         *time.Time
}

// EventStore persists verified webhook deliveries keyed by (provider, event_id)
// to guarantee idempotent processing across provider retries.
type EventStore interface {
	// RecordIfNew inserts rec if (provider, event_id) has not been seen before.
	// Returns alreadyExists=true when the delivery is a duplicate.
	RecordIfNew(ctx context.Context, rec EventRecord) (alreadyExists bool, err error)
	MarkProcessed(ctx context.Context, provider, eventID, status, errSummary string, processedAt time.Time) error
	Get(ctx context.Context, provider, eventID string) (EventRecord, bool, error)
}

// MemoryEventStore is a thread-safe in-memory EventStore for unit tests and dev runs.
type MemoryEventStore struct {
	mu      sync.RWMutex
	records map[string]EventRecord
}

// NewMemoryEventStore creates an empty MemoryEventStore.
func NewMemoryEventStore() *MemoryEventStore {
	return &MemoryEventStore{
		records: make(map[string]EventRecord),
	}
}

func eventStoreKey(provider, eventID string) string {
	return provider + "\x00" + eventID
}

// RecordIfNew atomically inserts a new event record or reports a duplicate.
func (s *MemoryEventStore) RecordIfNew(_ context.Context, rec EventRecord) (bool, error) {
	key := eventStoreKey(rec.Provider, rec.EventID)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.records[key]; exists {
		return true, nil
	}
	cp := rec
	if rec.RedactedPayloadJSON != nil {
		cp.RedactedPayloadJSON = append([]byte(nil), rec.RedactedPayloadJSON...)
	}
	s.records[key] = cp
	return false, nil
}

// MarkProcessed updates the processing status and completion timestamp of an event.
func (s *MemoryEventStore) MarkProcessed(_ context.Context, provider, eventID, status, errSummary string, processedAt time.Time) error {
	key := eventStoreKey(provider, eventID)
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[key]
	if !ok {
		return fmt.Errorf("billing event not found: %s/%s", provider, eventID)
	}
	rec.ProcessingStatus = status
	rec.ErrorSummary = errSummary
	ts := processedAt.UTC()
	rec.ProcessedAt = &ts
	s.records[key] = rec
	return nil
}

// Get retrieves a recorded event by (provider, event_id).
func (s *MemoryEventStore) Get(_ context.Context, provider, eventID string) (EventRecord, bool, error) {
	key := eventStoreKey(provider, eventID)
	s.mu.RLock()
	defer s.mu.RUnlock()
	rec, ok := s.records[key]
	if !ok {
		return EventRecord{}, false, nil
	}
	cp := rec
	if rec.RedactedPayloadJSON != nil {
		cp.RedactedPayloadJSON = append([]byte(nil), rec.RedactedPayloadJSON...)
	}
	if rec.ProcessedAt != nil {
		t := *rec.ProcessedAt
		cp.ProcessedAt = &t
	}
	return cp, true, nil
}

// LicenseFulfiller bridges verified billing transitions to license authority mutations.
type LicenseFulfiller interface {
	GrantEntitlement(ctx context.Context, ev NormalizedEvent) error
	RevokeEntitlement(ctx context.Context, ev NormalizedEvent, reason string) error
	SuspendEntitlement(ctx context.Context, ev NormalizedEvent, reason string) error
}

// ProcessResult summarizes the outcome of verifying and handling a webhook delivery.
type ProcessResult struct {
	Event     NormalizedEvent `json:"event"`
	Duplicate bool            `json:"duplicate"`
	Action    string          `json:"action"`
}

// WebhookProcessor verifies incoming webhooks fail-closed, deduplicates events
// via EventStore, and dispatches lifecycle transitions to LicenseFulfiller.
type WebhookProcessor struct {
	registry  *Registry
	store     EventStore
	fulfiller LicenseFulfiller
	clk       clock.Clock
}

// NewWebhookProcessor constructs a WebhookProcessor.
func NewWebhookProcessor(registry *Registry, store EventStore, fulfiller LicenseFulfiller, clk clock.Clock) (*WebhookProcessor, error) {
	if registry == nil {
		return nil, fmt.Errorf("%w: registry is required", ErrInvalidConfig)
	}
	if store == nil {
		return nil, fmt.Errorf("%w: event store is required", ErrInvalidConfig)
	}
	if clk == nil {
		clk = clock.SystemClock{}
	}
	return &WebhookProcessor{
		registry:  registry,
		store:     store,
		fulfiller: fulfiller,
		clk:       clk,
	}, nil
}

// ProcessWebhook verifies the raw webhook signature before decoding JSON,
// deduplicates on (provider, event_id), and applies entitlement mutations.
func (p *WebhookProcessor) ProcessWebhook(ctx context.Context, providerName string, headers http.Header, rawBody []byte) (ProcessResult, error) {
	provider, err := p.registry.Provider(providerName)
	if err != nil {
		return ProcessResult{}, err
	}

	now := p.clk.Now().UTC()
	ev, err := provider.VerifyAndParseWebhook(headers, rawBody, now)
	if err != nil {
		return ProcessResult{}, err
	}

	duplicate, err := p.store.RecordIfNew(ctx, EventRecord{
		Provider:            ev.Provider,
		EventID:             ev.EventID,
		EventType:           ev.Type,
		SignatureVerified:   true,
		PayloadSHA256:       ev.PayloadSHA256,
		RedactedPayloadJSON: ev.RedactedPayloadJSON,
		ProcessingStatus:    EventStatusReceived,
		ReceivedAt:          now,
	})
	if err != nil {
		return ProcessResult{}, fmt.Errorf("record billing event: %w", err)
	}
	if duplicate {
		return ProcessResult{
			Event:     ev,
			Duplicate: true,
			Action:    "duplicate",
		}, nil
	}

	action, status, dispatchErr := p.dispatch(ctx, ev)
	errSummary := ""
	if dispatchErr != nil {
		status = EventStatusFailed
		errSummary = dispatchErr.Error()
		if len(errSummary) > 512 {
			errSummary = errSummary[:512]
		}
	}
	if markErr := p.store.MarkProcessed(ctx, ev.Provider, ev.EventID, status, errSummary, p.clk.Now().UTC()); markErr != nil && dispatchErr == nil {
		return ProcessResult{}, fmt.Errorf("mark billing event processed: %w", markErr)
	}
	if dispatchErr != nil {
		return ProcessResult{}, dispatchErr
	}

	return ProcessResult{
		Event:     ev,
		Duplicate: false,
		Action:    action,
	}, nil
}

func (p *WebhookProcessor) dispatch(ctx context.Context, ev NormalizedEvent) (action string, status string, err error) {
	if p.fulfiller == nil {
		return "recorded", EventStatusProcessed, nil
	}
	switch ev.Type {
	case EventOrderPaid, EventSubscriptionActive, EventSubscriptionRenewed:
		if err := p.fulfiller.GrantEntitlement(ctx, ev); err != nil {
			return "grant_failed", EventStatusFailed, err
		}
		return "granted", EventStatusProcessed, nil
	case EventOrderRefunded:
		if err := p.fulfiller.RevokeEntitlement(ctx, ev, "refund"); err != nil {
			return "revoke_failed", EventStatusFailed, err
		}
		return "revoked", EventStatusProcessed, nil
	case EventDisputeCreated:
		if err := p.fulfiller.RevokeEntitlement(ctx, ev, "chargeback_dispute"); err != nil {
			return "revoke_failed", EventStatusFailed, err
		}
		return "revoked", EventStatusProcessed, nil
	case EventSubscriptionRevoked:
		if err := p.fulfiller.RevokeEntitlement(ctx, ev, "subscription_revoked"); err != nil {
			return "revoke_failed", EventStatusFailed, err
		}
		return "revoked", EventStatusProcessed, nil
	case EventSubscriptionCanceled:
		if err := p.fulfiller.RevokeEntitlement(ctx, ev, "subscription_canceled"); err != nil {
			return "revoke_failed", EventStatusFailed, err
		}
		return "revoked", EventStatusProcessed, nil
	case EventSubscriptionPastDue, EventSubscriptionPaused:
		if err := p.fulfiller.SuspendEntitlement(ctx, ev, ev.Type); err != nil {
			return "suspend_failed", EventStatusFailed, err
		}
		return "suspended", EventStatusProcessed, nil
	case EventBenefitUpdated:
		return "ignored", EventStatusIgnored, nil
	default:
		return "ignored", EventStatusIgnored, nil
	}
}
