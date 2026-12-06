package mysql

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/billing"
)

// WebhookEventStore implements billing.EventStore against MySQL 8.x `payment_events`
// enforcing strict webhook idempotency via UNIQUE KEY uq_payment_events_dedup(provider, provider_event_id).
type WebhookEventStore struct {
	db *sql.DB
}

var _ billing.EventStore = (*WebhookEventStore)(nil)

// NewWebhookEventStore constructs a MySQL-backed billing.EventStore.
func NewWebhookEventStore(db *sql.DB) *WebhookEventStore {
	return &WebhookEventStore{db: db}
}

// RecordIfNew inserts rec into payment_events. Returns alreadyExists=true on MySQL 1062 duplicate entry.
func (s *WebhookEventStore) RecordIfNew(ctx context.Context, rec billing.EventRecord) (bool, error) {
	sigInt := 0
	if rec.SignatureVerified {
		sigInt = 1
	}
	payload := rec.RedactedPayloadJSON
	if len(payload) == 0 {
		payload = []byte("{}")
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO payment_events (
			provider, provider_event_id, event_type, signature_verified,
			payload_sha256, payload_redacted_json, processing_status,
			error_summary, received_at, processed_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		rec.Provider,
		rec.EventID,
		rec.EventType,
		sigInt,
		rec.PayloadSHA256,
		string(payload),
		rec.ProcessingStatus,
		nullStr(rec.ErrorSummary),
		rec.ReceivedAt.UTC(),
		nullTime(rec.ProcessedAt),
	)
	if err != nil {
		if isDuplicateKeyError(err) {
			return true, nil
		}
		return false, fmt.Errorf("mysql: insert payment_events: %w", err)
	}
	return false, nil
}

// MarkProcessed updates processing_status, error_summary, and processed_at for a recorded webhook.
func (s *WebhookEventStore) MarkProcessed(ctx context.Context, provider, eventID, status, errSummary string, processedAt time.Time) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE payment_events
		SET processing_status = ?, error_summary = ?, processed_at = ?
		WHERE provider = ? AND provider_event_id = ?
	`, status, nullStr(errSummary), processedAt.UTC(), provider, eventID)
	if err != nil {
		return fmt.Errorf("mysql: update payment_events: %w", err)
	}
	return nil
}

// Get retrieves a persisted EventRecord by (provider, eventID).
func (s *WebhookEventStore) Get(ctx context.Context, provider, eventID string) (billing.EventRecord, bool, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT provider, provider_event_id, event_type, signature_verified,
		       payload_sha256, payload_redacted_json, processing_status,
		       error_summary, received_at, processed_at
		FROM payment_events
		WHERE provider = ? AND provider_event_id = ?
	`, provider, eventID)

	var rec billing.EventRecord
	var sigInt int
	var payloadStr string
	var errSum sql.NullString
	var procAt sql.NullTime
	err := row.Scan(
		&rec.Provider, &rec.EventID, &rec.EventType, &sigInt,
		&rec.PayloadSHA256, &payloadStr, &rec.ProcessingStatus,
		&errSum, &rec.ReceivedAt, &procAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return billing.EventRecord{}, false, nil
		}
		return billing.EventRecord{}, false, fmt.Errorf("mysql: scan payment_events: %w", err)
	}
	rec.SignatureVerified = sigInt == 1
	rec.RedactedPayloadJSON = []byte(payloadStr)
	if errSum.Valid {
		rec.ErrorSummary = errSum.String
	}
	rec.ReceivedAt = rec.ReceivedAt.UTC()
	if procAt.Valid {
		t := procAt.Time.UTC()
		rec.ProcessedAt = &t
	}
	return rec, true, nil
}
