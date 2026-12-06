package mysql

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/billing"
	"github.com/fastunlocker2016/whalephp/internal/licensing"
	mysqldrv "github.com/go-sql-driver/mysql"
)

type stubMySQLState struct {
	mu           sync.Mutex
	queries      []string
	commits      int
	rollbacks    int
	seenEvents   map[string]billing.EventRecord
	activeCount  int
	maxAct       int
	licStatus    string
	licExpiresAt time.Time
	revocations  []licensing.RevocationRecord
	appLicenses  []licensing.AppLicenseRecord
}

type stubDriver struct {
	state *stubMySQLState
}

func (d *stubDriver) Open(_ string) (driver.Conn, error) {
	return &stubConn{state: d.state}, nil
}

type stubConn struct {
	state *stubMySQLState
}

func (c *stubConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not implemented") }
func (c *stubConn) Close() error                        { return nil }
func (c *stubConn) Begin() (driver.Tx, error)           { return &stubTx{state: c.state}, nil }
func (c *stubConn) BeginTx(context.Context, driver.TxOptions) (driver.Tx, error) {
	return &stubTx{state: c.state}, nil
}

type stubTx struct{ state *stubMySQLState }

func (t *stubTx) Commit() error {
	t.state.mu.Lock()
	defer t.state.mu.Unlock()
	t.state.commits++
	return nil
}

func (t *stubTx) Rollback() error {
	t.state.mu.Lock()
	defer t.state.mu.Unlock()
	t.state.rollbacks++
	return nil
}

func (c *stubConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	q := strings.Join(strings.Fields(query), " ")
	c.state.queries = append(c.state.queries, q)

	switch {
	case strings.HasPrefix(q, "INSERT INTO payment_events"):
		prov := args[0].Value.(string)
		eid := args[1].Value.(string)
		key := prov + ":" + eid
		if _, dup := c.state.seenEvents[key]; dup {
			return nil, &mysqldrv.MySQLError{Number: 1062, Message: "Duplicate entry for key 'uq_payment_events_dedup'"}
		}
		c.state.seenEvents[key] = billing.EventRecord{
			Provider:          prov,
			EventID:           eid,
			EventType:         args[2].Value.(string),
			SignatureVerified: args[3].Value.(int64) == 1,
			PayloadSHA256:     args[4].Value.(string),
			ProcessingStatus:  args[6].Value.(string),
			ReceivedAt:        args[8].Value.(time.Time),
		}
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "UPDATE payment_events"):
		prov := args[3].Value.(string)
		eid := args[4].Value.(string)
		key := prov + ":" + eid
		if rec, ok := c.state.seenEvents[key]; ok {
			rec.ProcessingStatus = args[0].Value.(string)
			t := args[2].Value.(time.Time)
			rec.ProcessedAt = &t
			c.state.seenEvents[key] = rec
		}
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "INSERT INTO revocations"):
		c.state.revocations = append(c.state.revocations, licensing.RevocationRecord{
			TargetType: args[0].Value.(string),
			TargetID:   args[1].Value.(string),
			Reason:     args[2].Value.(string),
			RevokedAt:  args[3].Value.(time.Time),
		})
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "INSERT INTO app_licenses"):
		c.state.appLicenses = append(c.state.appLicenses, licensing.AppLicenseRecord{
			LicenseID:    args[0].Value.(string),
			ProductID:    args[1].Value.(string),
			PlanCode:     args[2].Value.(string),
			CustomerHash: args[3].Value.(string),
			KeyID:        args[4].Value.(string),
			ExpiresAt:    args[7].Value.(time.Time),
			Status:       args[8].Value.(string),
			SignedJSON:   args[9].Value.(string),
			CreatedAt:    args[10].Value.(time.Time),
		})
		return driver.RowsAffected(1), nil
	case strings.HasPrefix(q, "INSERT INTO license_activations"):
		c.state.activeCount++
		return driver.RowsAffected(1), nil
	default:
		return driver.RowsAffected(1), nil
	}
}

func (c *stubConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.state.mu.Lock()
	defer c.state.mu.Unlock()
	q := strings.Join(strings.Fields(query), " ")
	c.state.queries = append(c.state.queries, q)
	now := time.Now().UTC()

	switch {
	case strings.Contains(q, "FROM license_records WHERE id = ? FOR UPDATE"):
		return &stubRows{
			cols: []string{"id", "product_code", "plan_code", "customer_hash", "license_key_hash", "key_prefix",
				"status", "skills_json", "max_activations", "issued_at", "expires_at", "offline_grace_hours",
				"signing_key_id", "revoked_at", "revocation_reason", "created_at", "updated_at"},
			rows: [][]driver.Value{{
				args[0].Value.(string), "wallphp-desktop", "pro_yearly", "custhash", "keyhash", "WPHP-1234",
				c.state.licStatus, `["native_protect"]`, int64(c.state.maxAct), now.Add(-time.Hour), c.state.licExpiresAt, int64(336),
				"k1", nil, nil, now.Add(-time.Hour), now,
			}},
		}, nil
	case strings.Contains(q, "FROM license_activations WHERE license_id = ? AND device_id_hash = ?"):
		return &stubRows{cols: []string{"id", "license_id", "device_id_hash", "device_label", "os_family", "app_version", "status", "activated_at", "last_seen_at", "deactivated_at"}}, nil
	case strings.Contains(q, "SELECT COUNT(*) FROM license_activations"):
		return &stubRows{cols: []string{"cnt"}, rows: [][]driver.Value{{int64(c.state.activeCount)}}}, nil
	case strings.Contains(q, "FROM revocations"):
		rows := make([][]driver.Value, 0, len(c.state.revocations))
		for _, r := range c.state.revocations {
			rows = append(rows, []driver.Value{r.TargetType, r.TargetID, r.Reason, r.RevokedAt})
		}
		return &stubRows{cols: []string{"target_type", "target_id", "reason", "revoked_at"}, rows: rows}, nil
	case strings.Contains(q, "FROM app_licenses"):
		rows := make([][]driver.Value, 0, len(c.state.appLicenses))
		for _, r := range c.state.appLicenses {
			rows = append(rows, []driver.Value{r.LicenseID, r.ProductID, r.PlanCode, r.CustomerHash, r.KeyID, `["app.example"]`, `["billing"]`, r.ExpiresAt, r.Status, r.SignedJSON, r.CreatedAt})
		}
		return &stubRows{cols: []string{"license_id", "product_id", "plan_code", "customer_hash", "key_id", "allowed_domains_json", "features_json", "expires_at", "status", "signed_json", "created_at"}, rows: rows}, nil
	default:
		return &stubRows{cols: []string{"id"}}, nil
	}
}

type stubRows struct {
	cols []string
	rows [][]driver.Value
	idx  int
}

func (r *stubRows) Columns() []string { return r.cols }
func (r *stubRows) Close() error      { return nil }
func (r *stubRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.rows) {
		return io.EOF
	}
	copy(dest, r.rows[r.idx])
	r.idx++
	return nil
}

func TestOpenRejectsEmptyAndInvalidDSN(t *testing.T) {
	if _, err := Open(context.Background(), ""); err == nil {
		t.Fatal("expected error for empty DSN")
	}
	if _, err := Open(context.Background(), "not-a-valid-dsn///???"); err == nil {
		t.Fatal("expected error for malformed DSN")
	}
}

func TestMySQLStoresTransactionalQuotaAndWebhookIdempotency(t *testing.T) {
	ctx := context.Background()
	state := &stubMySQLState{
		seenEvents:   make(map[string]billing.EventRecord),
		maxAct:       1,
		licStatus:    licensing.StatusActive,
		licExpiresAt: time.Now().UTC().Add(24 * time.Hour),
	}
	drvName := "wallphp_mysql_stub_test"
	sql.Register(drvName, &stubDriver{state: state})
	sqlDB, err := sql.Open(drvName, "stub")
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()

	db, err := NewFromSQLDB(sqlDB)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Webhook idempotency: first insert succeeds, second returns alreadyExists=true via MySQL 1062
	wh := db.Webhooks()
	ev := billing.EventRecord{
		Provider:            billing.ProviderPaddle,
		EventID:             "evt_1062_test",
		EventType:           "transaction.completed",
		SignatureVerified:   true,
		PayloadSHA256:       strings.Repeat("a", 64),
		RedactedPayloadJSON: []byte(`{"id":"evt_1062_test"}`),
		ProcessingStatus:    billing.EventStatusReceived,
		ReceivedAt:          time.Now().UTC(),
	}
	dup1, err := wh.RecordIfNew(ctx, ev)
	if err != nil || dup1 {
		t.Fatalf("first RecordIfNew: dup=%v err=%v", dup1, err)
	}
	dup2, err := wh.RecordIfNew(ctx, ev)
	if err != nil || !dup2 {
		t.Fatalf("second RecordIfNew expected dup=true err=nil, got dup=%v err=%v", dup2, err)
	}
	if err := wh.MarkProcessed(ctx, billing.ProviderPaddle, "evt_1062_test", billing.EventStatusProcessed, "", time.Now().UTC()); err != nil {
		t.Fatalf("MarkProcessed failed: %v", err)
	}

	// 2. Atomic activation quota via SELECT ... FOR UPDATE: 1st device succeeds, 2nd fails closed + rolls back
	ls := db.Licensing()
	now := time.Now().UTC()
	_, act, err := ls.ActivateDeviceAtomic(ctx, "lic-1", licensing.Activation{
		ID:           "act-1",
		DeviceIDHash: strings.Repeat("1", 64),
		DeviceLabel:  "dev-a",
		OSFamily:     "linux",
		AppVersion:   "2.0.0",
	}, now)
	if err != nil || act.Status != licensing.ActivationActive {
		t.Fatalf("first ActivateDeviceAtomic failed: act=%+v err=%v", act, err)
	}
	_, _, err = ls.ActivateDeviceAtomic(ctx, "lic-1", licensing.Activation{
		ID:           "act-2",
		DeviceIDHash: strings.Repeat("2", 64),
		DeviceLabel:  "dev-b",
		OSFamily:     "linux",
		AppVersion:   "2.0.0",
	}, now)
	if !errors.Is(err, licensing.ErrActivationLimitReached) {
		t.Fatalf("expected ErrActivationLimitReached on 2nd device, got: %v", err)
	}

	// Verify FOR UPDATE was actually issued and rollback incremented
	foundForUpdate := false
	for _, q := range state.queries {
		if strings.Contains(q, "FOR UPDATE") {
			foundForUpdate = true
			break
		}
	}
	if !foundForUpdate || state.commits != 1 || state.rollbacks < 1 {
		t.Fatalf("expected FOR UPDATE tx commit=1 rollback>=1, got forUpdate=%v commits=%d rollbacks=%d", foundForUpdate, state.commits, state.rollbacks)
	}

	// 3. Revocations + AppLicenses round-trip
	if err := ls.RecordRevocation(ctx, licensing.RevocationRecord{TargetType: "license", TargetID: "LIC-BAD-1", Reason: "chargeback", RevokedAt: now}); err != nil {
		t.Fatal(err)
	}
	revs, err := ls.ListRevocations(ctx)
	if err != nil || len(revs) != 1 || revs[0].TargetID != "LIC-BAD-1" {
		t.Fatalf("unexpected revocations: %+v err=%v", revs, err)
	}
	if err := ls.SaveAppLicense(ctx, licensing.AppLicenseRecord{
		LicenseID: "WLIC-1", ProductID: "acme", PlanCode: "pro", CustomerHash: "ch", KeyID: "k1",
		ExpiresAt: now.Add(time.Hour), Status: licensing.StatusActive, SignedJSON: "{}", CreatedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	apps, err := ls.ListAppLicenses(ctx, "acme")
	if err != nil || len(apps) != 1 || apps[0].LicenseID != "WLIC-1" {
		t.Fatalf("unexpected app licenses: %+v err=%v", apps, err)
	}
}

func TestLiveMySQLIntegrationWhenDSNConfigured(t *testing.T) {
	dsn := strings.TrimSpace(os.Getenv("WALLPHP_TEST_MYSQL_DSN"))
	if dsn == "" {
		t.Skip("WALLPHP_TEST_MYSQL_DSN not set; skipping live MySQL 8.x integration test")
	}
	db, err := Open(context.Background(), dsn)
	if err != nil {
		t.Fatalf("live MySQL Open failed: %v", err)
	}
	defer db.Close()
}
